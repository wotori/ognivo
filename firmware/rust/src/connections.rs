//! Independent Ethernet data connections. The management relay owns its own session.
use crate::{identity, port_access, serial_io, settings, tcp};
use alloc::{ffi::CString, vec::Vec};
use core::{
    cell::UnsafeCell,
    ffi::c_void,
    net::Ipv4Addr,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering},
};
use gateway_core::connection::{
    Address, Connection, Protocol, SocketBudget, Transport, WakeError, Wakes, MAX_CONNECTIONS,
    MAX_RAW_FRAME,
};
use gateway_protocol::wss::Port;

static STARTED: AtomicBool = AtomicBool::new(false);
static WORKERS: AtomicU32 = AtomicU32::new(0);
static LAST_LAUNCH_SECOND: AtomicU32 = AtomicU32::new(u32::MAX);
static STATES: [AtomicU8; MAX_CONNECTIONS] = [const { AtomicU8::new(0) }; MAX_CONNECTIONS];
static SOCKETS: SocketBudget = SocketBudget::new();

struct WakeState(UnsafeCell<(u32, Wakes)>);
// Every read and write is protected by the ESP-IDF wake spinlock.
unsafe impl Sync for WakeState {}
static WAKE: WakeState = WakeState(UnsafeCell::new((0, Wakes::new())));

#[derive(Clone, Copy)]
enum State {
    Waiting,
    Connecting,
    Listening,
    Online,
}

pub fn status() -> Vec<&'static str> {
    let Some((links, _)) = settings::links() else {
        return Vec::new();
    };
    links
        .profiles
        .iter()
        .zip(STATES.iter())
        .map(|(profile, state)| {
            if !profile.enabled {
                return "disabled";
            }
            match state.load(Ordering::Acquire) {
                n if n == State::Connecting as u8 => "connecting",
                n if n == State::Listening as u8 => "listening",
                n if n == State::Online as u8 => "online",
                _ => "waiting",
            }
        })
        .collect()
}

fn set_state(index: usize, state: State) {
    STATES[index].store(state as u8, Ordering::Release);
}

extern "C" {
    fn ports_launch_profile(index: usize) -> bool;
    fn relay_ethernet_ready() -> bool;
    fn ports_wake_lock();
    fn ports_wake_unlock();
}

fn wakes<T>(epoch: u32, access: impl FnOnce(&mut Wakes) -> T) -> Option<T> {
    unsafe {
        ports_wake_lock();
        let result = (settings::settings_epoch() == epoch).then(|| {
            let (current, windows) = &mut *WAKE.0.get();
            if *current != epoch {
                *current = epoch;
                *windows = Wakes::new();
            }
            access(windows)
        });
        ports_wake_unlock();
        result
    }
}

pub fn wake(
    profiles: &[Connection],
    epoch: u32,
    index: usize,
    until: i64,
) -> Result<(), &'static str> {
    let utc = identity::utc().ok_or("time_untrusted")?;
    let tick = tcp::now();
    wakes(epoch, |windows| {
        windows.accept(profiles, index, utc, tick, until)
    })
    .ok_or("stale_revision")?
    .map_err(|error| match error {
        WakeError::Busy => "connection_busy",
        WakeError::Deadline => "deadline",
        WakeError::Unavailable => "connection_unavailable",
    })
}

pub fn start() {
    STARTED.store(true, Ordering::Release);
}

pub fn tick(time: i64) {
    if !STARTED.load(Ordering::Acquire) {
        return;
    }
    let second = (time / 1_000_000) as u32;
    if LAST_LAUNCH_SECOND.swap(second, Ordering::Relaxed) == second {
        return;
    }
    let Some((links, epoch)) = settings::links() else {
        return;
    };
    for (index, _) in links
        .profiles
        .iter()
        .enumerate()
        .filter(|(index, profile)| scheduled(*index, profile, epoch))
    {
        let bit = 1 << index;
        if WORKERS.fetch_or(bit, Ordering::AcqRel) & bit == 0
            && !(unsafe { ports_launch_profile(index) })
        {
            WORKERS.fetch_and(!bit, Ordering::Release);
            crate::diagnostics::diag_event(4, false);
        }
    }
}

fn scheduled(index: usize, profile: &Connection, epoch: u32) -> bool {
    if !profile.enabled
        || settings::settings_epoch() != epoch
        || port_access::maintenance_pending()
        || !unsafe { relay_ethernet_ready() }
    {
        return false;
    }
    let utc = identity::utc();
    profile.scheduled(utc)
        || utc.is_some_and(|utc| {
            let tick = tcp::now();
            wakes(epoch, |windows| windows.active(index, utc, tick)).unwrap_or(false)
        })
}

#[no_mangle]
extern "C" fn ognivo_tcp_profile(arg: *mut c_void) {
    let index = arg as usize;
    run_profile(index);
    set_state(index, State::Waiting);
    WORKERS.fetch_and(!(1 << index), Ordering::Release);
}

fn run_profile(index: usize) {
    let Some((links, epoch)) = settings::links() else {
        return;
    };
    let Some(profile) = links
        .profiles
        .get(index)
        .filter(|profile| scheduled(index, profile, epoch))
    else {
        return;
    };
    let Some(_reservation) = SOCKETS.acquire(profile) else {
        return;
    };
    let active = || scheduled(index, profile, epoch);
    match &profile.transport {
        Transport::Client { addresses } => client(index, profile, addresses, active),
        Transport::Server {
            tcp_port,
            allowed_sources,
        } => {
            if active() {
                server(index, profile, *tcp_port, allowed_sources, active);
            }
        }
    }
}

fn client(index: usize, profile: &Connection, addresses: &[Address], active: impl Fn() -> bool) {
    let mut cursor = 0;
    while active() {
        set_state(index, State::Connecting);
        let address = &addresses[cursor];
        if let Ok(host) = CString::new(address.host.as_str()) {
            if let Some(socket) = tcp::Socket::connect(&host, address.port) {
                if active() && socket.wired() {
                    serve(index, profile, &socket, || active() && socket.wired());
                }
            }
        }
        cursor = (cursor + 1) % addresses.len();
        if cursor == 0 {
            set_state(index, State::Waiting);
            serial_io::delay(1_000);
        }
    }
}

fn server(
    index: usize,
    profile: &Connection,
    port: u16,
    allowed: &[Ipv4Addr],
    active: impl Fn() -> bool,
) {
    let Some(listener) = tcp::Socket::listen_wired(port) else {
        return;
    };
    while active() && listener.wired() {
        set_state(index, State::Listening);
        match listener.readable(150) {
            Some(false) => continue,
            Some(true) => {}
            None => return,
        }
        let Some((socket, peer)) = listener.accept() else {
            return;
        };
        let authorized = allowed.contains(&Ipv4Addr::from(u32::from_be(peer)));
        if authorized && active() && socket.wired() {
            serve(index, profile, &socket, || active() && socket.wired());
        }
    }
}

fn serve(index: usize, profile: &Connection, socket: &tcp::Socket, active: impl Fn() -> bool) {
    match profile.protocol {
        Protocol::Raw => raw(index, profile, socket, active),
        Protocol::ModbusTcp => {
            set_state(index, State::Online);
            tcp::serve_modbus_frames(socket, active, true);
        }
    }
}

fn raw(index: usize, profile: &Connection, socket: &tcp::Socket, active: impl Fn() -> bool) {
    let uart = match profile.port {
        Port::Rs232 => 1,
        Port::Rs485 => 2,
    };
    let Some(_lease) = port_access::Lease::acquire(uart, 0) else {
        return;
    };
    if !active() || settings::settings_port_mode(uart) != 1 {
        return;
    }
    let mut line = match profile.serial {
        Some(format) => match serial_io::ProfileLine::open(uart, format) {
            Some(line) => Some(line),
            None => return,
        },
        None => None,
    };
    if !serial_io::flush(uart) {
        return;
    }
    if let Some(id) = profile.preamble() {
        if !socket.send_all(&id) {
            return;
        }
    }

    set_state(index, State::Online);
    let framing = profile.frame.unwrap_or_default();
    let cap = framing.max_bytes as usize;
    let mut incoming = [0; 256];
    let mut packet = [0; MAX_RAW_FRAME];
    let (mut used, mut last_byte) = (0, 0);
    while active() {
        match socket.receive(&mut incoming, 0) {
            -2 => (),
            n if n > 0 && (n as usize) <= incoming.len() => {
                let bytes = &incoming[..n as usize];
                let sent = match &mut line {
                    Some(line) => line.write(bytes),
                    None => serial_io::write_stream(uart, bytes),
                };
                if !sent {
                    return;
                }
            }
            _ => return,
        }
        let Some(count) = serial_io::read(uart, &mut packet[used..cap], 0) else {
            return;
        };
        let now = tcp::now();
        if count != 0 {
            used += count;
            last_byte = now;
        }
        if framing.ready(used, now.saturating_sub(last_byte)) {
            if !socket.send_all(&packet[..used]) {
                return;
            }
            used = 0;
        }
        if count == 0 {
            serial_io::delay(if used == 0 {
                10
            } else {
                u32::from(framing.idle_ms.clamp(1, 10))
            });
        }
    }
}
