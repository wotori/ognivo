//! Independent data connections. The management relay owns its own session.
pub(crate) mod mirror;
use crate::{
    identity, port_access, serial_io, settings, tcp,
    uplink::{Path, Paths, Uplink},
};
use alloc::{ffi::CString, vec::Vec};
use core::{
    cell::UnsafeCell,
    ffi::c_void,
    net::Ipv4Addr,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering},
};
use gateway_core::connection::{
    decode_hex, Address, Connection, Protocol, RawFrame, SocketBudget, Transport, WakeError, Wakes,
    MAX_CONNECTIONS, MAX_RAW_FRAME,
};
use gateway_core::packetizer::Packetizer;
use gateway_protocol::wss::{
    report::{TcpIdentificationFailure, TcpIdentificationFailureReason},
    Port,
};

static STARTED: AtomicBool = AtomicBool::new(false);
static WORKERS: AtomicU32 = AtomicU32::new(0);
static LAST_LAUNCH_SECOND: AtomicU32 = AtomicU32::new(u32::MAX);
static SOCKETS: SocketBudget = SocketBudget::new();

struct WakeState(UnsafeCell<(u32, Wakes)>);
// Every read and write is protected by the ESP-IDF wake spinlock.
unsafe impl Sync for WakeState {}
static WAKE: WakeState = WakeState(UnsafeCell::new((0, Wakes::new())));

enum State {
    Waiting,
    Connecting(u8, Uplink),
    Listening,
    Online(Option<(u8, Uplink)>),
}

const CELLULAR_STATE: u8 = 1 << 6;

#[derive(Default)]
struct ProfileSignal {
    state: AtomicU8,
    identification_failure: AtomicU8,
}

#[derive(Default)]
pub struct ProfileStates([ProfileSignal; MAX_CONNECTIONS]);

struct ProfileActivity<'a>(&'a ProfileSignal);

impl Drop for ProfileActivity<'_> {
    fn drop(&mut self) {
        self.set(State::Waiting);
    }
}

impl ProfileActivity<'_> {
    fn set(&self, state: State) {
        // Sample the state, one-based address position and client uplink together.
        let client = |position, uplink| {
            (position << 2)
                | if uplink == Uplink::Cellular {
                    CELLULAR_STATE
                } else {
                    0
                }
        };
        let value = match state {
            State::Waiting => 0,
            State::Connecting(position, uplink) => client(position, uplink) | 1,
            State::Listening => 2,
            State::Online(route) => {
                route.map_or(0, |(position, uplink)| client(position, uplink)) | 3
            }
        };
        self.0.state.store(value, Ordering::Release);
    }

    fn identification_failed(&self, reason: TcpIdentificationFailureReason, position: Option<u8>) {
        let value = (position.unwrap_or(0) << 2) | reason as u8;
        self.0
            .identification_failure
            .store(value, Ordering::Release);
    }
}

impl ProfileStates {
    fn activity(&self, index: usize) -> ProfileActivity<'_> {
        ProfileActivity(&self.0[index])
    }

    fn report(&self, profiles: &[Connection]) -> Status {
        let mut report = Status::default();
        for (profile, signal) in profiles.iter().zip(&self.0) {
            let value = signal.state.load(Ordering::Acquire);
            let (state, position) = if profile.enabled {
                let name = match value & 3 {
                    1 => "connecting",
                    2 => "listening",
                    3 => "online",
                    _ => "waiting",
                };
                (name, (value & !CELLULAR_STATE) >> 2)
            } else {
                ("disabled", 0)
            };
            report.states.push(state);
            report
                .address_positions
                .push((position != 0).then_some(position));
            report
                .uplinks
                .push((position != 0).then_some(if value & CELLULAR_STATE == 0 {
                    Uplink::Ethernet.label()
                } else {
                    Uplink::Cellular.label()
                }));
        }
        report.identification_failures = self.identification_failures(profiles.len());
        report
    }

    fn identification_failures(&self, count: usize) -> Vec<Option<TcpIdentificationFailure>> {
        self.0
            .iter()
            .take(count)
            .map(|signal| {
                let value = signal.identification_failure.load(Ordering::Acquire);
                let reason = match value & 3 {
                    1 => TcpIdentificationFailureReason::Timeout,
                    2 => TcpIdentificationFailureReason::Mismatch,
                    3 => TcpIdentificationFailureReason::Transport,
                    _ => return None,
                };
                let position = value >> 2;
                Some(TcpIdentificationFailure {
                    reason,
                    address_position: (position != 0).then_some(position),
                })
            })
            .collect()
    }
}

#[derive(Default)]
pub struct Status {
    pub states: Vec<&'static str>,
    pub address_positions: Vec<Option<u8>>,
    pub uplinks: Vec<Option<&'static str>>,
    pub identification_failures: Vec<Option<TcpIdentificationFailure>>,
}

pub fn status() -> Status {
    settings::network_snapshot()
        .map(|snapshot| snapshot.profile_states.report(&snapshot.links.profiles))
        .unwrap_or_default()
}

extern "C" {
    fn ports_launch_profile(index: usize) -> bool;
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
    let Some(settings::NetworkSnapshot { links, epoch, .. }) = settings::network_snapshot() else {
        return;
    };
    let paths = Paths::read();
    for (index, _) in links
        .profiles
        .iter()
        .enumerate()
        .filter(|(index, profile)| {
            scheduled(*index, profile, epoch)
                && match profile.transport {
                    Transport::Client { network, .. } => {
                        paths.client(network).iter().any(Option::is_some)
                    }
                    Transport::Server { .. } => paths.ethernet.is_some(),
                }
        })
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
    if !profile.enabled || settings::settings_epoch() != epoch || port_access::maintenance_pending()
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
    WORKERS.fetch_and(!(1 << index), Ordering::Release);
}

fn run_profile(index: usize) {
    let Some(settings::NetworkSnapshot {
        links,
        profile_states,
        epoch,
    }) = settings::network_snapshot()
    else {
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
    let activity = profile_states.activity(index);
    let active = || scheduled(index, profile, epoch);
    let feed = &links.mirrors[match profile.port {
        Port::Rs232 => 0,
        Port::Rs485 => 1,
    }];
    match &profile.transport {
        Transport::Client { addresses, network } => client(
            &activity,
            profile,
            addresses,
            feed,
            active,
            || Paths::read().client(*network),
            Path::is_current,
        ),
        Transport::Server {
            tcp_port,
            allowed_sources,
        } => {
            if let Some(path) = Path::read(Uplink::Ethernet).filter(|_| active()) {
                server(&activity, profile, *tcp_port, allowed_sources, feed, || {
                    active() && path.is_current()
                });
            }
        }
    }
}

fn client(
    activity: &ProfileActivity<'_>,
    profile: &Connection,
    addresses: &[Address],
    feed: &mirror::Feed,
    active: impl Fn() -> bool,
    paths: impl Fn() -> [Option<Path>; 2],
    current: impl Fn(Path) -> bool,
) {
    while active() {
        let available = paths();
        if available.iter().all(Option::is_none) {
            return;
        }
        for path in available.into_iter().flatten() {
            let is_active = || active() && current(path);
            let mut connected = false;
            for (index, address) in addresses.iter().enumerate() {
                if !is_active() {
                    break;
                }
                let position = (index + 1) as u8;
                activity.set(State::Connecting(position, path.uplink));
                if let Some(socket) = CString::new(address.host.as_str())
                    .ok()
                    .and_then(|host| tcp::Socket::connect_on(&host, address.port, path.uplink))
                    .filter(|_| is_active())
                {
                    serve(
                        profile,
                        &socket,
                        feed,
                        is_active,
                        activity,
                        Some((position, path.uplink)),
                    );
                    connected |= activity.0.state.load(Ordering::Acquire) & 3 == 3;
                }
            }
            if connected && current(path) {
                break;
            }
        }
        activity.set(State::Waiting);
        if active() {
            serial_io::delay(1_000);
        }
    }
}

fn server(
    activity: &ProfileActivity<'_>,
    profile: &Connection,
    port: u16,
    allowed: &[Ipv4Addr],
    feed: &mirror::Feed,
    active: impl Fn() -> bool,
) {
    let Some(listener) = tcp::Socket::listen_wired(port) else {
        return;
    };
    while active() && listener.wired() {
        activity.set(State::Listening);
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
            serve(
                profile,
                &socket,
                feed,
                || active() && socket.wired(),
                activity,
                None,
            );
        }
    }
}

fn serve(
    profile: &Connection,
    socket: &tcp::Socket,
    feed: &mirror::Feed,
    active: impl Fn() -> bool,
    activity: &ProfileActivity<'_>,
    route: Option<(u8, Uplink)>,
) {
    let position = route.map(|(position, _)| position);
    if let Some(ack) = &profile.identification_ack {
        let Some(prefix) = decode_hex(&ack.expected_hex) else {
            return;
        };
        if !send_preamble(profile, socket) {
            if active() {
                activity.identification_failed(TcpIdentificationFailureReason::Transport, position);
            }
            return;
        }
        if let Err(error) = socket.expect_prefix(&prefix, ack.timeout_ms, &active) {
            if let tcp::PrefixError::Failed(reason) = error {
                activity.identification_failed(reason, position);
            }
            return;
        }
    }

    let online = || activity.set(State::Online(route));
    match profile.protocol {
        Protocol::Raw => raw(profile, socket, feed, active, online),
        Protocol::RawMonitor => raw_monitor(profile, socket, feed, active, online),
        Protocol::ModbusTcp => {
            online();
            tcp::serve_modbus_frames(socket, active, true);
        }
    }
}

fn raw(
    profile: &Connection,
    socket: &tcp::Socket,
    feed: &mirror::Feed,
    active: impl Fn() -> bool,
    online: impl FnOnce(),
) {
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
    let line = match profile.serial {
        Some(format) => match serial_io::ProfileLine::open(uart, format) {
            Some(line) => Some(line),
            None => return,
        },
        None => None,
    };
    if !serial_io::flush(uart) {
        return;
    }
    if profile.identification_ack.is_none() && !send_preamble(profile, socket) {
        return;
    }

    let default_frame = RawFrame::default();
    let Some(packetizer) = Packetizer::new(profile.frame.as_ref().unwrap_or(&default_frame)) else {
        return;
    };
    let source = feed.source();
    let send = |frame: &[u8]| {
        source.publish(frame);
        socket.send_all(frame)
    };
    online();
    raw_stream(uart, socket, line, packetizer, send, active);
}

fn raw_stream(
    uart: i32,
    socket: &tcp::Socket,
    mut line: Option<serial_io::ProfileLine>,
    mut packetizer: Packetizer,
    mut send: impl FnMut(&[u8]) -> bool,
    active: impl Fn() -> bool,
) {
    const TCP_READ_BYTES: usize = 256;
    let mut buffer = [0; MAX_RAW_FRAME];
    while active() {
        match socket.receive(&mut buffer[..TCP_READ_BYTES], 0) {
            -2 => (),
            n if n > 0 && (n as usize) <= TCP_READ_BYTES => {
                let bytes = &buffer[..n as usize];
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
        // Drain UART in batches independent of the configured network frame size.
        let Some(count) = serial_io::read(uart, &mut buffer, 0) else {
            return;
        };
        let now = tcp::now();
        if !packetizer.push(&buffer[..count], now, &mut send) {
            return;
        }
        if count == 0 {
            serial_io::delay(packetizer.poll_delay_ms(now));
        }
    }
}

fn send_preamble(profile: &Connection, socket: &tcp::Socket) -> bool {
    profile.preamble().is_none_or(|id| socket.send_all(&id))
}

fn raw_monitor(
    profile: &Connection,
    socket: &tcp::Socket,
    feed: &mirror::Feed,
    active: impl Fn() -> bool,
    online: impl FnOnce(),
) {
    let Some(mut tap) = feed.subscribe() else {
        return;
    };
    if profile.identification_ack.is_none() && !send_preamble(profile, socket) {
        return;
    }
    online();
    let mut frame = [0; MAX_RAW_FRAME];
    while active() {
        // A read-only recipient has no UART lease. Close on peer data, EOF or socket error.
        if socket.receive(&mut [0], 0) != -2 {
            return;
        }
        match tap.copy_next(&mut frame) {
            Ok(Some(count)) if socket.send_all(&frame[..count]) => (),
            Ok(None) => serial_io::delay(10),
            _ => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        client, mirror::Feed, raw_monitor, raw_stream, Connection, Packetizer, Path, Paths,
        ProfileStates, RawFrame, State, Transport, Uplink,
    };
    use crate::serial_io::tests::{events, input, Event, Input};
    use alloc::{vec, vec::Vec};
    use core::cell::{Cell, RefCell};

    #[test]
    fn small_frames_do_not_throttle_the_uart_read_during_a_tcp_burst() {
        let incoming: Vec<u8> = (0..=255).collect();
        let reply: Vec<u8> = (0..=255).rev().collect();
        let packetizer = Packetizer::new(&RawFrame {
            max_bytes: 4,
            ..RawFrame::default()
        })
        .unwrap();

        input([Input::Chunk(reply.clone())]);
        let feed = Feed::default();
        let source = feed.source();
        let mut first = feed.subscribe().unwrap();
        let mut second = feed.subscribe().unwrap();
        let mut frame_sizes = Vec::new();
        let outgoing = crate::tcp::tests::stream_burst(&incoming, incoming.len(), |socket| {
            raw_stream(
                1,
                socket,
                None,
                packetizer,
                |frame| {
                    frame_sizes.push(frame.len());
                    source.publish(frame);
                    socket.send_all(frame)
                },
                || true,
            );
        });
        assert_eq!(events(), [Event::Write(incoming), Event::Read(0)]);
        assert_eq!(outgoing, reply);
        assert_eq!(frame_sizes, [4; 64]);

        drop(source);
        let mut buffer = [0; gateway_core::connection::MAX_RAW_FRAME];
        for tap in [&mut first, &mut second] {
            for frame in reply.chunks_exact(4) {
                assert_eq!(tap.copy_next(&mut buffer), Ok(Some(4)));
                assert_eq!(&buffer[..4], frame);
            }
            assert_eq!(
                tap.copy_next(&mut buffer),
                Err(gateway_core::mirror::Gap::Ended)
            );
        }
    }

    #[test]
    fn uart_read_fault_discards_the_unfinished_tcp_frame() {
        let packetizer = Packetizer::new(&RawFrame {
            max_bytes: 4,
            ..RawFrame::default()
        })
        .unwrap();
        input([Input::Chunk(vec![1, 2, 3, 4, 5, 6]), Input::Fault]);
        let outgoing = crate::tcp::tests::stream_burst(&[0, 1], 1, |socket| {
            raw_stream(
                1,
                socket,
                None,
                packetizer,
                |frame| socket.send_all(frame),
                || true,
            );
        });
        assert_eq!(outgoing, [1, 2, 3, 4]);
        assert_eq!(
            events(),
            [
                Event::Write(vec![0]),
                Event::Read(0),
                Event::Write(vec![1]),
                Event::Read(0)
            ]
        );
    }

    #[test]
    fn retries_all_ethernet_addresses_before_reporting_a_confirmed_lte_connection() {
        let profile: Connection = serde_json::from_str(
            r#"{
            "enabled":true,"port":"rs232","protocol":"raw_monitor",
            "transport":{"mode":"client","network":"ethernet_then_lte","addresses":[
                {"host":"primary.test","port":4301},
                {"host":"reserve.test","port":4302},
                {"host":"final.test","port":4303}
            ]},
            "identification_hex":"00a2",
            "identification_ack":{"expected_hex":"a0b1c2","timeout_ms":1000}
        }"#,
        )
        .unwrap();
        let Transport::Client { addresses, network } = &profile.transport else {
            unreachable!()
        };
        let profiles = core::slice::from_ref(&profile);
        let states = ProfileStates::default();
        let activity = states.activity(0);
        let observations = RefCell::new(vec![]);
        let remaining_checks = Cell::new(48_u8);
        let attempts = [
            (Uplink::Ethernet, 4301, None),
            (Uplink::Ethernet, 4302, Some(b"\xa0x".as_slice())),
            (Uplink::Ethernet, 4303, None),
            (Uplink::Cellular, 4301, Some(b"\xa0\xb1\xc2".as_slice())),
        ];
        let outgoing = crate::tcp::tests::expect_connections(&attempts, || {
            client(
                &activity,
                &profile,
                addresses,
                &Feed::default(),
                || {
                    let status = states.report(profiles);
                    let next = (
                        status.states[0],
                        status.address_positions[0],
                        status.uplinks[0],
                    );
                    let mut observations = observations.borrow_mut();
                    if observations.last() != Some(&next) {
                        observations.push(next);
                    }
                    let remaining = remaining_checks.get().saturating_sub(1);
                    remaining_checks.set(remaining);
                    observations.len() < 6 && remaining > 0
                },
                || {
                    Paths {
                        ethernet: Some(Path::test_ethernet(1)),
                        cellular: Some(Path::test(Uplink::Cellular, 2)),
                    }
                    .client(*network)
                },
                |_| true,
            );
        });
        assert_eq!(outgoing, b"\x00\xa2\x00\xa2");
        let failure = states.identification_failures(profiles.len());
        assert_eq!(
            failure[0],
            Some(gateway_protocol::wss::report::TcpIdentificationFailure {
                reason: gateway_protocol::wss::report::TcpIdentificationFailureReason::Mismatch,
                address_position: Some(2),
            }),
        );
        assert_eq!(
            ProfileStates::default().identification_failures(profiles.len()),
            [None]
        );
        assert_eq!(
            observations.into_inner(),
            [
                ("waiting", None, None),
                ("connecting", Some(1), Some("ethernet")),
                ("connecting", Some(2), Some("ethernet")),
                ("connecting", Some(3), Some("ethernet")),
                ("connecting", Some(1), Some("lte")),
                ("online", Some(1), Some("lte")),
                ("waiting", None, None),
            ],
        );
        let server = states.activity(0);
        server.set(State::Online(None));
        assert_eq!(states.report(profiles).states, ["online"]);
        assert_eq!(states.report(profiles).address_positions, [None]);
        assert_eq!(states.report(profiles).uplinks, [None]);
        drop(server);
        assert_eq!(states.report(profiles).states, ["waiting"]);
    }

    #[test]
    fn server_reports_rejected_ack_before_touching_uart() {
        let profile: Connection = serde_json::from_str(
            r#"{
                "enabled":true,"port":"rs232","protocol":"raw",
                "transport":{"mode":"server","tcp_port":4310,"allowed_sources":["192.0.2.1"]},
                "identification_hex":"00a2",
                "identification_ack":{"expected_hex":"a0b1c2","timeout_ms":1000}
            }"#,
        )
        .unwrap();
        input([]);
        let states = ProfileStates::default();
        let activity = states.activity(0);
        activity.set(State::Listening);
        let sent = crate::tcp::tests::stream_burst(b"x", 1, |socket| {
            super::serve(&profile, socket, &Feed::default(), || true, &activity, None);
        });
        assert_eq!(sent, b"\x00\xa2");
        assert!(events().is_empty());
        let status = states.report(core::slice::from_ref(&profile));
        assert_eq!(status.states, ["listening"]);
        assert_eq!(status.address_positions, [None]);
        assert_eq!(status.uplinks, [None]);
        assert_eq!(
            states.identification_failures(1)[0],
            Some(gateway_protocol::wss::report::TcpIdentificationFailure {
                reason: gateway_protocol::wss::report::TcpIdentificationFailureReason::Mismatch,
                address_position: None,
            }),
        );
    }

    #[test]
    fn monitor_sends_uart_frames_and_closes_if_the_peer_sends_a_command() {
        let profile: Connection = serde_json::from_str(
            r#"{
            "enabled":true,"port":"rs232","protocol":"raw_monitor",
            "transport":{"mode":"client","addresses":[{"host":"monitor.test","port":4004}]},
            "identification_hex":"aa00"
        }"#,
        )
        .unwrap();
        let feed = Feed::default();
        let source = feed.source();
        let ticks = Cell::new(0u8);
        let outgoing = crate::tcp::tests::expect_read_only_frames(|socket| {
            let states = ProfileStates::default();
            let activity = states.activity(0);
            raw_monitor(
                &profile,
                socket,
                &feed,
                || {
                    let tick = ticks.get();
                    ticks.set(tick + 1);
                    if tick == 0 {
                        let status = states.report(core::slice::from_ref(&profile));
                        assert_eq!(status.states, ["online"]);
                        assert_eq!(status.address_positions, [Some(1)]);
                        assert_eq!(status.uplinks, [Some("ethernet")]);
                        source.publish(b"first packet");
                    }
                    tick < 3
                },
                || activity.set(State::Online(Some((1, Uplink::Ethernet)))),
            );
        });
        assert_eq!(outgoing, b"\xaa\x00first packet");
        assert_eq!(ticks.get(), 2);
    }
}
