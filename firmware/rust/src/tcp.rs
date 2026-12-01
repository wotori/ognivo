use crate::{
    modbus,
    port_access::Lease,
    serial_io,
    settings::{settings_port_mode, sht30_interval_seconds},
    uplink::Uplink,
};
use core::ffi::{c_char, c_int, c_void, CStr};
use core::sync::atomic::{AtomicU32, Ordering};
use gateway_core::{
    config::DEFAULT_SHT30_INTERVAL_SECONDS, serial::RAW_LEASE_MS, telemetry::PollSchedule,
};
use gateway_protocol::{
    modbus::{tcp_length, MAX_TCP},
    wss::report::TcpIdentificationFailureReason,
};

static BENCH_PEER: AtomicU32 = AtomicU32::new(0);
const SOCKET_TIMEOUT_MS: u32 = 2_000;

type Task = extern "C" fn(*mut c_void);

extern "C" {
    fn esp_timer_get_time() -> i64;
    fn ports_read_bench_peer() -> u32;
    fn ports_launch_tcp(raw: Task, modbus: Task);
    fn ports_launch_sensor(poll: Task, uncommissioned: bool);
    fn ports_tcp_listen_wired(port: u16) -> c_int;
    fn ports_tcp_connect(host: *const c_char, port: u16) -> c_int;
    fn ports_tcp_connect_on(host: *const c_char, port: u16, uplink: Uplink) -> c_int;
    fn ports_tcp_poll(fd: c_int, timeout_ms: u32) -> c_int;
    fn ports_tcp_accept(fd: c_int, peer: &mut u32) -> c_int;
    fn ports_tcp_addresses(fd: c_int, local: &mut u32, wired: &mut u32) -> bool;
    fn ports_tcp_recv(fd: c_int, data: *mut u8, count: usize, timeout_ms: u32) -> c_int;
    fn ports_tcp_send(fd: c_int, data: *const u8, count: usize) -> c_int;
    fn ports_tcp_close(fd: c_int);
}

pub fn start(uncommissioned: bool) {
    let peer = unsafe { ports_read_bench_peer() };
    if peer != 0 {
        BENCH_PEER.store(peer, Ordering::Release);
        unsafe { ports_launch_tcp(raw_task, modbus_task) };
    }
    unsafe { ports_launch_sensor(sensor_task, uncommissioned) };
}

extern "C" fn raw_task(_: *mut c_void) {
    listener(4001, serve_raw);
}

extern "C" fn modbus_task(_: *mut c_void) {
    listener(1502, serve_modbus);
}

extern "C" fn sensor_task(uncommissioned: *mut c_void) {
    let interval = || {
        if uncommissioned.is_null() {
            sht30_interval_seconds()
        } else {
            DEFAULT_SHT30_INTERVAL_SECONDS
        }
    };
    let mut schedule = PollSchedule::default();
    loop {
        let seconds = interval();
        if schedule.due(now(), seconds) {
            if let Some(_lease) = Lease::acquire(2, 10) {
                if interval() == seconds {
                    modbus::sample();
                }
            }
        }
        serial_io::delay(schedule.delay_ms(now()));
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PrefixError {
    Cancelled,
    Failed(TcpIdentificationFailureReason),
}

pub(crate) struct Socket(c_int);

impl Socket {
    fn from_fd(fd: c_int) -> Option<Self> {
        if fd < 0 {
            return None;
        }
        Some(Self(fd))
    }

    pub(crate) fn listen_wired(port: u16) -> Option<Self> {
        Self::from_fd(unsafe { ports_tcp_listen_wired(port) })
    }

    pub(crate) fn connect(host: &CStr, port: u16) -> Option<Self> {
        Self::from_fd(unsafe { ports_tcp_connect(host.as_ptr(), port) })
    }

    pub(crate) fn connect_on(host: &CStr, port: u16, uplink: Uplink) -> Option<Self> {
        Self::from_fd(unsafe { ports_tcp_connect_on(host.as_ptr(), port, uplink) })
    }

    pub(crate) fn readable(&self, timeout_ms: u32) -> Option<bool> {
        let result = unsafe { ports_tcp_poll(self.0, timeout_ms) };
        (result >= 0).then_some(result > 0)
    }

    pub(crate) fn accept(&self) -> Option<(Self, u32)> {
        let mut peer = 0;
        let fd = unsafe { ports_tcp_accept(self.0, &mut peer) };
        Some((Self::from_fd(fd)?, peer))
    }

    pub(crate) fn wired(&self) -> bool {
        let (mut local, mut wired) = (0, 0);
        (unsafe { ports_tcp_addresses(self.0, &mut local, &mut wired) })
            && wired != 0
            && local == wired
    }

    pub(crate) fn receive(&self, buffer: &mut [u8], timeout_ms: u32) -> c_int {
        unsafe { ports_tcp_recv(self.0, buffer.as_mut_ptr(), buffer.len(), timeout_ms) }
    }

    pub(crate) fn receive_exact(&self, buffer: &mut [u8]) -> bool {
        receive_exact(buffer, now, |buffer, wait| self.receive(buffer, wait))
    }

    pub(crate) fn expect_prefix(
        &self,
        prefix: &[u8],
        timeout_ms: u16,
        active: impl FnMut() -> bool,
    ) -> Result<(), PrefixError> {
        receive_prefix(prefix, timeout_ms, active, now, |buffer, wait| {
            self.receive(buffer, wait)
        })
    }

    pub(crate) fn send_all(&self, mut buffer: &[u8]) -> bool {
        while !buffer.is_empty() {
            let count = unsafe { ports_tcp_send(self.0, buffer.as_ptr(), buffer.len()) };
            if count <= 0 || count as usize > buffer.len() {
                return false;
            }
            buffer = &buffer[count as usize..];
        }
        true
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        unsafe { ports_tcp_close(self.0) };
    }
}

pub(crate) fn now() -> i64 {
    unsafe { esp_timer_get_time() }
}

fn receive_exact(
    mut buffer: &mut [u8],
    mut now: impl FnMut() -> i64,
    mut receive: impl FnMut(&mut [u8], u32) -> c_int,
) -> bool {
    let end = now().saturating_add(i64::from(SOCKET_TIMEOUT_MS) * 1_000);
    while !buffer.is_empty() {
        let remaining = end.saturating_sub(now());
        if remaining <= 0 {
            return false;
        }
        let count = receive(buffer, ((remaining + 999) / 1_000) as u32);
        if count <= 0 || count as usize > buffer.len() {
            return false;
        }
        buffer = &mut buffer[count as usize..];
    }
    true
}

fn receive_prefix(
    mut prefix: &[u8],
    timeout_ms: u16,
    mut active: impl FnMut() -> bool,
    mut now: impl FnMut() -> i64,
    mut receive: impl FnMut(&mut [u8], u32) -> c_int,
) -> Result<(), PrefixError> {
    use TcpIdentificationFailureReason::{Mismatch, Timeout, Transport};
    let mut bytes = [0; gateway_core::connection::MAX_IDENTIFICATION_ACK_BYTES];
    if prefix.is_empty() || prefix.len() > bytes.len() {
        return Err(PrefixError::Cancelled);
    }
    let deadline = now().saturating_add(i64::from(timeout_ms) * 1000);
    while active() {
        let remaining = deadline.saturating_sub(now());
        if remaining <= 0 {
            return Err(PrefixError::Failed(Timeout));
        }
        // Recheck the configuration, link and schedule between short waits.
        let wait_ms = ((remaining + 999) / 1000).min(100) as u32;
        match receive(&mut bytes[..prefix.len()], wait_ms) {
            -2 => continue,
            n if n > 0 && (n as usize) <= prefix.len() => {
                if !active() {
                    return Err(PrefixError::Cancelled);
                }
                if now() >= deadline {
                    return Err(PrefixError::Failed(Timeout));
                }
                prefix = prefix
                    .strip_prefix(&bytes[..n as usize])
                    .ok_or(PrefixError::Failed(Mismatch))?;
                if prefix.is_empty() {
                    return Ok(());
                }
            }
            _ if active() => return Err(PrefixError::Failed(Transport)),
            _ => return Err(PrefixError::Cancelled),
        }
    }
    Err(PrefixError::Cancelled)
}

fn listener(port: u16, serve: fn(&Socket)) -> ! {
    let allowed = BENCH_PEER.load(Ordering::Acquire);
    loop {
        if let Some(listener) = Socket::listen_wired(port) {
            while let Some((client, peer)) = listener.accept() {
                if peer == allowed && client.wired() {
                    serve(&client);
                }
            }
        }
        serial_io::delay(2_000);
    }
}

fn serve_modbus(socket: &Socket) {
    serve_modbus_frames(socket, || true, false);
}

pub(crate) fn serve_modbus_frames(socket: &Socket, active: impl Fn() -> bool, stay_idle: bool) {
    let (mut request, mut reply) = ([0; MAX_TCP], [0; MAX_TCP]);
    while active() {
        if stay_idle {
            match socket.readable(150) {
                Some(false) => continue,
                Some(true) => (),
                None => break,
            }
        }
        if !socket.receive_exact(&mut request[..6]) {
            break;
        }
        let Ok(size) = tcp_length(&request[..6]) else {
            break;
        };
        if !socket.receive_exact(&mut request[6..size]) || !active() {
            break;
        }
        let lease = Lease::acquire(2, 250);
        if !active() {
            break;
        }
        let count = if lease.is_some() && settings_port_mode(2) == 2 {
            modbus::tcp_reply(&request[..size], &mut reply)
        } else {
            modbus::tcp_exception(&request[..size], modbus::PATH_UNAVAILABLE, &mut reply)
        };
        drop(lease);
        if !active() || !count.is_some_and(|count| socket.send_all(&reply[..count])) {
            break;
        }
    }
}

fn serve_raw(socket: &Socket) {
    let Some(_lease) = Lease::acquire(1, 0) else {
        return;
    };
    if settings_port_mode(1) != 1 || !serial_io::flush(1) {
        return;
    }
    let mut buffer = [0; 256];
    let end = now().saturating_add(RAW_LEASE_MS as i64 * 1_000);
    while now() < end && !crate::port_access::maintenance_pending() {
        match socket.receive(&mut buffer, 0) {
            -2 => (), // The socket is idle. UART may still have bytes to forward.
            n if n > 0 && n as usize <= buffer.len() => {
                if !serial_io::write(1, &buffer[..n as usize]) {
                    return;
                }
            }
            _ => return,
        }
        match serial_io::read(1, &mut buffer, 10) {
            Some(0) => (),
            Some(n) if socket.send_all(&buffer[..n]) => (),
            _ => return,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{
        receive_exact, receive_prefix, serve_modbus_frames, serve_raw, PrefixError, Socket,
        TcpIdentificationFailureReason,
    };
    use std::{cell::RefCell, collections::VecDeque};

    #[derive(Default)]
    struct MockSocket {
        incoming: VecDeque<u8>,
        outgoing: Vec<u8>,
        idle_reads: usize,
        read_limit: Option<usize>,
        connections: VecDeque<(u16, Option<&'static [u8]>)>,
    }

    thread_local! {
        static SOCKET: RefCell<MockSocket> = RefCell::new(MockSocket::default());
    }

    #[no_mangle]
    extern "C" fn ports_tcp_connect(_: *const core::ffi::c_char, port: u16) -> i32 {
        SOCKET.with_borrow_mut(|socket| {
            let Some((expected_port, Some(incoming))) = socket.connections.pop_front() else {
                return -1;
            };
            if port != expected_port {
                return -1;
            }
            socket.incoming = VecDeque::from(incoming.to_vec());
            1
        })
    }

    #[no_mangle]
    extern "C" fn ports_tcp_addresses(_: i32, local: &mut u32, wired: &mut u32) -> bool {
        *local = 1;
        *wired = 1;
        true
    }

    pub(crate) fn expect_connections(
        attempts: &[(u16, Option<&'static [u8]>)],
        test: impl FnOnce(),
    ) -> Vec<u8> {
        SOCKET.with_borrow_mut(|socket| socket.connections.extend(attempts));
        test();
        SOCKET.with_borrow_mut(|socket| {
            assert!(socket.connections.is_empty());
            core::mem::take(&mut socket.outgoing)
        })
    }

    pub(crate) fn stream_burst(
        input: &[u8],
        read_limit: usize,
        test: impl FnOnce(&Socket),
    ) -> Vec<u8> {
        SOCKET.with_borrow_mut(|socket| {
            socket.incoming.extend(input);
            socket.read_limit = Some(read_limit);
        });
        test(&Socket(1));
        SOCKET.with_borrow_mut(|socket| {
            socket.read_limit = None;
            assert!(socket.incoming.is_empty());
            core::mem::take(&mut socket.outgoing)
        })
    }

    #[no_mangle]
    extern "C" fn ports_tcp_poll(_: i32, _: u32) -> i32 {
        -1
    }

    #[no_mangle]
    unsafe extern "C" fn ports_tcp_recv(_: i32, data: *mut u8, count: usize, _: u32) -> i32 {
        SOCKET.with_borrow_mut(|socket| {
            if socket.idle_reads != 0 {
                socket.idle_reads -= 1;
                return -2;
            }
            let count = count
                .min(socket.incoming.len())
                .min(socket.read_limit.unwrap_or(2));
            for byte in unsafe { core::slice::from_raw_parts_mut(data, count) } {
                *byte = socket.incoming.pop_front().unwrap();
            }
            count as i32
        })
    }

    #[no_mangle]
    unsafe extern "C" fn ports_tcp_send(_: i32, data: *const u8, count: usize) -> i32 {
        let bytes = unsafe { core::slice::from_raw_parts(data, count) };
        SOCKET.with_borrow_mut(|socket| socket.outgoing.extend_from_slice(bytes));
        count as i32
    }

    #[no_mangle]
    extern "C" fn ports_tcp_close(_: i32) {}

    pub(crate) fn expect_read_only_frames(test: impl FnOnce(&Socket)) -> Vec<u8> {
        SOCKET.with_borrow_mut(|socket| {
            socket.idle_reads = 1;
            socket.incoming.push_back(0xf1);
        });
        test(&Socket(1));
        assert!(crate::serial_io::tests::events().is_empty());
        SOCKET.with_borrow_mut(|socket| core::mem::take(&mut socket.outgoing))
    }

    pub(crate) fn assert_busy_raw_leaves_the_uart_untouched() {
        serve_raw(&Socket(1));
        assert!(crate::serial_io::tests::events().is_empty());
    }

    pub(crate) fn assert_busy_modbus_keeps_the_tcp_connection_open() {
        const FRAME: [u8; 12] = [0xa1, 0x25, 0, 0, 0, 6, 1, 6, 0, 20, 0, 42];
        let mut another = FRAME;
        another[1] = 0x26;
        SOCKET.with_borrow_mut(|socket| socket.incoming.extend(FRAME.into_iter().chain(another)));
        serve_modbus_frames(&Socket(1), || true, false);
        let replies = SOCKET.with_borrow_mut(|socket| core::mem::take(&mut socket.outgoing));
        assert_eq!(
            replies,
            [0xa1, 0x25, 0, 0, 0, 3, 1, 0x86, 0x0a, 0xa1, 0x26, 0, 0, 0, 3, 1, 0x86, 0x0a]
        );
        assert!(crate::serial_io::tests::events().is_empty());
    }

    #[test]
    fn segmented_ack_leaves_the_next_tcp_bytes_unread() {
        let remaining = std::cell::RefCell::new(VecDeque::from(*b"ack UART"));
        assert_eq!(
            receive_prefix(
                b"ack",
                1000,
                || true,
                || 0,
                |dst, wait| {
                    assert_eq!(wait, 100);
                    let mut remaining = remaining.borrow_mut();
                    let count = dst.len().min(2);
                    for byte in &mut dst[..count] {
                        *byte = remaining.pop_front().unwrap();
                    }
                    count as i32
                }
            ),
            Ok(())
        );
        assert_eq!(remaining.into_inner(), VecDeque::from(*b" UART"));
    }

    #[test]
    fn ack_rejects_mismatch_eof_and_timeout_and_honours_cancellation() {
        assert_eq!(
            receive_prefix(
                b"ack",
                1000,
                || true,
                || 0,
                |dst, _| {
                    dst[0] = b'X';
                    1
                }
            ),
            Err(PrefixError::Failed(
                TcpIdentificationFailureReason::Mismatch
            ))
        );
        assert_eq!(
            receive_prefix(b"ack", 1000, || true, || 0, |_, _| 0),
            Err(PrefixError::Failed(
                TcpIdentificationFailureReason::Transport
            ))
        );
        let clock = std::cell::Cell::new(0);
        let mut waits = Vec::new();
        assert_eq!(
            receive_prefix(
                b"ack",
                250,
                || true,
                || clock.get(),
                |dst, wait| {
                    waits.push(wait);
                    clock.set(clock.get() + i64::from(wait) * 1000);
                    if waits.len() == 1 {
                        dst[0] = b'a';
                        1
                    } else {
                        -2
                    }
                }
            ),
            Err(PrefixError::Failed(TcpIdentificationFailureReason::Timeout))
        );
        assert_eq!(waits, [100, 100, 50]);
        let checks = std::cell::Cell::new(0);
        assert_eq!(
            receive_prefix(
                b"ack",
                50,
                || {
                    checks.set(checks.get() + 1);
                    checks.get() == 1
                },
                || 0,
                |_, _| -2,
            ),
            Err(PrefixError::Cancelled)
        );
    }

    #[test]
    fn budget_is_shared_across_tcp_fragments() {
        let mut times = [0, 0, 1_999_000, 2_000_000].into_iter();
        let mut read = [0; 3];
        let mut budgets = Vec::new();
        let result = receive_exact(
            &mut read,
            || times.next().unwrap(),
            |buffer, wait| {
                budgets.push(wait);
                buffer[0] = 1;
                1
            },
        );
        assert!(!result);
        assert_eq!(read, [1, 1, 0]);
        assert_eq!(budgets, [2_000, 1]);
    }

    #[test]
    fn fragmented_frame_uses_all_bytes_and_closed_peer_ends_read() {
        let mut read = [0; 2];
        let mut payload = [0x12, 0x34].into_iter();
        assert!(receive_exact(
            &mut read,
            || 0,
            |buffer, _| {
                buffer[0] = payload.next().unwrap();
                1
            }
        ));
        assert_eq!(read, [0x12, 0x34]);
        assert!(!receive_exact(&mut read, || 0, |_, _| 0));
    }
}
