use core::ffi::c_int;
use gateway_core::serial::{LineTiming, EXCHANGE_INTERBYTE_MS, RTU_FIRST_BYTE_MS};

const RTU_BUS_WAIT_MS: u32 = 500;
const RTU_LATE_REPLY_MS: u32 = 500;

#[derive(Default)]
#[repr(C)]
struct PortTiming {
    baud: u32,
    data_bits: u8,
    parity: u8,
    stop_bits: u8,
}

impl PortTiming {
    fn line(&self) -> LineTiming {
        LineTiming {
            baud: self.baud,
            data_bits: self.data_bits,
            parity: self.parity != 0,
            stop_bits: self.stop_bits,
        }
    }

    fn rtu_gap_ms(&self) -> u32 {
        self.line().rtu_gap_ms()
    }
}

#[no_mangle]
extern "C" fn ognivo_port_write_fits(line: &PortTiming, bytes: usize) -> bool {
    line.line().allows_write(bytes)
}

extern "C" {
    fn port_read(port: c_int, data: *mut u8, capacity: usize, wait_ms: u32) -> c_int;
    fn port_write(port: c_int, data: *const u8, size: usize) -> c_int;
    fn port_flush_input(port: c_int) -> c_int;
    fn port_line(port: c_int, line: &mut PortTiming);
    fn port_timeout(port: c_int);
    fn ports_delay(ms: u32);
    fn esp_timer_get_time() -> i64;
}

pub fn read(port: c_int, data: &mut [u8], wait_ms: u32) -> Option<usize> {
    let size = unsafe { port_read(port, data.as_mut_ptr(), data.len(), wait_ms) };
    usize::try_from(size)
        .ok()
        .filter(|size| *size <= data.len())
}

pub fn write(port: c_int, data: &[u8]) -> bool {
    (unsafe { port_write(port, data.as_ptr(), data.len()) }) == data.len() as c_int
}

// For transparent streams, keep writes within the UART driver's drain-time budget.
pub fn write_stream(port: c_int, mut data: &[u8]) -> bool {
    let mut timing = PortTiming::default();
    unsafe { port_line(port, &mut timing) };
    let line = timing.line();
    while !data.is_empty() {
        let mut count = data.len();
        while count > 1 && !line.allows_write(count) {
            count /= 2;
        }
        if !write(port, &data[..count]) {
            return false;
        }
        data = &data[count..];
    }
    true
}

pub fn flush(port: c_int) -> bool {
    unsafe { port_flush_input(port) == 0 }
}

pub fn delay(ms: u32) {
    unsafe { ports_delay(ms) };
}

#[derive(Debug, Eq, PartialEq)]
pub enum RtuError {
    Unavailable,
    UnknownOutcome,
}

fn wait_for_quiet(port: c_int, gap: u32) -> bool {
    let end = unsafe { esp_timer_get_time() }.saturating_add(i64::from(RTU_BUS_WAIT_MS) * 1_000);
    let mut discard = [0];
    while end.saturating_sub(unsafe { esp_timer_get_time() }) >= i64::from(gap) * 1_000 {
        match read(port, &mut discard, gap) {
            Some(0) => return true,
            Some(_) => (),
            None => return false,
        }
    }
    false
}

fn receive_frame(port: c_int, reply: &mut [u8], gap: u32) -> Option<usize> {
    let (first, rest) = reply.split_first_mut()?;
    if read(port, core::slice::from_mut(first), RTU_FIRST_BYTE_MS)? == 0 {
        unsafe { port_timeout(port) };
        return None;
    }
    let mut received = 1;
    for byte in rest {
        if read(port, core::slice::from_mut(byte), gap)? == 0 {
            return Some(received);
        }
        received += 1;
    }
    // A full buffer is a complete frame only if the bus goes quiet next.
    (read(port, &mut [0], gap) == Some(0)).then_some(received)
}

// The caller holds the RS-232 lease until the response or an ambiguous result.
pub fn exchange_idle(port: c_int, request: &[u8], reply: &mut [u8]) -> Option<usize> {
    if !write(port, request) {
        return None;
    }
    receive_frame(port, reply, EXCHANGE_INTERBYTE_MS)
}

// Call while holding the port mutex. The worker keeps each buffer until the
// synchronous ESP-IDF UART operation returns.
pub fn rtu(
    port: c_int,
    request: &[u8],
    reply: &mut [u8],
    validate: impl FnOnce(&[u8]) -> bool,
) -> Result<usize, RtuError> {
    let mut line = PortTiming::default();
    unsafe { port_line(port, &mut line) };
    let gap = line.rtu_gap_ms();
    if !line.line().allows_write(request.len()) || !flush(port) || !wait_for_quiet(port, gap) {
        return Err(RtuError::Unavailable);
    }
    if write(port, request) {
        if let Some(received) = receive_frame(port, reply, gap) {
            if validate(&reply[..received]) {
                return Ok(received);
            }
        }
    }
    // Hold the UART through the late-response window after an ambiguous exchange.
    delay(RTU_LATE_REPLY_MS);
    flush(port);
    Err(RtuError::UnknownOutcome)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{rtu, PortTiming, RtuError, RTU_BUS_WAIT_MS, RTU_FIRST_BYTE_MS, RTU_LATE_REPLY_MS};
    use std::{cell::RefCell, collections::VecDeque};

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum Event {
        Flush,
        Delay(u32),
        Write(Vec<u8>),
        Read(u32),
        Timeout,
        CrcError,
        VerifiedReply,
    }

    pub(crate) enum Input {
        Quiet,
        Byte(u8),
        Fault,
    }

    #[derive(Default)]
    struct Uart {
        reads: VecDeque<Input>,
        events: Vec<Event>,
        elapsed_us: i64,
        fail_write: bool,
    }

    thread_local! {
        static UART: RefCell<Uart> = RefCell::new(Uart::default());
    }

    const LINE: PortTiming = PortTiming {
        baud: 9_600,
        data_bits: 8,
        parity: 0,
        stop_bits: 1,
    };

    pub(crate) fn input(reads: impl IntoIterator<Item = Input>) {
        UART.with_borrow_mut(|uart| uart.reads.extend(reads));
    }

    pub(crate) fn events() -> Vec<Event> {
        UART.with_borrow_mut(|uart| core::mem::take(&mut uart.events))
    }

    #[no_mangle]
    extern "C" fn esp_timer_get_time() -> i64 {
        UART.with_borrow(|uart| uart.elapsed_us)
    }

    #[no_mangle]
    extern "C" fn port_line(_: i32, out: &mut PortTiming) {
        *out = LINE;
    }

    #[no_mangle]
    extern "C" fn ports_delay(ms: u32) {
        UART.with_borrow_mut(|uart| {
            uart.elapsed_us += i64::from(ms) * 1_000;
            uart.events.push(Event::Delay(ms));
        });
    }

    #[no_mangle]
    extern "C" fn port_flush_input(_: i32) -> i32 {
        UART.with_borrow_mut(|uart| uart.events.push(Event::Flush));
        0
    }

    #[no_mangle]
    unsafe extern "C" fn port_write(_: i32, data: *const u8, size: usize) -> i32 {
        let written = unsafe { core::slice::from_raw_parts(data, size) }.to_vec();
        UART.with_borrow_mut(|uart| {
            uart.events.push(Event::Write(written));
            if uart.fail_write {
                -1
            } else {
                size as i32
            }
        })
    }

    #[no_mangle]
    unsafe extern "C" fn port_read(_: i32, data: *mut u8, size: usize, ms: u32) -> i32 {
        if size != 1 {
            return -1;
        }
        UART.with_borrow_mut(|uart| {
            uart.events.push(Event::Read(ms));
            match uart.reads.pop_front().unwrap_or(Input::Quiet) {
                Input::Byte(byte) => {
                    uart.elapsed_us += 1_000;
                    unsafe { *data = byte };
                    1
                }
                Input::Quiet => {
                    uart.elapsed_us += i64::from(ms) * 1_000;
                    0
                }
                Input::Fault => -1,
            }
        })
    }

    #[no_mangle]
    extern "C" fn port_timeout(_: i32) {
        UART.with_borrow_mut(|uart| uart.events.push(Event::Timeout));
    }

    #[no_mangle]
    extern "C" fn port_crc_error(_: i32) {
        UART.with_borrow_mut(|uart| uart.events.push(Event::CrcError));
    }

    #[no_mangle]
    extern "C" fn port_modbus_reply(_: i32) {
        UART.with_borrow_mut(|uart| uart.events.push(Event::VerifiedReply));
    }

    #[test]
    fn discards_late_bytes_before_transmitting_and_waits_at_the_frame_limit() {
        let request = [0x01, 0x04, 0x00];
        let gap = LINE.rtu_gap_ms();
        let mut reply = [0; 2];
        input([
            Input::Byte(0x77),
            Input::Byte(0x88),
            Input::Quiet,
            Input::Byte(0x01),
            Input::Byte(0x04),
            Input::Quiet,
        ]);
        assert_eq!(rtu(2, &request, &mut reply, |_| true), Ok(2));
        assert_eq!(reply, [0x01, 0x04]);
        assert_eq!(
            events(),
            [
                Event::Flush,
                Event::Read(gap),
                Event::Read(gap),
                Event::Read(gap),
                Event::Write(request.to_vec()),
                Event::Read(RTU_FIRST_BYTE_MS),
                Event::Read(gap),
                Event::Read(gap),
            ]
        );
    }

    #[test]
    fn reports_overflow_timeout_and_io_error_as_ambiguous_without_retransmitting() {
        let request = [1, 4, 0];
        let mut reply = [0; 2];
        for reads in [
            vec![Input::Quiet, Input::Byte(1), Input::Byte(4), Input::Byte(2)],
            vec![Input::Quiet, Input::Quiet],
            vec![Input::Quiet, Input::Byte(1), Input::Fault],
        ] {
            input(reads);
            assert_eq!(
                rtu(2, &request, &mut reply, |_| panic!("invalid frame")),
                Err(RtuError::UnknownOutcome)
            );
            let events = events();
            assert_eq!(
                events
                    .iter()
                    .filter(|e| matches!(e, Event::Write(_)))
                    .count(),
                1
            );
            assert_eq!(
                &events[events.len() - 2..],
                &[Event::Delay(RTU_LATE_REPLY_MS), Event::Flush]
            );
        }

        UART.with_borrow_mut(|uart| uart.fail_write = true);
        assert_eq!(
            rtu(2, &request, &mut reply, |_| panic!("no reply expected")),
            Err(RtuError::UnknownOutcome)
        );
        assert!(!events().contains(&Event::Read(RTU_FIRST_BYTE_MS)));
    }

    #[test]
    fn continuously_busy_bus_is_bounded_and_transmits_nothing() {
        input((0..RTU_BUS_WAIT_MS).map(|_| Input::Byte(0)));
        assert_eq!(
            rtu(2, &[1, 4, 0], &mut [0; 2], |_| true),
            Err(RtuError::Unavailable)
        );
        let events = events();
        assert!(!events.iter().any(|event| matches!(event, Event::Write(_))));
        assert!(events.len() <= RTU_BUS_WAIT_MS as usize);
    }
}
