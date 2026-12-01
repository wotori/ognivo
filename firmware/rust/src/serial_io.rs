use core::ffi::c_int;
use gateway_core::{
    connection::{Parity, RawSerial, SerialFormat},
    serial::{LineTiming, EXCHANGE_INTERBYTE_MS, RTU_FIRST_BYTE_MS},
};

const RTU_BUS_WAIT_MS: u32 = 500;
const RTU_LATE_REPLY_MS: u32 = 500;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub struct PortTiming {
    baud: u32,
    data_bits: u8,
    parity: u8,
    stop_bits: u8,
}

impl PortTiming {
    pub const fn new(baud: u32, data_bits: u8, parity: u8, stop_bits: u8) -> Self {
        Self {
            baud,
            data_bits,
            parity,
            stop_bits,
        }
    }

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

impl From<SerialFormat> for PortTiming {
    fn from(format: SerialFormat) -> Self {
        Self::new(
            format.baud_rate,
            format.data_bits,
            match format.parity {
                Parity::None => 0,
                Parity::Odd => 1,
                Parity::Even => 2,
            },
            format.stop_bits,
        )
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
    fn port_configure(port: c_int, baud: u32, bits: u8, parity: u8, stop: u8) -> bool;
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

fn configure(port: c_int, timing: PortTiming) -> bool {
    unsafe {
        port_configure(
            port,
            timing.baud,
            timing.data_bits,
            timing.parity,
            timing.stop_bits,
        )
    }
}

pub fn configure_base(port: c_int, timing: PortTiming) -> bool {
    let ready = configure(port, timing) && flush(port);
    crate::port_access::set_line_healthy(port, ready);
    ready
}

// The caller owns the port until this guard restores the physical configuration.
pub struct ProfileLine {
    port: c_int,
    baseline: PortTiming,
    active: Option<PortTiming>,
    rx: PortTiming,
    tx: PortTiming,
}

impl ProfileLine {
    pub fn open(port: c_int, format: RawSerial) -> Option<Self> {
        let mut baseline = PortTiming::default();
        unsafe { port_line(port, &mut baseline) };
        let mut line = Self {
            port,
            baseline,
            active: Some(baseline),
            rx: format.rx.into(),
            tx: format.tx.into(),
        };
        let configured = line.select(line.rx);
        configured.then_some(line)
    }

    fn select(&mut self, timing: PortTiming) -> bool {
        if self.active == Some(timing) {
            return true;
        }
        self.active = None;
        if !configure(self.port, timing) {
            return false;
        }
        self.active = Some(timing);
        true
    }

    pub fn write(&mut self, data: &[u8]) -> bool {
        self.select(self.tx) && write_stream(self.port, data) && self.select(self.rx)
    }
}

impl Drop for ProfileLine {
    fn drop(&mut self) {
        if self.active != Some(self.baseline) && !configure_base(self.port, self.baseline) {
            crate::diagnostics::diag_event(4, false);
        }
    }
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
    use super::{
        configure_base, rtu, PortTiming, ProfileLine, RtuError, RTU_BUS_WAIT_MS, RTU_FIRST_BYTE_MS,
        RTU_LATE_REPLY_MS,
    };
    use crate::port_access::{tests::SCENARIO, Lease, Maintenance};
    use gateway_core::connection::{Parity, RawSerial, SerialFormat};
    use std::{cell::RefCell, collections::VecDeque};

    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum Event {
        Flush,
        Delay(u32),
        Write(Vec<u8>),
        Configure(PortTiming),
        Read(u32),
        Timeout,
        CrcError,
        VerifiedReply,
    }

    pub(crate) enum Input {
        Quiet,
        Byte(u8),
        Chunk(Vec<u8>),
        Fault,
    }

    #[derive(Default)]
    struct Uart {
        reads: VecDeque<Input>,
        events: Vec<Event>,
        elapsed_us: i64,
        fail_write: bool,
        line: PortTiming,
        fail_configure: bool,
    }

    thread_local! {
        static UART: RefCell<Uart> = RefCell::new(Uart { line: LINE, ..Uart::default() });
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
        *out = UART.with_borrow(|uart| uart.line);
    }

    #[no_mangle]
    extern "C" fn port_configure(_: i32, baud: u32, bits: u8, parity: u8, stop: u8) -> bool {
        let timing = PortTiming::new(baud, bits, parity, stop);
        UART.with_borrow_mut(|uart| {
            uart.events.push(Event::Configure(timing));
            if uart.fail_configure {
                return false;
            }
            uart.line = timing;
            true
        })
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
        if size == 0 {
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
                Input::Chunk(bytes) => {
                    let count = size.min(bytes.len());
                    let (read, remaining) = bytes.split_at(count);
                    unsafe { core::slice::from_raw_parts_mut(data, count) }.copy_from_slice(read);
                    if !remaining.is_empty() {
                        uart.reads.push_front(Input::Chunk(remaining.to_vec()));
                    }
                    count as i32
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
    fn raw_profile_switches_direction_and_restores_the_line_before_releasing_it() {
        let _scenario = SCENARIO.lock().unwrap();
        let rx = SerialFormat {
            baud_rate: 4_800,
            data_bits: 7,
            parity: Parity::Even,
            stop_bits: 2,
        };
        let tx = SerialFormat {
            baud_rate: 19_200,
            data_bits: 8,
            parity: Parity::Odd,
            stop_bits: 1,
        };
        let format = RawSerial { rx, tx };
        {
            let _lease = Lease::acquire(1, 0).unwrap();
            let mut profile = ProfileLine::open(1, format).unwrap();
            assert!(profile.write(&[1, 2]));
        }
        assert_eq!(
            events(),
            [
                Event::Configure(rx.into()),
                Event::Configure(tx.into()),
                Event::Write(vec![1, 2]),
                Event::Configure(rx.into()),
                Event::Configure(LINE),
                Event::Flush,
            ]
        );

        {
            let _lease = Lease::acquire(1, 0).unwrap();
            let mut profile = ProfileLine::open(1, format).unwrap();
            UART.with_borrow_mut(|uart| uart.fail_write = true);
            assert!(!profile.write(&[3]));
            UART.with_borrow_mut(|uart| uart.fail_configure = true);
        }
        assert_eq!(
            events(),
            [
                Event::Configure(rx.into()),
                Event::Configure(tx.into()),
                Event::Write(vec![3]),
                Event::Configure(LINE),
            ]
        );
        assert!(Lease::acquire(1, 0).is_none());
        assert!(Lease::acquire(2, 0).is_some());
        {
            let _maintenance = Maintenance::acquire(0).unwrap();
            UART.with_borrow_mut(|uart| {
                uart.fail_configure = false;
                uart.fail_write = false;
            });
            assert!(configure_base(1, LINE));
        }
        assert!(Lease::acquire(1, 0).is_some());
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
