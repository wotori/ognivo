use core::ffi::c_int;
use gateway_core::serial::{LineTiming, RTU_FIRST_BYTE_MS};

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

// Call while holding the port mutex. The worker keeps each buffer until the
// synchronous ESP-IDF UART operation returns.
pub fn rtu(port: c_int, request: &[u8], reply: &mut [u8]) -> Option<usize> {
    let (first, rest) = reply.split_first_mut()?;
    if !flush(port) {
        return None;
    }
    let mut line = PortTiming::default();
    unsafe { port_line(port, &mut line) };
    let gap = line.rtu_gap_ms();
    delay(gap);
    if !write(port, request) {
        return None;
    }
    if read(port, core::slice::from_mut(first), RTU_FIRST_BYTE_MS) != Some(1) {
        unsafe { port_timeout(port) };
        delay(500);
        flush(port);
        return None;
    }
    let mut received = 1;
    for byte in rest {
        if read(port, core::slice::from_mut(byte), gap) != Some(1) {
            break;
        }
        received += 1;
    }
    Some(received)
}

#[cfg(test)]
mod tests {
    use super::{rtu, PortTiming, RTU_FIRST_BYTE_MS};
    use std::{collections::VecDeque, sync::Mutex};

    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Flush,
        Delay(u32),
        Write(Vec<u8>),
        Read(u32),
        Timeout,
    }

    static EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());
    static REPLY: Mutex<VecDeque<u8>> = Mutex::new(VecDeque::new());
    const LINE: PortTiming = PortTiming {
        baud: 9_600,
        data_bits: 8,
        parity: 0,
        stop_bits: 1,
    };

    #[no_mangle]
    extern "C" fn port_line(_: i32, out: &mut PortTiming) {
        *out = LINE;
    }

    #[no_mangle]
    extern "C" fn ports_delay(ms: u32) {
        EVENTS.lock().unwrap().push(Event::Delay(ms));
    }

    #[no_mangle]
    extern "C" fn port_flush_input(_: i32) -> i32 {
        EVENTS.lock().unwrap().push(Event::Flush);
        0
    }

    #[no_mangle]
    unsafe extern "C" fn port_write(_: i32, data: *const u8, size: usize) -> i32 {
        let written = core::slice::from_raw_parts(data, size).to_vec();
        EVENTS.lock().unwrap().push(Event::Write(written));
        size as i32
    }

    #[no_mangle]
    unsafe extern "C" fn port_read(_: i32, data: *mut u8, size: usize, ms: u32) -> i32 {
        EVENTS.lock().unwrap().push(Event::Read(ms));
        if size == 1 {
            if let Some(byte) = REPLY.lock().unwrap().pop_front() {
                *data = byte;
                return 1;
            }
        }
        0
    }

    #[no_mangle]
    extern "C" fn port_timeout(_: i32) {
        EVENTS.lock().unwrap().push(Event::Timeout);
    }

    #[test]
    fn rtu_observes_silence_caps_the_reply_and_drains_on_timeout() {
        let request = [0x01, 0x04, 0x00];
        let gap = LINE.rtu_gap_ms();
        let mut reply = [0; 2];
        REPLY.lock().unwrap().extend([0x01, 0x04, 0x02]);
        assert_eq!(rtu(2, &request, &mut reply), Some(2));
        assert_eq!(reply, [0x01, 0x04]);
        assert_eq!(REPLY.lock().unwrap().pop_front(), Some(0x02));
        assert_eq!(
            core::mem::take(&mut *EVENTS.lock().unwrap()),
            [
                Event::Flush,
                Event::Delay(gap),
                Event::Write(request.to_vec()),
                Event::Read(RTU_FIRST_BYTE_MS),
                Event::Read(gap),
            ]
        );

        assert_eq!(rtu(2, &request, &mut reply), None);
        assert_eq!(
            core::mem::take(&mut *EVENTS.lock().unwrap()),
            [
                Event::Flush,
                Event::Delay(gap),
                Event::Write(request.to_vec()),
                Event::Read(RTU_FIRST_BYTE_MS),
                Event::Timeout,
                Event::Delay(500),
                Event::Flush,
            ]
        );
    }
}
