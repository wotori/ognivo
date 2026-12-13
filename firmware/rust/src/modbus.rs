use core::ffi::c_int;
use gateway_protocol::modbus::{self, Error, Read, MAX_RTU, MAX_TCP, SHT30};

extern "C" {
    fn bus_rtu(port: c_int, tx: *const u8, len: usize, reply: *mut u8, cap: usize) -> i32;
    fn bus_rtu_recover(port: c_int);
    fn board_sample(status: i32, temperature: i16, humidity: u16);
}

fn transfer(req: &Read, frame: &mut [u8; MAX_RTU]) -> Result<usize, u8> {
    let request = req.rtu();
    let n = unsafe {
        bus_rtu(
            2,
            request.as_ptr(),
            request.len(),
            frame.as_mut_ptr(),
            frame.len(),
        )
    };
    if n <= 0 || n as usize > frame.len() {
        return Err(0x0b);
    }
    if req.reply(&frame[..n as usize]).is_err() {
        unsafe { bus_rtu_recover(2) };
        return Err(0x0b);
    }
    Ok(n as usize)
}

#[no_mangle]
pub extern "C" fn ognivo_sample() {
    let mut frame = [0u8; MAX_RTU];
    let reading = transfer(&SHT30, &mut frame)
        .ok()
        .and_then(|len| modbus::sht30_reading(&frame[..len]).ok());
    match reading {
        Some((t, rh)) => unsafe { board_sample(0, t, rh) },
        None => unsafe { board_sample(-1, 0, 0) },
    }
}

// The C adapter supplies a complete six-byte header, then one bounded ADU.
#[no_mangle]
unsafe extern "C" fn ognivo_tcp_length(header: *const u8) -> i32 {
    modbus::tcp_length(core::slice::from_raw_parts(header, 6)).map_or(-1, |x| x as i32)
}

#[no_mangle]
unsafe extern "C" fn ognivo_modbus(
    data: *const u8,
    size: usize,
    out: *mut u8,
    unit: u8,
    bus_ready: bool,
) -> i32 {
    if !(8..=MAX_TCP).contains(&size) {
        return -1;
    }
    let data = core::slice::from_raw_parts(data, size);
    let out = core::slice::from_raw_parts_mut(out, MAX_TCP);
    let exception = |code| [data[6], data[7] | 0x80, code];
    let transaction = u16::from_be_bytes([data[0], data[1]]);
    let mut frame = [0; MAX_RTU];
    let response = match Read::from_tcp(data) {
        Ok((_, req)) if req.unit != unit => modbus::tcp_reply(transaction, &exception(0x0a), out),
        Ok(_) if !bus_ready => modbus::tcp_reply(transaction, &exception(0x06), out),
        Ok((_, req)) => match transfer(&req, &mut frame) {
            Ok(n) => modbus::tcp_reply(transaction, &frame[..n - 2], out),
            Err(code) => modbus::tcp_reply(transaction, &exception(code), out),
        },
        Err(Error::Unit) => modbus::tcp_reply(transaction, &exception(0x0a), out),
        Err(Error::Function) => modbus::tcp_reply(transaction, &exception(1), out),
        Err(_) => modbus::tcp_reply(transaction, &exception(3), out),
    };
    response.map_or(-1, |x| x as i32)
}
