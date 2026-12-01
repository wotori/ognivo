use crate::{serial_io, settings::settings_permit, telemetry};
use core::ffi::c_int;
use gateway_protocol::modbus::{self, Error, Read, MAX_RTU, MAX_TCP, SHT30};

extern "C" {
    fn port_crc_error(port: c_int);
    fn port_modbus_reply(port: c_int);
    fn board_sample(status: i32, temperature: i16, humidity: u16);
}

pub fn record_reply(result: Result<&[u8], Error>) -> Result<&[u8], Error> {
    match result {
        Ok(_) => unsafe { port_modbus_reply(2) },
        Err(Error::Crc) => unsafe { port_crc_error(2) },
        Err(_) => (),
    }
    result
}

fn transfer(req: &Read, frame: &mut [u8; MAX_RTU]) -> Result<usize, u8> {
    let request = req.rtu();
    let n = serial_io::rtu(2, &request, frame).ok_or(0x0b_u8)?;
    record_reply(req.reply(&frame[..n])).map_err(|_| 0x0b_u8)?;
    Ok(n)
}

pub fn sample() {
    let mut frame = [0u8; MAX_RTU];
    let reading = transfer(&SHT30, &mut frame)
        .ok()
        .and_then(|len| modbus::sht30_reading(&frame[..len]).ok());
    telemetry::sample(reading);
    let (status, t, rh) = reading.map_or((-1, 0, 0), |(t, rh)| (0, t, rh));
    unsafe { board_sample(status, t, rh) };
}

fn permitted_read_range(request: &Read) -> bool {
    settings_permit(
        request.unit,
        request.function,
        request.first,
        request.first + (request.count - 1),
    )
}

pub fn tcp_reply(data: &[u8], out: &mut [u8; MAX_TCP]) -> Option<usize> {
    if !(8..=MAX_TCP).contains(&data.len()) {
        return None;
    }
    let exception = |code| [data[6], data[7] | 0x80, code];
    let transaction = u16::from_be_bytes([data[0], data[1]]);
    let mut frame = [0; MAX_RTU];
    let response = match Read::from_tcp(data) {
        Ok((_, req)) if permitted_read_range(&req) => match transfer(&req, &mut frame) {
            Ok(n) => modbus::tcp_reply(transaction, &frame[..n - 2], out),
            Err(code) => modbus::tcp_reply(transaction, &exception(code), out),
        },
        Ok(_) | Err(Error::Unit) => modbus::tcp_reply(transaction, &exception(0x0a), out),
        Err(Error::Function) => match gateway_protocol::write::Write::from_tcp(data) {
            Ok(write) if settings_permit(write.unit, write.function, write.first, write.last) => {
                let mut tx = [0; MAX_RTU];
                let len = write.rtu(&mut tx);
                let reply = serial_io::rtu(2, &tx[..len], &mut frame)
                    .and_then(|got| record_reply(write.reply(&frame[..got])).ok());
                match reply {
                    Some(payload) => modbus::tcp_reply(transaction, payload, out),
                    None => modbus::tcp_reply(transaction, &exception(0x0b), out),
                }
            }
            Ok(_) | Err(Error::Function) => modbus::tcp_reply(transaction, &exception(1), out),
            Err(_) => modbus::tcp_reply(transaction, &exception(3), out),
        },
        Err(_) => modbus::tcp_reply(transaction, &exception(3), out),
    };
    response.ok()
}

pub fn permitted_read(bytes: &[u8]) -> Option<Read> {
    let &[unit, function, first_hi, first_lo, count_hi, count_lo, _, _] = bytes else {
        return None;
    };
    let request = Read::checked(
        unit,
        function,
        u16::from_be_bytes([first_hi, first_lo]),
        u16::from_be_bytes([count_hi, count_lo]),
    )
    .ok()?;
    (permitted_read_range(&request) && modbus::crc16(&bytes[..6]).to_le_bytes() == bytes[6..])
        .then_some(request)
}
