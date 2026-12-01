use crate::{
    serial_io::{self, RtuError},
    settings::settings_permit,
    telemetry,
};
use core::ffi::c_int;
use gateway_protocol::modbus::{self, Error, Read, MAX_RTU, MAX_TCP, SHT30};

pub const PATH_UNAVAILABLE: u8 = 0x0a;
const TARGET_NO_RESPONSE: u8 = 0x0b;

extern "C" {
    fn port_crc_error(port: c_int);
    fn port_modbus_reply(port: c_int);
    fn board_sample(status: i32, temperature: i16, humidity: u16);
}

fn transfer(
    bytes: &[u8],
    reply: &mut [u8; MAX_RTU],
    validate: impl FnOnce(&[u8]) -> Result<(), Error>,
) -> Result<usize, RtuError> {
    serial_io::rtu(2, bytes, reply, |frame| match validate(frame) {
        Ok(()) => {
            unsafe { port_modbus_reply(2) };
            true
        }
        Err(error) => {
            if error == Error::Crc {
                unsafe { port_crc_error(2) };
            }
            false
        }
    })
}

pub fn read_rtu(req: &Read, frame: &mut [u8; MAX_RTU]) -> Result<usize, RtuError> {
    transfer(&req.rtu(), frame, |reply| req.reply(reply).map(|_| ()))
}

pub fn sample() {
    let mut frame = [0u8; MAX_RTU];
    let reading = read_rtu(&SHT30, &mut frame)
        .ok()
        .and_then(|len| modbus::sht30_reading(&frame[..len]).ok());
    telemetry::sample(reading);
    let (status, t, rh) = reading.map_or((-1, 0, 0), |(t, rh)| (0, t, rh));
    unsafe { board_sample(status, t, rh) };
}

fn permitted_read_range(request: &Read, permit: impl FnOnce(u8, u8, u16, u16) -> bool) -> bool {
    permit(
        request.unit,
        request.function,
        request.first,
        request.first + (request.count - 1),
    )
}

pub fn tcp_exception(data: &[u8], code: u8, out: &mut [u8; MAX_TCP]) -> Option<usize> {
    let transaction = u16::from_be_bytes([*data.first()?, *data.get(1)?]);
    let exception = [*data.get(6)?, *data.get(7)? | 0x80, code];
    modbus::tcp_reply(transaction, &exception, out).ok()
}

fn gateway_exception(error: RtuError) -> u8 {
    match error {
        RtuError::Unavailable => PATH_UNAVAILABLE,
        RtuError::UnknownOutcome => TARGET_NO_RESPONSE,
    }
}

pub fn tcp_reply(data: &[u8], out: &mut [u8; MAX_TCP]) -> Option<usize> {
    tcp_reply_using(data, out, settings_permit)
}

fn tcp_reply_using(
    data: &[u8],
    out: &mut [u8; MAX_TCP],
    permit: impl Fn(u8, u8, u16, u16) -> bool,
) -> Option<usize> {
    if !(8..=MAX_TCP).contains(&data.len()) {
        return None;
    }
    let transaction = u16::from_be_bytes([data[0], data[1]]);
    let mut frame = [0; MAX_RTU];
    let response = match Read::from_tcp(data) {
        Ok((_, req)) if permitted_read_range(&req, &permit) => read_rtu(&req, &mut frame),
        Ok(_) | Err(Error::Unit) => return tcp_exception(data, PATH_UNAVAILABLE, out),
        Err(Error::Function) => match gateway_protocol::write::Write::from_tcp(data) {
            Ok(write) if permit(write.unit, write.function, write.first, write.last) => {
                let mut tx = [0; MAX_RTU];
                let len = write.rtu(&mut tx);
                transfer(&tx[..len], &mut frame, |reply| {
                    write.reply(reply).map(|_| ())
                })
            }
            Ok(_) | Err(Error::Function) => return tcp_exception(data, 1, out),
            Err(_) => return tcp_exception(data, 3, out),
        },
        Err(_) => return tcp_exception(data, 3, out),
    };
    match response {
        Ok(n) => modbus::tcp_reply(transaction, &frame[..n - 2], out).ok(),
        Err(error) => tcp_exception(data, gateway_exception(error), out),
    }
}

pub fn permitted_read(bytes: &[u8]) -> Option<Read> {
    let request = Read::from_rtu(bytes).ok()?;
    permitted_read_range(&request, settings_permit).then_some(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serial_io::tests::{events, input, Event, Input};

    fn rtu_reply(body: &[u8]) -> Vec<u8> {
        let mut frame = body.to_vec();
        frame.extend(modbus::crc16(body).to_le_bytes());
        frame
    }

    fn receive(frame: &[u8]) {
        input([Input::Quiet]);
        input(frame.iter().copied().map(Input::Byte));
        input([Input::Quiet]);
    }

    #[test]
    fn shared_read_verifies_unit_crc_and_length_before_recording_a_reply() {
        let mut out = [0; MAX_RTU];
        let mut bad_crc = rtu_reply(&[1, 4, 4, 0, 15, 0, 20]);
        bad_crc[4] ^= 1;
        for frame in [
            rtu_reply(&[2, 4, 4, 0, 15, 0, 20]),
            rtu_reply(&[1, 3, 4, 0, 15, 0, 20]),
            rtu_reply(&[1, 4, 2, 0, 15]),
            bad_crc.clone(),
        ] {
            receive(&frame);
            assert_eq!(read_rtu(&SHT30, &mut out), Err(RtuError::UnknownOutcome));
            let events = events();
            assert!(!events.contains(&Event::VerifiedReply));
            assert_eq!(events.contains(&Event::CrcError), frame == bad_crc);
            assert_eq!(events.last(), Some(&Event::Flush));
        }
        let exception = rtu_reply(&[1, 0x84, 2]);
        receive(&exception);
        assert_eq!(read_rtu(&SHT30, &mut out), Ok(exception.len()));
        assert_eq!(&out[..exception.len()], exception);
        assert!(events().contains(&Event::VerifiedReply));
    }

    #[test]
    fn accepts_maximum_read_register_response_and_rejects_a_continued_frame() {
        let read = Read::checked(1, 3, 0, 125).unwrap();
        let mut body = [0; 253];
        body[..3].copy_from_slice(&[1, 3, 250]);
        let mut frame = rtu_reply(&body);
        assert_eq!(frame.len(), 255);
        let mut out = [0; MAX_RTU];

        receive(&frame);
        assert_eq!(read_rtu(&read, &mut out), Ok(255));
        assert!(events().contains(&Event::VerifiedReply));

        frame.extend([0xaa, 0xbb]);
        input([Input::Quiet]);
        input(frame.into_iter().map(Input::Byte));
        assert_eq!(read_rtu(&read, &mut out), Err(RtuError::UnknownOutcome));
        assert!(!events().contains(&Event::VerifiedReply));
    }

    #[test]
    fn tcp_preserves_transaction_id_and_only_sends_an_explicitly_permitted_write_once() {
        let write = [0xa1, 0x25, 0, 0, 0, 6, 1, 6, 0, 20, 0, 42];
        let mut out = [0; MAX_TCP];
        let policy = |unit, function, first, last| (unit, function, first, last) == (1, 6, 20, 20);

        assert_eq!(
            tcp_reply_using(&write, &mut out, |_, _, _, _| false),
            Some(9)
        );
        assert_eq!(&out[..9], &[0xa1, 0x25, 0, 0, 0, 3, 1, 0x86, 1]);
        assert!(events().is_empty());

        receive(&rtu_reply(&[1, 6, 0, 20, 0, 41]));
        assert_eq!(tcp_reply_using(&write, &mut out, policy), Some(9));
        assert_eq!(
            &out[..9],
            &[0xa1, 0x25, 0, 0, 0, 3, 1, 0x86, TARGET_NO_RESPONSE]
        );
        let sent = events();
        assert_eq!(
            sent.iter().filter(|e| matches!(e, Event::Write(_))).count(),
            1
        );
        assert!(!sent.contains(&Event::VerifiedReply));

        receive(&rtu_reply(&write[6..]));
        assert_eq!(tcp_reply_using(&write, &mut out, policy), Some(write.len()));
        assert_eq!(&out[..write.len()], &write);
        assert!(events().contains(&Event::VerifiedReply));

        assert_eq!(tcp_exception(&write, PATH_UNAVAILABLE, &mut out), Some(9));
        assert_eq!(
            &out[..9],
            &[0xa1, 0x25, 0, 0, 0, 3, 1, 0x86, PATH_UNAVAILABLE]
        );
    }
}
