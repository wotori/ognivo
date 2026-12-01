//! Modbus TCP framing and RTU conversion for one outstanding request per UART.
pub const MAX_RTU: usize = 256;
pub const MAX_TCP: usize = 260;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Length,
    Protocol,
    Unit,
    Function,
    Value,
    Crc,
    Mismatch,
}

pub fn crc16(data: &[u8]) -> u16 {
    let mut crc = 0xffffu16;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 0 {
                crc >> 1
            } else {
                (crc >> 1) ^ 0xa001
            };
        }
    }
    crc
}

pub fn tcp_length(header: &[u8]) -> Result<usize, Error> {
    if header.len() < 6 {
        return Err(Error::Length);
    }
    if header[2..4] != [0, 0] {
        return Err(Error::Protocol);
    }
    let len = usize::from(u16::from_be_bytes([header[4], header[5]]));
    if !(2..=254).contains(&len) {
        return Err(Error::Length);
    }
    Ok(6 + len)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Read {
    pub unit: u8,
    pub function: u8,
    pub first: u16,
    pub count: u16,
}

impl Read {
    pub fn checked(unit: u8, function: u8, first: u16, count: u16) -> Result<Self, Error> {
        if !(1..=247).contains(&unit) {
            return Err(Error::Unit);
        }
        if !matches!(function, 1..=4) {
            return Err(Error::Function);
        }
        let max = if function <= 2 { 2000 } else { 125 };
        if count == 0 || count > max || first.checked_add(count - 1).is_none() {
            return Err(Error::Value);
        }
        Ok(Self {
            unit,
            function,
            first,
            count,
        })
    }
    pub fn from_tcp(data: &[u8]) -> Result<(u16, Self), Error> {
        let length = tcp_length(data)?;
        if data.len() != length {
            return Err(Error::Length);
        }
        if !matches!(data[7], 1..=4) {
            return Err(Error::Function);
        }
        if length != 12 {
            return Err(Error::Length);
        }
        Ok((
            u16::from_be_bytes([data[0], data[1]]),
            Self::checked(
                data[6],
                data[7],
                u16::from_be_bytes([data[8], data[9]]),
                u16::from_be_bytes([data[10], data[11]]),
            )?,
        ))
    }
    pub fn from_rtu(data: &[u8]) -> Result<Self, Error> {
        let [unit, function, first_hi, first_lo, count_hi, count_lo, crc_lo, crc_hi] = data else {
            return Err(Error::Length);
        };
        if crc16(&data[..6]).to_le_bytes() != [*crc_lo, *crc_hi] {
            return Err(Error::Crc);
        }
        Self::checked(
            *unit,
            *function,
            u16::from_be_bytes([*first_hi, *first_lo]),
            u16::from_be_bytes([*count_hi, *count_lo]),
        )
    }
    pub fn rtu(&self) -> [u8; 8] {
        let mut msg = [self.unit, self.function, 0, 0, 0, 0, 0, 0];
        msg[2..4].copy_from_slice(&self.first.to_be_bytes());
        msg[4..6].copy_from_slice(&self.count.to_be_bytes());
        let crc = crc16(&msg[..6]);
        msg[6..].copy_from_slice(&crc.to_le_bytes());
        msg
    }
    pub fn reply<'a>(&self, frame: &'a [u8]) -> Result<&'a [u8], Error> {
        if !(5..=MAX_RTU).contains(&frame.len()) {
            return Err(Error::Length);
        }
        let end = frame.len() - 2;
        if crc16(&frame[..end]).to_le_bytes() != frame[end..] {
            return Err(Error::Crc);
        }
        if frame[0] != self.unit {
            return Err(Error::Mismatch);
        }
        if frame[1] == self.function | 0x80 && frame.len() == 5 {
            return Ok(&frame[..end]);
        }
        if frame[1] != self.function {
            return Err(Error::Mismatch);
        }
        let bytes = if self.function <= 2 {
            self.count.div_ceil(8)
        } else {
            self.count * 2
        };
        if u16::from(frame[2]) != bytes || frame.len() != usize::from(bytes) + 5 {
            return Err(Error::Length);
        }
        Ok(&frame[..end])
    }
}

pub fn tcp_reply(transaction: u16, unit_pdu: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    let len = unit_pdu.len();
    if !(2..=254).contains(&len) || output.len() < len + 6 {
        return Err(Error::Length);
    }
    output[..2].copy_from_slice(&transaction.to_be_bytes());
    output[2..4].fill(0);
    output[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    output[6..6 + len].copy_from_slice(unit_pdu);
    Ok(6 + len)
}

pub const SHT30: Read = Read {
    unit: 1,
    function: 4,
    first: 0,
    count: 2,
};
pub fn sht30_reading(frame: &[u8]) -> Result<(i16, u16), Error> {
    let data = SHT30.reply(frame)?;
    if data.len() != 7 {
        return Err(Error::Mismatch);
    }
    let temp = u16::from_be_bytes([data[3], data[4]]);
    let humidity = u16::from_be_bytes([data[5], data[6]]);
    let value = if temp >= 10000 {
        -i32::from(temp - 10000)
    } else {
        i32::from(temp)
    };
    if !(-400..=1250).contains(&value) || humidity > 1000 {
        return Err(Error::Value);
    }
    Ok((value as i16, humidity))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixture_and_negative_temperature() {
        assert_eq!(crc16(b"123456789"), 0x4b37);
        assert_eq!(SHT30.rtu(), [1, 4, 0, 0, 0, 2, 0x71, 0xcb]);
        let mut request = SHT30.rtu();
        assert_eq!(Read::from_rtu(&request), Ok(SHT30));
        request[7] ^= 1;
        assert_eq!(Read::from_rtu(&request), Err(Error::Crc));
        let mut r = [1, 4, 4, 0x27, 0x21, 0x02, 0x18, 0, 0];
        let crc = crc16(&r[..7]);
        r[7..].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(sht30_reading(&r), Ok((-17, 536)));
        r[6] ^= 1;
        assert_eq!(SHT30.reply(&r), Err(Error::Crc));
    }
    #[test]
    fn preserves_tid_and_exception() {
        let req = [1, 2, 0, 0, 0, 6, 1, 4, 0, 0, 0, 2];
        assert_eq!(Read::from_tcp(&req), Ok((258, SHT30)));
        assert_eq!(tcp_length(&req[..5]), Err(Error::Length));
        assert_eq!(tcp_length(&[0, 1, 0, 1, 0, 6]), Err(Error::Protocol));
        let mut out = [0; MAX_TCP];
        let mut r = [1, 0x84, 2, 0, 0];
        let crc = crc16(&r[..3]);
        r[3..].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(tcp_reply(258, SHT30.reply(&r).unwrap(), &mut out), Ok(9));
        assert_eq!(out[..9], [1, 2, 0, 0, 0, 3, 1, 0x84, 2]);
    }
    #[test]
    fn rejects_broadcast_write_wrap_and_oversize() {
        assert_eq!(tcp_length(&[0, 0, 0, 0, 0, 254]), Ok(MAX_TCP));
        assert_eq!(tcp_length(&[0, 0, 0, 0, 0, 255]), Err(Error::Length));
        assert_eq!(Read::checked(0, 4, 0, 1), Err(Error::Unit));
        assert_eq!(Read::checked(1, 16, 0, 1), Err(Error::Function));
        assert_eq!(Read::checked(1, 4, 65535, 2), Err(Error::Value));
        assert_eq!(tcp_length(&[0, 0, 0, 0, 1, 0]), Err(Error::Length));
    }
}
