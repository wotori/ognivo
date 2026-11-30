use crate::modbus::{crc16, tcp_length, Error, MAX_RTU};

#[derive(Debug)]
pub struct Write<'a> {
    pub unit: u8,
    pub function: u8,
    pub first: u16,
    pub last: u16,
    body: &'a [u8],
}
impl<'a> Write<'a> {
    pub fn from_tcp(frame: &'a [u8]) -> Result<Self, Error> {
        if frame.len() != tcp_length(frame)? || frame.len() < 12 {
            return Err(Error::Length);
        }
        let b = &frame[6..];
        let first = u16::from_be_bytes([b[2], b[3]]);
        if !(1..=247).contains(&b[0]) {
            return Err(Error::Unit);
        }
        let value = u16::from_be_bytes([b[4], b[5]]);
        let count = match b[1] {
            5 | 6 if b.len() == 6 => {
                if b[1] == 5 && !matches!(value, 0 | 0xff00) {
                    return Err(Error::Value);
                }
                1
            }
            15 | 16 if b.len() >= 7 => {
                let (max, bytes) = if b[1] == 15 {
                    (1968, usize::from(value).div_ceil(8))
                } else {
                    (123, usize::from(value) * 2)
                };
                if value == 0 || value > max || b.len() != 7 + bytes || b[6] as usize != bytes {
                    return Err(Error::Length);
                }
                value
            }
            5 | 6 | 15 | 16 => return Err(Error::Length),
            _ => return Err(Error::Function),
        };
        Ok(Self {
            unit: b[0],
            function: b[1],
            first,
            last: first.checked_add(count - 1).ok_or(Error::Value)?,
            body: b,
        })
    }
    pub fn rtu(&self, out: &mut [u8; MAX_RTU]) -> usize {
        let n = self.body.len();
        out[..n].copy_from_slice(self.body);
        let crc = crc16(self.body).to_le_bytes();
        out[n..n + 2].copy_from_slice(&crc);
        n + 2
    }
    pub fn reply<'b>(&self, frame: &'b [u8]) -> Result<&'b [u8], Error> {
        if !matches!(frame.len(), 5 | 8) {
            return Err(Error::Length);
        }
        let n = frame.len() - 2;
        if crc16(&frame[..n]).to_le_bytes() != frame[n..] {
            return Err(Error::Crc);
        }
        if (n == 3 && frame[0] == self.unit && frame[1] == (self.function | 0x80))
            || (n == 6 && frame[..6] == self.body[..6])
        {
            Ok(&frame[..n])
        } else {
            Err(Error::Mismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn multiple_registers_cover_every_address() {
        let mut f = [0, 1, 0, 0, 0, 11, 2, 16, 0, 20, 0, 2, 4, 0, 1, 0, 2];
        let req = Write::from_tcp(&f).unwrap();
        assert_eq!((req.first, req.last), (20, 21));
        let mut r = [0; MAX_RTU];
        assert_eq!(req.rtu(&mut r), 13);
        let mut ack = [2, 16, 0, 20, 0, 2, 0, 0];
        let crc = crc16(&ack[..6]);
        ack[6..].copy_from_slice(&crc.to_le_bytes());
        assert!(req.reply(&ack).is_ok());
        f[12] = 2;
        assert!(Write::from_tcp(&f).is_err());
        f[12] = 4;
        f[8] = 255;
        f[9] = 255;
        assert_eq!(Write::from_tcp(&f).unwrap_err(), Error::Value);
    }
}
