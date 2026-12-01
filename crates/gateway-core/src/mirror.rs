//! A bounded stream of completed UART frames shared by independent TCP consumers.
use crate::connection::MAX_RAW_FRAME;
use alloc::vec::Vec;

const HEADER_BYTES: usize = size_of::<u16>();
const LARGE_FRAMES: usize = 4;
// Keep room for the end marker after a full window of maximum-sized frames.
const CAPACITY: usize = LARGE_FRAMES * (HEADER_BYTES + MAX_RAW_FRAME) + HEADER_BYTES;

pub struct Frames {
    bytes: Vec<u8>,
    end: Cursor,
}

#[derive(Clone, Copy)]
pub struct Cursor {
    offset: usize,
    total: u64,
}

impl Cursor {
    fn advance(&mut self, count: usize) {
        self.offset = (self.offset + count) % CAPACITY;
        self.total = self.total.wrapping_add(count as u64);
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Gap {
    Lagged,
    Ended,
}

impl Frames {
    pub fn allocate() -> Option<Self> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(CAPACITY).ok()?;
        bytes.resize(CAPACITY, 0);
        Some(Self {
            bytes,
            end: Cursor {
                offset: 0,
                total: 0,
            },
        })
    }

    pub fn cursor(&self) -> Cursor {
        self.end
    }

    pub fn publish(&mut self, packet: &[u8]) {
        if packet.is_empty() || packet.len() > MAX_RAW_FRAME {
            return;
        }
        self.append(&(packet.len() as u16).to_le_bytes());
        self.append(packet);
    }

    pub fn end_source(&mut self) {
        // A zero length is reserved for the boundary between UART sessions.
        self.append(&0u16.to_le_bytes());
    }

    fn append(&mut self, bytes: &[u8]) {
        let offset = self.end.offset;
        let (head, tail) = bytes.split_at(bytes.len().min(CAPACITY - offset));
        self.bytes[offset..offset + head.len()].copy_from_slice(head);
        self.bytes[..tail.len()].copy_from_slice(tail);
        self.end.advance(bytes.len());
    }

    fn read(&self, cursor: &mut Cursor, out: &mut [u8]) {
        let offset = cursor.offset;
        let count = out.len();
        let (head, tail) = out.split_at_mut(count.min(CAPACITY - offset));
        head.copy_from_slice(&self.bytes[offset..offset + head.len()]);
        tail.copy_from_slice(&self.bytes[..tail.len()]);
        cursor.advance(count);
    }

    pub fn copy_next(
        &self,
        cursor: &mut Cursor,
        out: &mut [u8; MAX_RAW_FRAME],
    ) -> Result<Option<usize>, Gap> {
        let pending = self.end.total.wrapping_sub(cursor.total);
        if pending == 0 {
            return Ok(None);
        }
        if pending < HEADER_BYTES as u64 || pending > CAPACITY as u64 {
            return Err(Gap::Lagged);
        }
        let mut next = *cursor;
        let mut length = [0; HEADER_BYTES];
        self.read(&mut next, &mut length);
        let length = usize::from(u16::from_le_bytes(length));
        if length == 0 {
            return Err(Gap::Ended);
        }
        if length > MAX_RAW_FRAME || (HEADER_BYTES + length) as u64 > pending {
            return Err(Gap::Lagged);
        }
        self.read(&mut next, &mut out[..length]);
        *cursor = next;
        Ok(Some(length))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitors_read_independently_without_backpressure_on_the_source() {
        let mut feed = Frames::allocate().unwrap();
        let mut active = feed.cursor();
        let mut slow = feed.cursor();
        let mut out = [0; MAX_RAW_FRAME];
        for byte in 0..=(LARGE_FRAMES as u8) {
            feed.publish(&[byte; MAX_RAW_FRAME]);
            assert_eq!(
                feed.copy_next(&mut active, &mut out),
                Ok(Some(MAX_RAW_FRAME))
            );
            assert_eq!(out, [byte; MAX_RAW_FRAME]);
        }
        assert_eq!(feed.copy_next(&mut slow, &mut out), Err(Gap::Lagged));
        let mut reconnected = feed.cursor();
        assert_eq!(feed.copy_next(&mut reconnected, &mut out), Ok(None));
        feed.publish(b"next");
        assert_eq!(feed.copy_next(&mut reconnected, &mut out), Ok(Some(4)));
        assert_eq!(&out[..4], b"next");
    }

    #[test]
    fn retains_four_maximum_frames_through_the_end_of_the_source() {
        let mut feed = Frames::allocate().unwrap();
        let mut cursor = feed.cursor();
        let mut out = [0; MAX_RAW_FRAME];
        for byte in 0..LARGE_FRAMES as u8 {
            feed.publish(&[byte; MAX_RAW_FRAME]);
        }
        feed.end_source();
        for byte in 0..LARGE_FRAMES as u8 {
            assert_eq!(
                feed.copy_next(&mut cursor, &mut out),
                Ok(Some(MAX_RAW_FRAME))
            );
            assert_eq!(out, [byte; MAX_RAW_FRAME]);
        }
        assert_eq!(feed.copy_next(&mut cursor, &mut out), Err(Gap::Ended));
    }

    #[test]
    fn a_full_uart_read_of_one_byte_frames_fits_before_the_mirror_runs() {
        let mut feed = Frames::allocate().unwrap();
        let mut first = feed.cursor();
        let mut second = feed.cursor();
        let mut out = [0; MAX_RAW_FRAME];
        for index in 0..MAX_RAW_FRAME {
            feed.publish(&[(index % 251) as u8]);
        }
        for cursor in [&mut first, &mut second] {
            for index in 0..MAX_RAW_FRAME {
                assert_eq!(feed.copy_next(cursor, &mut out), Ok(Some(1)));
                assert_eq!(out[0], (index % 251) as u8);
            }
            assert_eq!(feed.copy_next(cursor, &mut out), Ok(None));
        }
    }

    #[test]
    fn wrap_preserves_frame_boundaries_and_cursor_order() {
        for offset in [CAPACITY - 1, CAPACITY - 5] {
            let mut feed = Frames::allocate().unwrap();
            // Exercise both the wrapping byte counter and frames whose
            // header or payload straddles the end of the backing buffer.
            feed.end = Cursor {
                offset,
                total: u64::MAX - 1,
            };
            let mut cursor = feed.cursor();
            let mut out = [0; MAX_RAW_FRAME];
            feed.publish(b"wrapped");
            feed.publish(b"adjacent");
            assert_eq!(feed.copy_next(&mut cursor, &mut out), Ok(Some(7)));
            assert_eq!(&out[..7], b"wrapped");
            assert_eq!(feed.copy_next(&mut cursor, &mut out), Ok(Some(8)));
            assert_eq!(&out[..8], b"adjacent");
            assert_eq!(feed.copy_next(&mut cursor, &mut out), Ok(None));
        }
    }

    #[test]
    fn mirrors_drain_the_old_source_before_closing_at_a_new_session() {
        let mut feed = Frames::allocate().unwrap();
        let mut old = feed.cursor();
        feed.publish(b"last");
        feed.end_source();
        let mut silent = feed.cursor();
        feed.end_source();
        let mut new = feed.cursor();
        feed.publish(b"first");
        let mut out = [0; MAX_RAW_FRAME];
        assert_eq!(feed.copy_next(&mut old, &mut out), Ok(Some(4)));
        assert_eq!(&out[..4], b"last");
        assert_eq!(feed.copy_next(&mut old, &mut out), Err(Gap::Ended));
        assert_eq!(feed.copy_next(&mut silent, &mut out), Err(Gap::Ended));
        assert_eq!(feed.copy_next(&mut new, &mut out), Ok(Some(5)));
        assert_eq!(&out[..5], b"first");
    }
}
