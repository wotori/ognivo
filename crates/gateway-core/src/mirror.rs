//! A bounded stream of completed UART frames shared by independent TCP consumers.
use crate::connection::MAX_RAW_FRAME;
use alloc::vec::Vec;

const CAPACITY: usize = 4;

#[derive(Clone, Copy)]
struct Frame {
    generation: u32,
    size: usize,
}

pub struct Frames {
    bytes: Vec<u8>,
    frames: [Frame; CAPACITY],
    next: u32,
}

pub struct Cursor {
    generation: u32,
    next: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Gap {
    Lagged,
    Ended,
}

impl Frames {
    pub fn allocate() -> Option<Self> {
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(CAPACITY * MAX_RAW_FRAME).ok()?;
        bytes.resize(CAPACITY * MAX_RAW_FRAME, 0);
        Some(Self {
            bytes,
            frames: [Frame {
                generation: 0,
                size: 0,
            }; CAPACITY],
            next: 0,
        })
    }

    pub fn cursor(&self, generation: u32) -> Cursor {
        Cursor {
            generation,
            next: self.next,
        }
    }

    pub fn publish(&mut self, generation: u32, packet: &[u8]) {
        if packet.is_empty() || packet.len() > MAX_RAW_FRAME {
            return;
        }
        let slot = self.next as usize % CAPACITY;
        let start = slot * MAX_RAW_FRAME;
        self.bytes[start..start + packet.len()].copy_from_slice(packet);
        self.frames[slot] = Frame {
            generation,
            size: packet.len(),
        };
        self.next = self.next.wrapping_add(1);
    }

    pub fn copy_next(
        &self,
        generation: u32,
        cursor: &mut Cursor,
        out: &mut [u8; MAX_RAW_FRAME],
    ) -> Result<Option<usize>, Gap> {
        let pending = self.next.wrapping_sub(cursor.next);
        if pending == 0 {
            return if cursor.generation == generation {
                Ok(None)
            } else {
                Err(Gap::Ended)
            };
        }
        if pending as usize > CAPACITY {
            return Err(Gap::Lagged);
        }
        let slot = cursor.next as usize % CAPACITY;
        let frame = self.frames[slot];
        if frame.generation != cursor.generation {
            return Err(Gap::Ended);
        }
        let start = slot * MAX_RAW_FRAME;
        out[..frame.size].copy_from_slice(&self.bytes[start..start + frame.size]);
        cursor.next = cursor.next.wrapping_add(1);
        Ok(Some(frame.size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitors_read_independently_without_backpressure_on_the_source() {
        let mut feed = Frames::allocate().unwrap();
        let mut active = feed.cursor(7);
        let mut slow = feed.cursor(7);
        let mut out = [0; MAX_RAW_FRAME];
        for byte in 0..=(CAPACITY as u8) {
            feed.publish(7, &[byte; MAX_RAW_FRAME]);
            assert_eq!(
                feed.copy_next(7, &mut active, &mut out),
                Ok(Some(MAX_RAW_FRAME))
            );
            assert_eq!(out, [byte; MAX_RAW_FRAME]);
        }
        assert_eq!(feed.copy_next(7, &mut slow, &mut out), Err(Gap::Lagged));
        let mut reconnected = feed.cursor(7);
        assert_eq!(feed.copy_next(7, &mut reconnected, &mut out), Ok(None));
        feed.publish(7, b"next");
        assert_eq!(feed.copy_next(7, &mut reconnected, &mut out), Ok(Some(4)));
        assert_eq!(&out[..4], b"next");
    }

    #[test]
    fn mirrors_drain_the_old_source_before_closing_at_a_new_session() {
        let mut feed = Frames::allocate().unwrap();
        let mut old = feed.cursor(1);
        feed.publish(1, b"last");
        let mut new = feed.cursor(2);
        feed.publish(2, b"first");
        let mut out = [0; MAX_RAW_FRAME];
        assert_eq!(feed.copy_next(2, &mut old, &mut out), Ok(Some(4)));
        assert_eq!(&out[..4], b"last");
        assert_eq!(feed.copy_next(2, &mut old, &mut out), Err(Gap::Ended));
        assert_eq!(feed.copy_next(2, &mut new, &mut out), Ok(Some(5)));
        assert_eq!(&out[..5], b"first");
    }
}
