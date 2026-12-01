//! Bounded assembly of transparent UART data for TCP and read-only mirrors.
use crate::connection::{decode_hex, RawFrame, MAX_RAW_FRAME};
use alloc::vec::Vec;

pub struct Packetizer {
    buffer: [u8; MAX_RAW_FRAME],
    capacity: usize,
    used: usize,
    idle_ms: u16,
    max_wait_us: Option<i64>,
    delimiter: Vec<u8>,
    first_byte_us: i64,
    last_byte_us: i64,
}

impl Packetizer {
    pub fn new(frame: &RawFrame) -> Option<Self> {
        if !frame.valid() {
            return None;
        }
        let delimiter = match frame.delimiter_hex.as_deref() {
            Some(hex) => decode_hex(hex)?,
            None => Vec::new(),
        };
        Some(Self {
            buffer: [0; MAX_RAW_FRAME],
            capacity: usize::from(frame.max_bytes),
            used: 0,
            idle_ms: frame.idle_ms,
            max_wait_us: frame.max_wait_ms.map(|ms| i64::from(ms) * 1000),
            delimiter,
            first_byte_us: 0,
            last_byte_us: 0,
        })
    }

    /// Called before reading into the writable suffix, so old data can be
    /// emitted while fresh data is still waiting in the UART.
    pub fn flush_age(&mut self, now_us: i64, mut emit: impl FnMut(&[u8]) -> bool) -> bool {
        if self
            .max_wait_us
            .is_some_and(|limit| now_us.saturating_sub(self.first_byte_us) >= limit)
        {
            return self.flush(&mut emit);
        }
        true
    }

    pub fn writable(&mut self) -> &mut [u8] {
        &mut self.buffer[self.used..self.capacity]
    }

    /// Commits the bytes the UART put into the writable suffix. An empty read
    /// checks for a quiet line. A rejected emission ends the calling session.
    pub fn commit(
        &mut self,
        count: usize,
        now_us: i64,
        mut emit: impl FnMut(&[u8]) -> bool,
    ) -> bool {
        if count > self.capacity - self.used {
            return false;
        }
        if count == 0 {
            if now_us.saturating_sub(self.last_byte_us) >= i64::from(self.idle_ms) * 1000 {
                return self.flush(&mut emit);
            }
            return self.flush_age(now_us, emit);
        }
        if self.used == 0 {
            self.first_byte_us = now_us;
        }
        self.last_byte_us = now_us;

        let total = self.used + count;
        let mut start = 0;
        if !self.delimiter.is_empty() {
            for end in self.used + 1..=total {
                if self.buffer[start..end].ends_with(&self.delimiter) {
                    if !emit(&self.buffer[start..end]) {
                        return false;
                    }
                    start = end;
                }
            }
        }
        if start > 0 {
            self.buffer.copy_within(start..total, 0);
            self.first_byte_us = now_us;
        }
        self.used = total - start;
        if self.used == self.capacity || self.idle_ms == 0 {
            return self.flush(&mut emit);
        }
        true
    }

    pub fn poll_delay_ms(&self, now_us: i64) -> u32 {
        if self.used == 0 {
            return 10;
        }
        let idle_poll_ms = u32::from(self.idle_ms.clamp(1, 10));
        self.max_wait_us.map_or(idle_poll_ms, |limit| {
            let elapsed = now_us.saturating_sub(self.first_byte_us).max(0);
            let remaining = limit.saturating_sub(elapsed).max(1) as u32;
            idle_poll_ms.min(remaining.div_ceil(1000))
        })
    }

    fn flush(&mut self, emit: &mut impl FnMut(&[u8]) -> bool) -> bool {
        let used = core::mem::take(&mut self.used);
        used == 0 || emit(&self.buffer[..used])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn receive(packetizer: &mut Packetizer, bytes: &[u8], now_us: i64, frames: &mut Vec<Vec<u8>>) {
        let mut emit = |frame: &[u8]| {
            frames.push(frame.to_vec());
            true
        };
        assert!(packetizer.flush_age(now_us, &mut emit));
        packetizer.writable()[..bytes.len()].copy_from_slice(bytes);
        assert!(packetizer.commit(bytes.len(), now_us, emit));
    }

    #[test]
    fn preserves_legacy_idle_and_size_boundaries() {
        let mut packetizer = Packetizer::new(&RawFrame::default()).unwrap();
        let mut frames = Vec::new();
        receive(&mut packetizer, b"", 151_000, &mut frames);
        receive(&mut packetizer, &[0xff; 255], 200_000, &mut frames);
        receive(&mut packetizer, b"", 349_999, &mut frames);
        assert!(frames.is_empty());
        receive(&mut packetizer, b"", 350_000, &mut frames);
        receive(&mut packetizer, &[0x80; 256], 350_001, &mut frames);
        assert_eq!(frames, [vec![0xff; 255], vec![0x80; 256]]);

        let mut immediate = Packetizer::new(&RawFrame {
            idle_ms: 0,
            ..RawFrame::default()
        })
        .unwrap();
        receive(&mut immediate, b"", 0, &mut frames);
        receive(&mut immediate, b"now", 1, &mut frames);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[2], b"now");
    }

    #[test]
    fn keeps_delimiters_split_across_reads_and_retains_the_tail() {
        let mut packetizer = Packetizer::new(&RawFrame {
            max_bytes: 9,
            delimiter_hex: Some("0d0A".into()),
            ..RawFrame::default()
        })
        .unwrap();
        let mut frames = Vec::new();
        receive(&mut packetizer, b"\x00a\r", 0, &mut frames);
        // The read fills the original capacity, but only the two delimited frames are due.
        receive(&mut packetizer, b"\nb\r\ncd", 2_000, &mut frames);
        assert_eq!(frames, [b"\x00a\r\n".to_vec(), b"b\r\n".to_vec()]);
        receive(&mut packetizer, b"", 152_000, &mut frames);
        assert_eq!(frames.concat(), b"\x00a\r\nb\r\ncd");
    }

    #[test]
    fn size_cut_does_not_reuse_a_delimiter_from_a_previous_frame() {
        let mut packetizer = Packetizer::new(&RawFrame {
            max_bytes: 3,
            delimiter_hex: Some("0d0a".into()),
            ..RawFrame::default()
        })
        .unwrap();
        let mut frames = Vec::new();
        receive(&mut packetizer, b"ab\r", 0, &mut frames);
        receive(&mut packetizer, b"\n", 1, &mut frames);
        assert_eq!(frames, [b"ab\r".to_vec()]);
        receive(&mut packetizer, b"", 150_001, &mut frames);
        assert_eq!(frames.concat(), b"ab\r\n");
    }

    #[test]
    fn bounds_age_during_continuous_reads_and_restarts_at_the_delimited_tail() {
        let mut packetizer = Packetizer::new(&RawFrame {
            max_wait_ms: Some(20),
            delimiter_hex: Some("00".into()),
            ..RawFrame::default()
        })
        .unwrap();
        let mut frames = Vec::new();
        receive(&mut packetizer, b"a", 0, &mut frames);
        receive(&mut packetizer, b"b", 10_000, &mut frames);
        receive(&mut packetizer, b"", 19_999, &mut frames);
        assert!(frames.is_empty());
        assert_eq!(packetizer.poll_delay_ms(19_999), 1);
        receive(&mut packetizer, b"c", 20_000, &mut frames);
        receive(&mut packetizer, b"\x00d", 25_000, &mut frames);
        receive(&mut packetizer, b"e", 40_000, &mut frames);
        assert_eq!(frames, [b"ab".to_vec(), b"c\x00".to_vec()]);
        receive(&mut packetizer, b"", 45_000, &mut frames);
        assert_eq!(frames[2], b"de");
    }

    #[test]
    fn stops_emitting_on_transport_failure() {
        let mut packetizer = Packetizer::new(&RawFrame {
            delimiter_hex: Some("00".into()),
            ..RawFrame::default()
        })
        .unwrap();
        packetizer.writable()[..4].copy_from_slice(b"a\x00b\x00");
        let mut frames = Vec::new();
        assert!(!packetizer.commit(4, 0, |frame| {
            frames.push(frame.to_vec());
            false
        }));
        assert_eq!(frames, [b"a\x00".to_vec()]);
    }
}
