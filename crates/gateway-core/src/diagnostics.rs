//! Ограниченный журнал. Порядок соответствует порядку регистрации событий.
#[derive(Clone, Copy)]
pub struct Journal<T, const SIZE: usize> {
    items: [Option<T>; SIZE],
    next: usize,
    len: usize,
}

impl<T: Copy, const SIZE: usize> Journal<T, SIZE> {
    pub const fn new() -> Self {
        Self {
            items: [None; SIZE],
            next: 0,
            len: 0,
        }
    }
    pub fn push(&mut self, event: T) {
        if SIZE == 0 {
            return;
        }
        self.items[self.next] = Some(event);
        self.next = (self.next + 1) % SIZE;
        self.len = (self.len + 1).min(SIZE);
    }
    pub fn events(&self) -> impl Iterator<Item = T> + '_ {
        (0..self.len).filter_map(|index| self.items[(self.next + SIZE - self.len + index) % SIZE])
    }
}
impl<T: Copy, const SIZE: usize> Default for Journal<T, SIZE> {
    fn default() -> Self {
        Self::new()
    }
}

pub const HISTORY_DEPTH: usize = 32;
const MAGIC: &[u8; 8] = b"OGDIAG01";
const HEADER: usize = 13;
const EVENT_BYTES: usize = 10;
pub const CHECKPOINT_BYTES: usize = HEADER + HISTORY_DEPTH * EVENT_BYTES + 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Event {
    pub code: u8,
    pub success: bool,
    pub monotonic_ms: u64,
}

impl Event {
    pub fn persistent(self) -> bool {
        matches!(self.code, 0..=4 | 7..=9)
    }
}

#[derive(Clone, Copy)]
pub struct Checkpoint {
    pub sequence: u32,
    pub events: Journal<Event, HISTORY_DEPTH>,
}

impl Checkpoint {
    pub fn newest(first: Option<Self>, second: Option<Self>) -> Option<Self> {
        match (first, second) {
            (Some(a), Some(b)) if (b.sequence.wrapping_sub(a.sequence) as i32) > 0 => Some(b),
            (Some(a), _) => Some(a),
            (None, b) => b,
        }
    }

    pub fn encode(&self) -> [u8; CHECKPOINT_BYTES] {
        let mut bytes = [0; CHECKPOINT_BYTES];
        bytes[..MAGIC.len()].copy_from_slice(MAGIC);
        bytes[8..12].copy_from_slice(&self.sequence.to_le_bytes());
        for (index, event) in self.events.events().enumerate() {
            bytes[12] = index as u8 + 1;
            let start = HEADER + index * EVENT_BYTES;
            bytes[start] = event.code;
            bytes[start + 1] = u8::from(event.success);
            bytes[start + 2..start + EVENT_BYTES]
                .copy_from_slice(&event.monotonic_ms.to_le_bytes());
        }
        let checksum = gateway_protocol::modbus::crc16(&bytes[..CHECKPOINT_BYTES - 2]);
        bytes[CHECKPOINT_BYTES - 2..].copy_from_slice(&checksum.to_le_bytes());
        bytes
    }

    pub fn decode(bytes: &[u8], slot: u8) -> Option<Self> {
        let (contents, checksum) = bytes.split_at_checked(CHECKPOINT_BYTES - 2)?;
        if !contents.starts_with(MAGIC)
            || gateway_protocol::modbus::crc16(contents)
                != u16::from_le_bytes(checksum.try_into().ok()?)
            || usize::from(contents[12]) > HISTORY_DEPTH
        {
            return None;
        }
        let sequence = u32::from_le_bytes(contents[8..12].try_into().ok()?);
        if sequence & 1 != u32::from(slot) {
            return None;
        }
        let mut events = Journal::new();
        for entry in contents[HEADER..]
            .chunks_exact(EVENT_BYTES)
            .take(usize::from(contents[12]))
        {
            let event = Event {
                code: entry[0],
                success: match entry[1] {
                    0 => false,
                    1 => true,
                    _ => return None,
                },
                monotonic_ms: u64::from_le_bytes(entry[2..].try_into().ok()?),
            };
            if !event.persistent() {
                return None;
            }
            events.push(event);
        }
        Some(Self { sequence, events })
    }
}

pub fn future_checkpoint(bytes: &[u8]) -> bool {
    bytes.starts_with(b"OGDIAG") && !bytes.starts_with(MAGIC)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn checkpoint(sequence: u32, time: u64) -> Checkpoint {
        let mut events = Journal::new();
        events.push(Event {
            code: 3,
            success: false,
            monotonic_ms: time,
        });
        Checkpoint { sequence, events }
    }

    #[test]
    fn checkpoints_recover_the_newest_valid_slot_across_sequence_wrap() {
        let first = checkpoint(u32::MAX, 22).encode();
        let mut second = checkpoint(0, 41).encode();
        let old = Checkpoint::decode(&first, 1);
        let newest = Checkpoint::newest(old, Checkpoint::decode(&second, 0)).unwrap();
        assert_eq!(newest.sequence, 0);
        assert_eq!(newest.events.events().next().unwrap().monotonic_ms, 41);

        second[HEADER + 1] ^= 1;
        let recovered = Checkpoint::newest(old, Checkpoint::decode(&second, 0)).unwrap();
        assert_eq!(recovered.sequence, u32::MAX);
        assert_eq!(recovered.events.events().next().unwrap().monotonic_ms, 22);
        assert!(Checkpoint::decode(&first[..HEADER], 1).is_none());
        assert!(Checkpoint::decode(&first, 0).is_none());
        assert!(future_checkpoint(b"OGDIAG02"));
        assert!(!future_checkpoint(MAGIC));
    }

    #[test]
    fn discards_oldest_event_and_preserves_order() {
        let mut ring = Journal::<u8, 3>::new();
        for entry in [1, 2, 3, 4] {
            ring.push(entry);
        }
        assert!(ring.events().eq([2, 3, 4]));
    }
}
