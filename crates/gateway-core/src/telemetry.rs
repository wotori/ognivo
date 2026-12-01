//! Очередь сохраняет слот до подтверждённого удаления из устойчивого хранилища.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot<T> {
    Empty,
    Unreadable,
    Unrecognized,
    Pending(T),
    Ready(T),
}

pub struct Queue<T, const SLOTS: usize, const BATCH: usize> {
    entries: [Slot<T>; SLOTS],
    offered: [Option<usize>; BATCH],
    cursor: usize,
}

impl<T: Copy, const SLOTS: usize, const BATCH: usize> Queue<T, SLOTS, BATCH> {
    pub const fn new() -> Self {
        Self {
            entries: [Slot::Empty; SLOTS],
            offered: [None; BATCH],
            cursor: 0,
        }
    }

    pub fn slot_for(&self, reserved: usize) -> Option<usize> {
        let mut empty = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| matches!(slot, Slot::Empty).then_some(index));
        let first = empty.next()?;
        (empty.count() >= reserved).then_some(first)
    }

    pub fn occupied(&self) -> usize {
        self.entries
            .iter()
            .filter(|slot| matches!(slot, Slot::Pending(_) | Slot::Ready(_)))
            .count()
    }

    pub fn capacity(&self) -> usize {
        self.entries
            .iter()
            .filter(|slot| !matches!(slot, Slot::Unreadable | Slot::Unrecognized))
            .count()
    }

    pub fn slot(&self, slot: usize) -> Slot<T> {
        self.entries[slot]
    }

    pub fn set(&mut self, slot: usize, entry: Slot<T>) {
        debug_assert!(!self.offered.contains(&Some(slot)));
        self.entries[slot] = entry;
    }

    pub fn offer(&mut self) -> [Option<T>; BATCH] {
        if self.offered.iter().all(Option::is_none) {
            let mut count = 0;
            for step in 0..SLOTS {
                if count == BATCH {
                    break;
                }
                let index = (self.cursor + step) % SLOTS;
                if matches!(self.entries[index], Slot::Ready(_)) {
                    self.offered[count] = Some(index);
                    count += 1;
                }
            }
            if count > 0 {
                self.cursor = (self.offered[count - 1].unwrap() + 1) % SLOTS;
            }
        }
        self.offered.map(|slot| {
            slot.and_then(|index| match self.entries[index] {
                Slot::Ready(entry) => Some(entry),
                _ => None,
            })
        })
    }

    pub fn acknowledged_slot(&self, matches: impl Fn(&T) -> bool) -> Option<usize> {
        self.offered
            .iter()
            .flatten()
            .copied()
            .find(|&index| match &self.entries[index] {
                Slot::Ready(record) => matches(record),
                _ => false,
            })
    }

    pub fn erased(&mut self, index: usize) {
        self.entries[index] = Slot::Empty;
        if let Some(slot) = self.offered.iter_mut().find(|s| **s == Some(index)) {
            *slot = None;
        }
    }
}

impl<T: Copy, const SLOTS: usize, const BATCH: usize> Default for Queue<T, SLOTS, BATCH> {
    fn default() -> Self {
        Self::new()
    }
}

/// Monotonic polling schedule for a meter sharing a serial port.
#[derive(Default)]
pub struct PollSchedule {
    interval_seconds: u16,
    next_at: i64,
}

impl PollSchedule {
    /// Consume one due interval. Late or skipped intervals are never replayed.
    pub fn due(&mut self, now_us: i64, interval_seconds: u16) -> bool {
        if self.interval_seconds != interval_seconds {
            self.interval_seconds = interval_seconds;
            self.next_at = now_us;
        }
        if interval_seconds == 0 || now_us < self.next_at {
            return false;
        }
        self.next_at = now_us.saturating_add(i64::from(interval_seconds) * 1_000_000);
        true
    }

    pub fn delay_ms(&self, now_us: i64) -> u32 {
        if self.interval_seconds == 0 {
            return 1000;
        }
        let remaining = self.next_at.saturating_sub(now_us).max(1) as u64;
        remaining.div_ceil(1000).min(1000) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_changes_and_disabling_do_not_replay_missed_samples() {
        let mut schedule = super::PollSchedule::default();
        assert!(!schedule.due(0, 0));
        assert!(schedule.due(0, 10));
        assert_eq!(schedule.delay_ms(100), 1000);
        assert_eq!(schedule.delay_ms(9_999_001), 1);
        assert!(!schedule.due(9_999_999, 10));
        assert!(schedule.due(60_000_000, 10));
        assert!(!schedule.due(60_000_001, 10));
        assert!(schedule.due(61_000_000, 2));
        assert!(!schedule.due(62_000_000, 2));
        assert!(!schedule.due(63_000_000, 0));
        assert!(schedule.due(64_000_000, 2));
    }

    #[test]
    fn reserve_errors_and_only_erase_records_in_the_active_batch() {
        let mut q = Queue::<u8, 4, 2>::new();
        for i in 0..3 {
            let slot = q.slot_for(1).unwrap();
            q.set(slot, Slot::Ready(i));
        }
        assert_eq!(q.slot_for(1), None);
        assert_eq!(q.slot_for(0), Some(3));
        q.set(3, Slot::Ready(3));
        assert_eq!(q.offer(), [Some(0), Some(1)]);
        assert_eq!(q.acknowledged_slot(|&x| x == 2), None);
        let slot = q.acknowledged_slot(|&x| x == 0).unwrap();
        assert_eq!(
            q.offer(),
            [Some(0), Some(1)],
            "uncommitted deletion must retry"
        );
        q.erased(slot);
        assert_eq!(q.offer(), [None, Some(1)]);
        q.set(slot, Slot::Ready(4));
        assert_eq!(q.acknowledged_slot(|&x| x == 4), None);
        q.erased(q.acknowledged_slot(|&x| x == 1).unwrap());
        assert_eq!(q.offer(), [Some(2), Some(3)]);
    }
}
