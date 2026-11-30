//! Очередь сохраняет слот до подтверждённого удаления из устойчивого хранилища.
pub struct Queue<T, const SLOTS: usize, const BATCH: usize> {
    entries: [Option<T>; SLOTS],
    offered: [Option<usize>; BATCH],
    cursor: usize,
}

impl<T: Copy, const SLOTS: usize, const BATCH: usize> Queue<T, SLOTS, BATCH> {
    pub const fn new() -> Self {
        Self {
            entries: [None; SLOTS],
            offered: [None; BATCH],
            cursor: 0,
        }
    }

    pub fn slot_for(&self, reserved: usize) -> Option<usize> {
        if self.entries.iter().filter(|x| x.is_none()).count() <= reserved {
            return None;
        }
        self.entries.iter().position(Option::is_none)
    }

    pub fn store(&mut self, slot: usize, entry: T) {
        self.entries[slot] = Some(entry);
    }

    pub fn offer(&mut self) -> [Option<T>; BATCH] {
        if self.offered.iter().all(Option::is_none) {
            let mut count = 0;
            for step in 0..SLOTS {
                if count == BATCH {
                    break;
                }
                let index = (self.cursor + step) % SLOTS;
                if self.entries[index].is_some() {
                    self.offered[count] = Some(index);
                    count += 1;
                }
            }
            if count > 0 {
                self.cursor = (self.offered[count - 1].unwrap() + 1) % SLOTS;
            }
        }
        self.offered
            .map(|slot| slot.and_then(|idx| self.entries[idx]))
    }

    pub fn acknowledged_slot(&self, matches: impl Fn(&T) -> bool) -> Option<usize> {
        self.offered
            .iter()
            .flatten()
            .copied()
            .find(|&index| self.entries[index].as_ref().is_some_and(&matches))
    }

    pub fn erased(&mut self, index: usize) {
        self.entries[index] = None;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserve_errors_and_only_erase_records_in_the_active_batch() {
        let mut q = Queue::<u8, 4, 2>::new();
        for i in 0..3 {
            let slot = q.slot_for(1).unwrap();
            q.store(slot, i);
        }
        assert_eq!(q.slot_for(1), None);
        assert_eq!(q.slot_for(0), Some(3));
        q.store(3, 3);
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
        q.store(slot, 4);
        assert_eq!(q.acknowledged_slot(|&x| x == 4), None);
        q.erased(q.acknowledged_slot(|&x| x == 1).unwrap());
        assert_eq!(q.offer(), [Some(2), Some(3)]);
    }
}
