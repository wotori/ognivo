//! Ограниченный журнал. Порядок соответствует порядку регистрации событий.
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn discards_oldest_event_and_preserves_order() {
        let mut ring = Journal::<u8, 3>::new();
        for entry in [1, 2, 3, 4] {
            ring.push(entry);
        }
        assert!(ring.events().eq([2, 3, 4]));
    }
}
