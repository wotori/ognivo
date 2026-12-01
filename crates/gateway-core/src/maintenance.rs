use core::sync::atomic::{AtomicBool, Ordering};

/// Serializes a configuration trial and OTA across their different tasks.
/// UART ownership is a separate lease held only when hardware is changing.
pub struct ActivityGate(AtomicBool);

impl ActivityGate {
    pub const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    pub fn is_busy(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    pub fn acquire(&self) -> Option<Activity<'_>> {
        self.0
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Activity(self))
    }
}

impl Default for ActivityGate {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Activity<'a>(&'a ActivityGate);

impl Drop for Activity<'_> {
    fn drop(&mut self) {
        self.0 .0.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn another_activity_can_start_only_after_the_previous_one_releases() {
        let gate = ActivityGate::new();
        let configuration = gate.acquire().unwrap();
        assert!(gate.is_busy());
        assert!(gate.acquire().is_none());
        drop(configuration);
        let ota = gate.acquire().unwrap();
        assert!(gate.acquire().is_none());
        drop(ota);
        assert!(!gate.is_busy());
        assert!(gate.acquire().is_some());
    }
}
