use alloc::ffi::CString;
use gateway_core::config::{endpoint, Relay};

use crate::uplink::{Path, Uplink};

use super::transport;

const PROBE_INTERVAL_US: i64 = 30_000_000;
const POLL_INTERVAL_US: i64 = 250_000;
const MAX_PROBE_AGE_US: i64 = 15_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Candidate {
    pub(super) path: Path,
    pub(super) slot: usize,
}

pub(super) struct Recovery {
    ethernet: Option<Path>,
    next_poll: i64,
    next_probe: i64,
    cursor: usize,
    pending: Option<(Candidate, i64)>,
}

impl Recovery {
    pub(super) fn new(ethernet: Option<Path>, time: i64) -> Self {
        Self {
            ethernet,
            next_poll: time,
            next_probe: time.saturating_add(PROBE_INTERVAL_US),
            cursor: 0,
            pending: None,
        }
    }

    pub(super) fn poll(&mut self, time: i64, idle: bool, relay: &Relay) -> Option<Candidate> {
        if time < self.next_poll {
            return None;
        }
        self.next_poll = time.saturating_add(POLL_INTERVAL_US);
        let ethernet = Path::read(Uplink::Ethernet);
        if let Some(candidate) =
            self.complete(ethernet, time, idle, transport::ethernet_probe_status)
        {
            return Some(candidate);
        }
        if let Some(candidate) = self.next(ethernet, time, idle, relay.endpoints.len()) {
            let started = endpoint(&relay.endpoints[candidate.slot])
                .and_then(|(host, port)| Some((CString::new(host).ok()?, port)))
                .is_some_and(|(host, port)| transport::probe_ethernet(&host, port));
            if started {
                self.pending = Some((candidate, time));
            }
        }
        None
    }

    fn complete(
        &mut self,
        ethernet: Option<Path>,
        time: i64,
        idle: bool,
        status: impl FnOnce() -> Option<bool>,
    ) -> Option<Candidate> {
        let (pending, started) = self.pending?;
        let success = status()?;
        self.pending = None;
        (success
            && idle
            && Some(pending.path) == ethernet
            && time.saturating_sub(started) <= MAX_PROBE_AGE_US)
            .then_some(pending)
    }

    fn next(
        &mut self,
        ethernet: Option<Path>,
        time: i64,
        idle: bool,
        count: usize,
    ) -> Option<Candidate> {
        if ethernet != self.ethernet {
            self.ethernet = ethernet;
            self.next_probe = time;
            self.cursor = 0;
        }
        let path = ethernet?;
        if self.pending.is_some() || !idle || count == 0 || time < self.next_probe {
            return None;
        }
        let slot = self.cursor % count;
        self.cursor = (slot + 1) % count;
        self.next_probe = time.saturating_add(PROBE_INTERVAL_US);
        Some(Candidate { path, slot })
    }
}

#[cfg(test)]
mod tests {
    use super::{Path, Recovery, MAX_PROBE_AGE_US, PROBE_INTERVAL_US};

    #[test]
    fn unchanged_ethernet_is_retried_at_an_interval_and_addresses_rotate() {
        let path = Some(Path::test_ethernet(1));
        let mut recovery = Recovery::new(path, 0);
        assert!(recovery
            .next(path, PROBE_INTERVAL_US - 1, true, 2)
            .is_none());
        assert!(recovery.next(path, PROBE_INTERVAL_US, false, 2).is_none());
        let first = recovery.next(path, PROBE_INTERVAL_US, true, 2).unwrap();
        assert_eq!(first.slot, 0);
        recovery.pending = Some((first, PROBE_INTERVAL_US));
        assert!(recovery
            .complete(path, PROBE_INTERVAL_US, true, || None)
            .is_none());
        assert!(recovery
            .next(path, PROBE_INTERVAL_US * 2, true, 2)
            .is_none());
        assert!(recovery
            .complete(path, PROBE_INTERVAL_US * 2, true, || Some(false))
            .is_none());
        let second = recovery.next(path, PROBE_INTERVAL_US * 2, true, 2).unwrap();
        assert_eq!(second.slot, 1);
        recovery.pending = Some((second, PROBE_INTERVAL_US * 2));
        assert_eq!(
            recovery.complete(path, PROBE_INTERVAL_US * 2 + 1, true, || Some(true)),
            Some(second)
        );
    }

    #[test]
    fn a_new_path_gets_an_early_probe_and_busy_or_stale_results_cannot_switch() {
        let first = Some(Path::test_ethernet(1));
        let second = Some(Path::test_ethernet(2));
        let third = Some(Path::test_ethernet(3));
        let mut recovery = Recovery::new(first, 0);
        recovery.pending = recovery
            .next(second, 100, true, 1)
            .map(|candidate| (candidate, 100));
        assert!(recovery.pending.is_some());
        assert!(recovery.complete(third, 200, true, || Some(true)).is_none());
        recovery.pending = recovery
            .next(third, 200, true, 1)
            .map(|candidate| (candidate, 200));
        assert!(recovery.pending.is_some());
        assert!(recovery
            .complete(third, 300, false, || Some(true))
            .is_none());
        assert!(recovery.next(third, 300, true, 1).is_none());
        let later = 200 + PROBE_INTERVAL_US;
        recovery.pending = recovery
            .next(third, later, true, 1)
            .map(|candidate| (candidate, later));
        assert!(recovery.pending.is_some());
        assert!(recovery
            .complete(third, later + MAX_PROBE_AGE_US + 1, true, || Some(true))
            .is_none());
    }
}
