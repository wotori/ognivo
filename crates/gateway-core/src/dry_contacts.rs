//! Debounced dry-contact observations from an industrial board adapter.

pub const INPUTS: usize = 3;
const DEBOUNCE_MS: u64 = 50;
const MAX_SAMPLE_GAP_MS: u64 = 30;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub closed: Option<bool>,
    pub transitions: u32,
}

#[derive(Clone, Copy, Default)]
struct Contact {
    status: Status,
    pending: Option<(bool, u64)>,
}

impl Contact {
    fn forget_level(&mut self) {
        self.status.closed = None;
        self.pending = None;
    }

    fn sample(&mut self, closed: Option<bool>, now_ms: u64) -> Option<bool> {
        let Some(closed) = closed else {
            self.forget_level();
            return None;
        };
        if self.status.closed == Some(closed) {
            self.pending = None;
            return None;
        }
        if let Some((pending, since)) = self.pending {
            if pending == closed && now_ms - since >= DEBOUNCE_MS {
                let previous = self.status.closed.replace(closed);
                self.pending = None;
                if previous.is_some() {
                    self.status.transitions = self.status.transitions.saturating_add(1);
                    return Some(closed);
                }
                return None;
            }
            if pending == closed {
                return None;
            }
        }
        self.pending = Some((closed, now_ms));
        None
    }
}

#[derive(Default)]
pub struct DryContacts {
    contacts: [Contact; INPUTS],
    last_sample_ms: Option<u64>,
}

impl DryContacts {
    fn fresh(&self, now_ms: u64) -> bool {
        self.last_sample_ms
            .and_then(|last| now_ms.checked_sub(last))
            .is_some_and(|elapsed| elapsed <= MAX_SAMPLE_GAP_MS)
    }

    /// Samples physical contact state, after the adapter normalizes electrical polarity.
    /// A missing reading invalidates only the affected input.
    pub fn sample(
        &mut self,
        closed: [Option<bool>; INPUTS],
        now_ms: u64,
    ) -> [Option<bool>; INPUTS] {
        if !self.fresh(now_ms) {
            for contact in &mut self.contacts {
                contact.forget_level();
            }
        }
        self.last_sample_ms = Some(now_ms);
        core::array::from_fn(|index| self.contacts[index].sample(closed[index], now_ms))
    }

    /// Reports stale or unreadable inputs as unknown and preserves the boot counters.
    pub fn status(&self, now_ms: u64) -> [Status; INPUTS] {
        let fresh = self.fresh(now_ms);
        self.contacts.map(|contact| Status {
            closed: contact.status.closed.filter(|_| fresh),
            transitions: contact.status.transitions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_initial_state_has_no_edges_and_changes_debounce_independently() {
        let mut contacts = DryContacts::default();
        assert_eq!(contacts.status(0), [Status::default(); INPUTS]);
        for now in [0, 20, 40, 50] {
            assert_eq!(
                contacts.sample([Some(false), Some(true), None], now),
                [None; INPUTS]
            );
        }
        assert_eq!(
            contacts.status(50).map(|s| s.closed),
            [Some(false), Some(true), None]
        );

        for (now, first, second) in [
            (60, true, false),
            (70, false, false),
            (80, true, false),
            (100, true, false),
        ] {
            assert_eq!(
                contacts.sample([Some(first), Some(second), None], now),
                [None; INPUTS]
            );
        }
        assert_eq!(
            contacts.sample([Some(true), Some(false), None], 110),
            [None, Some(false), None]
        );
        assert_eq!(
            contacts.sample([Some(true), Some(false), None], 130),
            [Some(true), None, None]
        );
        assert_eq!(
            contacts.sample([Some(true), Some(false), None], 140),
            [None; INPUTS]
        );
        assert_eq!(contacts.status(140).map(|s| s.transitions), [1, 1, 0]);
    }

    #[test]
    fn sampling_faults_and_clock_discontinuities_require_a_new_baseline() {
        let mut contacts = DryContacts::default();
        for now in [0, 25, 50] {
            contacts.sample([Some(false); INPUTS], now);
        }
        contacts.sample([None, Some(true), Some(false)], 60);
        assert_eq!(
            contacts.status(60).map(|s| s.closed),
            [None, Some(false), Some(false)]
        );
        assert_eq!(contacts.status(91).map(|s| s.closed), [None; INPUTS]);
        for now in [100, 125, 150, 1, 26, 51] {
            assert_eq!(contacts.sample([Some(true); INPUTS], now), [None; INPUTS]);
        }
        assert_eq!(contacts.status(51).map(|s| s.closed), [Some(true); INPUTS]);
        assert_eq!(contacts.status(51).map(|s| s.transitions), [0; INPUTS]);
    }
}
