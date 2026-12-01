const APPLY_DELAY_US: i64 = 400_000;
const TRIAL_DURATION_US: i64 = 90_000_000;

pub struct Schedule<T> {
    queued: Option<T>,
    apply_at: i64,
    expires_at: Option<i64>,
}

pub enum Tick<T> {
    Idle,
    Apply(T),
    ExpireTrial,
}

impl<T: Clone> Schedule<T> {
    pub const fn new() -> Self {
        Self {
            queued: None,
            apply_at: 0,
            expires_at: None,
        }
    }

    pub fn queue(&mut self, value: T, trial: bool, now: i64) {
        self.queued = Some(value);
        self.apply_at = now.saturating_add(APPLY_DELAY_US);
        self.expires_at = trial.then(|| now.saturating_add(TRIAL_DURATION_US));
    }

    pub fn tick(&self, now: i64) -> Tick<T> {
        if self.expires_at.is_some_and(|until| now >= until) {
            return Tick::ExpireTrial;
        }
        match self.queued.as_ref() {
            Some(value) if now >= self.apply_at => Tick::Apply(value.clone()),
            _ => Tick::Idle,
        }
    }

    pub fn has_queued(&self) -> bool {
        self.queued.is_some()
    }

    pub fn queued(&self) -> Option<T> {
        self.queued.clone()
    }

    pub fn applied(&mut self) {
        self.queued = None;
    }

    pub fn is_trial(&self) -> bool {
        self.expires_at.is_some()
    }

    pub fn remaining_seconds(&self, now: i64) -> Option<u32> {
        self.expires_at.map(|until| {
            let remaining = until.saturating_sub(now).clamp(0, TRIAL_DURATION_US) as u64;
            remaining.div_ceil(1_000_000) as u32
        })
    }

    pub fn can_confirm(&self, now: i64) -> bool {
        self.queued.is_none() && self.expires_at.is_some_and(|until| now < until)
    }
}

impl<T: Clone> Default for Schedule<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trial_cannot_be_confirmed_before_apply_or_after_expiry() {
        let mut schedule = Schedule::new();
        schedule.queue(1, true, 10);
        assert!(matches!(schedule.tick(10), Tick::Idle));
        assert_eq!(schedule.remaining_seconds(10), Some(90));
        assert_eq!(
            schedule.remaining_seconds(10 + TRIAL_DURATION_US - 1),
            Some(1)
        );
        assert_eq!(schedule.remaining_seconds(10 + TRIAL_DURATION_US), Some(0));
        assert!(!schedule.can_confirm(10 + APPLY_DELAY_US));
        assert!(matches!(schedule.tick(10 + APPLY_DELAY_US), Tick::Apply(1)));
        schedule.applied();
        assert!(schedule.can_confirm(10 + APPLY_DELAY_US));
        assert!(matches!(
            schedule.tick(10 + TRIAL_DURATION_US),
            Tick::ExpireTrial
        ));
        assert!(!schedule.can_confirm(10 + TRIAL_DURATION_US));
    }

    #[test]
    fn expiry_takes_priority_over_applying_an_unfinished_trial() {
        let mut schedule = Schedule::new();
        schedule.queue(1, true, 0);
        assert!(matches!(
            schedule.tick(TRIAL_DURATION_US),
            Tick::ExpireTrial
        ));
        schedule.queue(0, false, TRIAL_DURATION_US);
        assert_eq!(schedule.remaining_seconds(TRIAL_DURATION_US), None);
        assert!(matches!(schedule.tick(TRIAL_DURATION_US), Tick::Idle));
        assert!(matches!(
            schedule.tick(TRIAL_DURATION_US + APPLY_DELAY_US),
            Tick::Apply(0)
        ));
        assert!(!schedule.can_confirm(TRIAL_DURATION_US + APPLY_DELAY_US));
    }
}
