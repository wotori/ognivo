const HOLD_US: i64 = 2_000_000;
const WINDOW_US: i64 = 600_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Action {
    None,
    Open,
    Close,
}

pub struct Window {
    pressed_since: Option<i64>,
    press_used: bool,
    opened_until: Option<i64>,
}

impl Default for Window {
    fn default() -> Self {
        Self::new()
    }
}

impl Window {
    pub const fn new() -> Self {
        Self {
            pressed_since: None,
            press_used: false,
            opened_until: None,
        }
    }

    pub fn opened(&mut self, now: i64) {
        self.opened_until = Some(now.saturating_add(WINDOW_US));
    }

    pub fn deadline(&self, now: i64) -> Option<i64> {
        self.opened_until.filter(|&until| now < until)
    }

    pub fn sample(&mut self, pressed: bool, now: i64) -> Action {
        if !pressed {
            self.pressed_since = None;
            self.press_used = false;
        }
        if let Some(until) = self.opened_until {
            if now < until {
                return Action::None;
            }
            self.opened_until = None;
            self.press_used = pressed;
            return Action::Close;
        }
        if !pressed || self.press_used {
            return Action::None;
        }
        let since = *self.pressed_since.get_or_insert(now);
        if now.saturating_sub(since) < HOLD_US {
            return Action::None;
        }
        self.press_used = true;
        Action::Open
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_a_continuous_hold_and_a_fresh_press_after_expiry() {
        let mut window = Window::new();
        assert_eq!(window.sample(true, 0), Action::None);
        assert_eq!(window.sample(false, HOLD_US - 1), Action::None);
        assert_eq!(window.sample(true, HOLD_US), Action::None);
        assert_eq!(window.sample(true, HOLD_US * 2), Action::Open);
        assert_eq!(window.deadline(HOLD_US * 2), None);
        window.opened(HOLD_US * 2);
        assert_eq!(
            window.deadline(HOLD_US * 2 + WINDOW_US - 1),
            Some(HOLD_US * 2 + WINDOW_US)
        );
        // Access expires even while the button task has yet to stop Wi-Fi.
        assert_eq!(window.deadline(HOLD_US * 2 + WINDOW_US), None);
        assert_eq!(
            window.sample(true, HOLD_US * 2 + WINDOW_US - 1),
            Action::None
        );
        assert_eq!(window.sample(true, HOLD_US * 2 + WINDOW_US), Action::Close);
        assert_eq!(window.sample(true, HOLD_US * 3 + WINDOW_US), Action::None);
        assert_eq!(window.sample(false, HOLD_US * 3 + WINDOW_US), Action::None);
        assert_eq!(window.sample(true, HOLD_US * 4 + WINDOW_US), Action::None);
        assert_eq!(window.sample(true, HOLD_US * 5 + WINDOW_US), Action::Open);
    }
}
