//! Переходы OTA, общие для USB-прошивки, браузера и удалённой доставки.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum State {
    Empty,
    Waiting,
    Receiving,
    Staged,
    Rebooting,
    Succeeded,
    Failed,
    RolledBack,
}

impl State {
    pub fn from_record(value: u32) -> Option<Self> {
        match value {
            0 => Some(Self::Empty),
            1 => Some(Self::Waiting),
            2 => Some(Self::Receiving),
            3 => Some(Self::Staged),
            4 => Some(Self::Rebooting),
            5 => Some(Self::Succeeded),
            6 => Some(Self::Failed),
            7 => Some(Self::RolledBack),
            _ => None,
        }
    }
    pub fn can_replace(self) -> bool {
        !matches!(self, Self::Receiving | Self::Staged | Self::Rebooting)
    }
    pub fn permits(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Waiting, Self::Receiving | Self::Failed)
                | (Self::Receiving, Self::Waiting | Self::Staged)
                | (Self::Staged, Self::Rebooting)
                | (
                    Self::Rebooting,
                    Self::Failed | Self::Succeeded | Self::RolledBack
                )
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum BootAction {
    None,
    RetryUpload,
    ConfirmTrial,
    RejectTrial,
    RecordSuccess,
    RecordRollback,
}

pub fn on_boot(
    state: State,
    pending_verify: bool,
    metadata_matches: bool,
    local_services_ready: bool,
) -> BootAction {
    if pending_verify {
        return if state == State::Rebooting && metadata_matches && local_services_ready {
            BootAction::ConfirmTrial
        } else {
            BootAction::RejectTrial
        };
    }
    match state {
        State::Receiving => BootAction::RetryUpload,
        State::Rebooting if metadata_matches => BootAction::RecordSuccess,
        State::Rebooting => BootAction::RecordRollback,
        _ => BootAction::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_verified_staged_image_can_be_selected() {
        assert!(!State::Waiting.permits(State::Rebooting));
        assert!(!State::Receiving.permits(State::Succeeded));
        assert!(State::Staged.permits(State::Rebooting));
        assert!(!State::Staged.can_replace());
    }
    #[test]
    fn boot_recovers_upload_and_requires_matching_trial_with_local_services() {
        assert_eq!(
            on_boot(State::Receiving, false, false, false),
            BootAction::RetryUpload
        );
        assert_eq!(
            on_boot(State::Rebooting, false, false, true),
            BootAction::RecordRollback
        );
        assert_eq!(
            on_boot(State::Rebooting, true, true, false),
            BootAction::RejectTrial
        );
        assert_eq!(
            on_boot(State::Empty, true, true, true),
            BootAction::RejectTrial
        );
        assert_eq!(
            on_boot(State::Rebooting, true, false, true),
            BootAction::RejectTrial
        );
        assert_eq!(
            on_boot(State::Rebooting, true, true, true),
            BootAction::ConfirmTrial
        );
        assert_eq!(
            on_boot(State::Rebooting, false, true, true),
            BootAction::RecordSuccess
        );
    }
}
