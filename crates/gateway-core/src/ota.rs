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
    RecordVerificationFailure,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootImage {
    Verified,
    PreviousSlot,
    Unverified,
}

pub fn on_boot(
    state: State,
    pending_verify: bool,
    running: BootImage,
    local_services_ready: bool,
) -> BootAction {
    if pending_verify {
        return if state == State::Rebooting
            && running == BootImage::Verified
            && local_services_ready
        {
            BootAction::ConfirmTrial
        } else {
            BootAction::RejectTrial
        };
    }
    match (state, running) {
        (State::Receiving, _) => BootAction::RetryUpload,
        (State::Rebooting, BootImage::Verified) => BootAction::RecordSuccess,
        (State::Rebooting, BootImage::PreviousSlot) => BootAction::RecordRollback,
        (State::Rebooting, BootImage::Unverified) => BootAction::RecordVerificationFailure,
        _ => BootAction::None,
    }
}

use gateway_protocol::{manifest::ImageManifest, wss::uuid};

pub const RECORD_SIZE: usize = 196;
const FORMAT: u32 = 1;

/// OTA journal compatible with the ESP32 C record previously stored in NVS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    id: [u8; 36],
    pub manifest_hash: [u8; 32],
    pub manifest: ImageManifest,
    pub state: State,
    pub offset: u32,
    reason: [u8; 40],
}

impl Record {
    pub fn new(
        id: &str,
        manifest_hash: [u8; 32],
        manifest: ImageManifest,
        offset: u32,
    ) -> Option<Self> {
        if !uuid(id)
            || manifest.size == 0
            || manifest.size > 4 * 1024 * 1024
            || !manifest.version.contains(&0)
        {
            return None;
        }
        Some(Self {
            id: id.as_bytes().try_into().ok()?,
            manifest_hash,
            manifest,
            state: State::Waiting,
            offset,
            reason: [0; 40],
        })
    }

    pub fn id(&self) -> &str {
        // Construction and decoding validate the ASCII identifier.
        core::str::from_utf8(&self.id).unwrap_or_default()
    }

    pub fn reason(&self) -> &str {
        let end = self.reason.iter().position(|&byte| byte == 0).unwrap_or(0);
        core::str::from_utf8(&self.reason[..end]).unwrap_or_default()
    }

    pub fn transition(mut self, state: State, reason: &str) -> Option<Self> {
        if !self.state.permits(state) || reason.len() >= self.reason.len() || reason.contains('\0')
        {
            return None;
        }
        self.state = state;
        self.reason.fill(0);
        self.reason[..reason.len()].copy_from_slice(reason.as_bytes());
        Some(self)
    }

    pub fn decode(bytes: &[u8; RECORD_SIZE]) -> Option<Self> {
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        if word(0) != FORMAT || bytes[40] != 0 {
            return None;
        }
        let id = core::str::from_utf8(&bytes[4..40]).ok()?;
        let mut record = Self::new(
            id,
            bytes[41..73].try_into().ok()?,
            ImageManifest {
                size: word(76),
                epoch: word(80),
                sha: bytes[84..116].try_into().ok()?,
                version: bytes[116..148].try_into().ok()?,
            },
            word(152),
        )?;
        record.state = State::from_record(word(148)).filter(|state| *state != State::Empty)?;
        record.reason.copy_from_slice(&bytes[156..]);
        record.reason[39] = 0;
        Some(record)
    }

    pub fn encode(&self) -> [u8; RECORD_SIZE] {
        let mut bytes = [0; RECORD_SIZE];
        bytes[..4].copy_from_slice(&FORMAT.to_le_bytes());
        bytes[4..40].copy_from_slice(&self.id);
        bytes[41..73].copy_from_slice(&self.manifest_hash);
        bytes[76..80].copy_from_slice(&self.manifest.size.to_le_bytes());
        bytes[80..84].copy_from_slice(&self.manifest.epoch.to_le_bytes());
        bytes[84..116].copy_from_slice(&self.manifest.sha);
        bytes[116..148].copy_from_slice(&self.manifest.version);
        bytes[148..152].copy_from_slice(&(self.state as u32).to_le_bytes());
        bytes[152..156].copy_from_slice(&self.offset.to_le_bytes());
        bytes[156..].copy_from_slice(&self.reason);
        bytes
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
            on_boot(State::Receiving, false, BootImage::Unverified, false),
            BootAction::RetryUpload
        );
        assert_eq!(
            on_boot(State::Rebooting, false, BootImage::PreviousSlot, true),
            BootAction::RecordRollback
        );
        assert_eq!(
            on_boot(State::Rebooting, false, BootImage::Unverified, true),
            BootAction::RecordVerificationFailure
        );
        assert_eq!(
            on_boot(State::Rebooting, true, BootImage::Verified, false),
            BootAction::RejectTrial
        );
        assert_eq!(
            on_boot(State::Empty, true, BootImage::Verified, true),
            BootAction::RejectTrial
        );
        assert_eq!(
            on_boot(State::Rebooting, true, BootImage::Unverified, true),
            BootAction::RejectTrial
        );
        assert_eq!(
            on_boot(State::Rebooting, true, BootImage::Verified, true),
            BootAction::ConfirmTrial
        );
        assert_eq!(
            on_boot(State::Rebooting, false, BootImage::Verified, true),
            BootAction::RecordSuccess
        );
    }
    #[test]
    fn previous_firmware_record_layout_survives_upgrade_and_rollback() {
        let mut c_record = [0; 196];
        c_record[..4].copy_from_slice(&1u32.to_le_bytes());
        c_record[4..40].copy_from_slice(b"8db58fe9-e47e-4d45-84aa-f1175c3cafe0");
        c_record[41..73].fill(0xab);
        c_record[73..76].fill(0xcd); // padding recorded by an older C build
        c_record[76..80].copy_from_slice(&123_456u32.to_le_bytes());
        c_record[80..84].copy_from_slice(&3u32.to_le_bytes());
        c_record[84..116].fill(0xef);
        c_record[116..121].copy_from_slice(b"0.1.5");
        c_record[148..152].copy_from_slice(&4u32.to_le_bytes());
        c_record[152..156].copy_from_slice(&0x410000u32.to_le_bytes());
        let record = Record::decode(&c_record).unwrap();
        assert_eq!(record.state, State::Rebooting);
        assert_eq!(record.offset, 0x410000);
        assert_eq!(record.manifest.size, 123_456);
        assert_eq!(record.manifest.epoch, 3);
        let next = record
            .transition(State::RolledBack, "previous_slot")
            .unwrap();
        let reread = Record::decode(&next.encode()).unwrap();
        assert_eq!(reread, next);
        assert_eq!(reread.reason(), "previous_slot");
        c_record[40] = b'a';
        assert_eq!(Record::decode(&c_record), None);
    }
}
