use alloc::string::String;
use core::{
    ffi::{c_char, c_void, CStr},
    mem::MaybeUninit,
    ptr,
};
use gateway_protocol::wss::{
    report::{JobKind, JobReport, JobState},
    uuid,
};

use crate::reports::as_cjson;
use gateway_core::ota::{self, State};

#[no_mangle]
extern "C" fn ognivo_ota_replace(state: u32) -> bool {
    State::from_record(state).is_some_and(State::can_replace)
}

#[no_mangle]
extern "C" fn ognivo_ota_transition(state: u32, next: u32) -> bool {
    match (State::from_record(state), State::from_record(next)) {
        (Some(state), Some(next)) => state.permits(next),
        _ => false,
    }
}

#[repr(C)]
pub struct OtaSnapshot {
    state: u32,
    progress: u32,
    active_slot: *const c_char,
    app_version: *const c_char,
    id: [u8; 37],
    reason: [u8; 40],
}

extern "C" {
    fn ota_read_report(id: *const c_char, out: *mut OtaSnapshot) -> bool;
}

impl OtaSnapshot {
    pub fn report(&self) -> Option<JobReport> {
        let state = match State::from_record(self.state)? {
            State::Empty => return None,
            State::Waiting => JobState::AwaitingImage,
            State::Receiving => JobState::Receiving,
            State::Staged => JobState::Staged,
            State::Rebooting => JobState::Rebooting,
            State::Succeeded => JobState::Succeeded,
            State::Failed => JobState::Failed,
            State::RolledBack => JobState::RolledBack,
        };
        let id = CStr::from_bytes_until_nul(&self.id).ok()?.to_str().ok()?;
        if !uuid(id) {
            return None;
        }
        let mut report = JobReport::new(id.into(), state);
        report.kind = Some(JobKind::FirmwareUpdate);
        let reason_len = self
            .reason
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(self.reason.len());
        report.reason = (reason_len != 0)
            .then(|| String::from_utf8_lossy(&self.reason[..reason_len]).into_owned());
        report.active_slot = Some(
            unsafe { CStr::from_ptr(self.active_slot) }
                .to_string_lossy()
                .into_owned(),
        );
        report.progress_percent = match state {
            JobState::Receiving => Some(self.progress),
            JobState::Succeeded | JobState::Staged => Some(100),
            _ => None,
        };
        if state == JobState::Succeeded {
            report.applied_version = Some(
                unsafe { CStr::from_ptr(self.app_version) }
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        Some(report)
    }
}

pub fn report() -> Option<JobReport> {
    let mut snapshot = MaybeUninit::uninit();
    unsafe {
        if !ota_read_report(ptr::null(), snapshot.as_mut_ptr()) {
            return None;
        }
        snapshot.assume_init().report()
    }
}

#[no_mangle]
extern "C" fn ognivo_ota_report_json(snapshot: &OtaSnapshot) -> *mut c_void {
    snapshot.report().map_or(ptr::null_mut(), |report| {
        as_cjson(serde_json::to_vec(&report))
    })
}

#[no_mangle]
extern "C" fn ognivo_ota_boot(state: u32, pending: bool, matching: bool, ready: bool) -> u32 {
    ota::on_boot(
        State::from_record(state).unwrap_or(State::Empty),
        pending,
        matching,
        ready,
    ) as u32
}
