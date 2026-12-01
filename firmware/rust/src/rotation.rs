//! The WSS task owns the credential trial. The active pair stays available
//! throughout the trial and the candidate survives a lost confirm response.
use alloc::{ffi::CString, vec::Vec};
use core::{
    ffi::{c_char, c_int, c_void, CStr},
    ptr::{self, NonNull},
};
use gateway_core::maintenance::Activity;
use gateway_protocol::{deadline, wss::uuid};
use serde_json::{json, Value};

use crate::{identity, uplink::Uplink, MAINTENANCE_ACTIVITY};

const POLL_US: i64 = 30_000_000;
const RETRY_US: i64 = 60_000_000;
const MAX_ATTEMPTS: u8 = 3;

extern "C" {
    fn rotation_factory_enabled() -> bool;
    fn rotation_endpoint(host: *const c_char, port: u16) -> bool;
    fn rotation_csr(id: *const c_char, buffer: *mut u8, capacity: usize) -> bool;
    fn rotation_install(
        id: *const c_char,
        expires: i64,
        certificate: *const c_char,
        chain: *const c_char,
    ) -> c_int;
    fn rotation_open(
        id: &mut [u8; 37],
        expires: &mut i64,
        attempts: &mut u8,
        confirming: &mut bool,
    ) -> *mut c_void;
    fn rotation_save_trial(candidate: *mut c_void, attempts: u8, confirming: bool) -> bool;
    fn rotation_promote(candidate: *const c_void) -> bool;
    fn rotation_discard(candidate: *const c_void);
    fn rotation_release(candidate: *mut c_void);
    fn rotation_https(
        uplink: Uplink,
        id: *const c_char,
        candidate: *const c_void,
        body: *const u8,
        length: usize,
        output: *mut u8,
        capacity: usize,
        received: &mut usize,
    ) -> c_int;
}

pub(super) fn factory_endpoint(host: &CStr, port: u16) -> bool {
    unsafe { rotation_endpoint(host.as_ptr(), port) }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct TrialProgress {
    attempts: u8,
    confirming: bool,
}

impl TrialProgress {
    fn available(self, now: i64, expires: i64) -> bool {
        self.confirming || (now < expires && self.attempts < MAX_ATTEMPTS)
    }

    fn begin(self) -> Self {
        if self.confirming {
            self
        } else {
            Self {
                attempts: self.attempts.saturating_add(1),
                confirming: false,
            }
        }
    }
}

struct Record {
    handle: NonNull<c_void>,
    id: [u8; 37],
    expires: i64,
    progress: TrialProgress,
}

impl Record {
    fn load() -> Option<Self> {
        let mut id = [0; 37];
        let mut expires = 0;
        let mut progress = TrialProgress::default();
        let handle = NonNull::new(unsafe {
            rotation_open(
                &mut id,
                &mut expires,
                &mut progress.attempts,
                &mut progress.confirming,
            )
        })?;
        let record = Self {
            handle,
            id,
            expires,
            progress,
        };
        record
            .id()
            .to_str()
            .ok()
            .filter(|id| uuid(id))
            .is_some()
            .then_some(record)
    }

    fn id(&self) -> &CStr {
        CStr::from_bytes_until_nul(&self.id).unwrap_or(c"")
    }

    fn save(&mut self, next: TrialProgress) -> bool {
        if next != self.progress {
            if !unsafe { rotation_save_trial(self.handle.as_ptr(), next.attempts, next.confirming) }
            {
                return false;
            }
            self.progress = next;
        }
        true
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        unsafe { rotation_release(self.handle.as_ptr()) };
    }
}

pub(super) struct Trial {
    record: Record,
    _activity: Activity<'static>,
}

impl Trial {
    pub(super) fn credentials(&self) -> *const c_void {
        self.record.handle.as_ptr()
    }

    pub(super) fn confirm(&mut self, uplink: Uplink) {
        let next = TrialProgress {
            confirming: true,
            ..self.record.progress
        };
        // Keep the new pair retryable before sending a request that permits
        // the operator to revoke the previous certificate.
        if !self.record.save(next) {
            return;
        }
        let Some((status, body)) =
            exchange(uplink, Some(self.record.id()), self.credentials(), &[])
        else {
            return;
        };
        match confirmation(status, &body, self.record.id().to_str().unwrap_or_default()) {
            Confirmation::Promote => {
                unsafe { rotation_promote(self.credentials()) };
            }
            Confirmation::Discard => unsafe { rotation_discard(self.credentials()) },
            Confirmation::Retry => {}
        }
    }
}

enum Confirmation {
    Promote,
    Discard,
    Retry,
}

fn confirmation(status: c_int, body: &Value, id: &str) -> Confirmation {
    match status {
        200 if body["rotation_id"] == id && body["state"] == "confirmed" => Confirmation::Promote,
        409 if body["code"] == "rotation_inactive" => Confirmation::Discard,
        403 if body["code"] == "rotation_credential_denied" => Confirmation::Discard,
        _ => Confirmation::Retry,
    }
}

pub(super) struct Scheduler {
    enabled: bool,
    poll_after: i64,
    try_after: i64,
    scan_after: i64,
}

impl Scheduler {
    pub(super) fn new() -> Self {
        Self {
            enabled: unsafe { rotation_factory_enabled() },
            poll_after: 0,
            try_after: 0,
            scan_after: 0,
        }
    }

    pub(super) fn enabled(&self) -> bool {
        self.enabled
    }

    pub(super) fn take_trial(&mut self, time: i64) -> Option<Trial> {
        if !self.enabled || time < self.try_after || time < self.scan_after {
            return None;
        }
        self.scan_after = time.saturating_add(POLL_US);
        let utc = identity::utc()?;
        let mut record = Record::load()?;
        if !record.progress.available(utc, record.expires) {
            return None;
        }
        let activity = MAINTENANCE_ACTIVITY.acquire()?;
        let next = record.progress.begin();
        if !record.save(next) {
            return None;
        }
        self.try_after = time.saturating_add(RETRY_US);
        Some(Trial {
            record,
            _activity: activity,
        })
    }

    /// Called after a correlated heartbeat acknowledgement on the active pair.
    /// Returning true releases the active transport before opening the trial.
    pub(super) fn poll(&mut self, host: &CStr, port: u16, time: i64, uplink: Uplink) -> bool {
        if !self.enabled || time < self.poll_after || !factory_endpoint(host, port) {
            return false;
        }
        self.poll_after = time.saturating_add(POLL_US);
        let Some(utc) = identity::utc() else {
            return false;
        };
        let Some(activity) = MAINTENANCE_ACTIVITY.acquire() else {
            return false;
        };
        let record = Record::load();
        let staged = record
            .as_ref()
            .is_some_and(|saved| saved.progress.available(utc, saved.expires));
        let ready = time >= self.try_after && (staged || download(record.as_ref(), utc, uplink));
        drop(activity);
        if ready {
            self.scan_after = 0;
        }
        ready
    }
}

fn download(saved: Option<&Record>, utc: i64, uplink: Uplink) -> bool {
    let Some((200, body)) = exchange(uplink, None, ptr::null(), &[]) else {
        return false;
    };
    let (Some(id_text), Some(state), Some(deadline_text)) = (
        body["rotation_id"].as_str(),
        body["state"].as_str(),
        body["expires_at"].as_str(),
    ) else {
        return false;
    };
    let Some(expires) = deadline::parse(deadline_text)
        .filter(|expires| matches!(expires.checked_sub(utc), Some(1..=86400)))
    else {
        return false;
    };
    if !uuid(id_text)
        || !matches!(state, "awaiting_csr" | "awaiting_certificate" | "ready")
        || saved.is_some_and(|record| record.id().to_bytes() == id_text.as_bytes())
    {
        return false;
    }
    let Ok(id) = CString::new(id_text) else {
        return false;
    };
    let mut csr = [0; 768];
    if !unsafe { rotation_csr(id.as_ptr(), csr.as_mut_ptr(), csr.len()) } {
        return false;
    }
    let Some(csr) = CStr::from_bytes_until_nul(&csr)
        .ok()
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    let Ok(payload) = serde_json::to_vec(&json!({"rotation_id": id_text, "csr_pem": csr})) else {
        return false;
    };
    let Some((200, issued)) = exchange(uplink, None, ptr::null(), &payload) else {
        return false;
    };
    if issued["rotation_id"] != id_text
        || issued["state"] != "ready"
        || issued["expires_at"] != deadline_text
    {
        return false;
    }
    let Some(certificate) = pem(&issued["client_certificate_pem"]) else {
        return false;
    };
    let Some(chain) = pem(&issued["issuer_chain_pem"]) else {
        return false;
    };
    (unsafe { rotation_install(id.as_ptr(), expires, certificate.as_ptr(), chain.as_ptr()) }) == 1
}

fn pem(value: &Value) -> Option<CString> {
    CString::new(value.as_str()?).ok()
}

fn exchange(
    uplink: Uplink,
    id: Option<&CStr>,
    candidate: *const c_void,
    payload: &[u8],
) -> Option<(c_int, Value)> {
    let mut response = Vec::new();
    response.try_reserve_exact(8192).ok()?;
    response.resize(8192, 0);
    let mut length = 0;
    let status = unsafe {
        rotation_https(
            uplink,
            id.map_or(ptr::null(), CStr::as_ptr),
            candidate,
            if payload.is_empty() {
                ptr::null()
            } else {
                payload.as_ptr()
            },
            payload.len(),
            response.as_mut_ptr(),
            response.len(),
            &mut length,
        )
    };
    if status <= 0 {
        return None;
    }
    let parsed = serde_json::from_slice(response.get(..length)?).unwrap_or(Value::Null);
    Some((status, parsed))
}

#[cfg(test)]
mod tests {
    use super::{confirmation, Confirmation, TrialProgress, MAX_ATTEMPTS};
    use serde_json::json;

    #[test]
    fn limits_unproven_trials_but_retries_a_confirmation_after_expiry() {
        let mut progress = TrialProgress::default();
        for attempt in 1..=MAX_ATTEMPTS {
            assert!(progress.available(5, 6));
            progress = progress.begin();
            assert_eq!(progress.attempts, attempt);
        }
        assert!(!progress.available(5, 6));
        assert!(!TrialProgress::default().available(6, 6));
        progress.confirming = true;
        assert!(progress.available(7, 6));
        assert_eq!(progress, progress.begin());
    }

    #[test]
    fn commits_only_a_matching_confirmation_and_keeps_an_ambiguous_trial() {
        assert!(matches!(
            confirmation(
                200,
                &json!({"rotation_id":"mine","state":"confirmed"}),
                "mine"
            ),
            Confirmation::Promote
        ));
        assert!(matches!(
            confirmation(
                200,
                &json!({"rotation_id":"other","state":"confirmed"}),
                "mine"
            ),
            Confirmation::Retry
        ));
        assert!(matches!(
            confirmation(503, &json!(null), "mine"),
            Confirmation::Retry
        ));
        assert!(matches!(
            confirmation(409, &json!({"code":"rotation_session_required"}), "mine"),
            Confirmation::Retry
        ));
        assert!(matches!(
            confirmation(409, &json!({"code":"rotation_inactive"}), "mine"),
            Confirmation::Discard
        ));
    }
}
