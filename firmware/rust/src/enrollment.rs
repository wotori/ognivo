use alloc::{ffi::CString, vec, vec::Vec};
use core::{
    ffi::{c_char, c_int, CStr},
    sync::atomic::{AtomicU8, Ordering},
};
use serde_json::{json, Value};

use crate::{
    identity,
    uplink::{Path, Paths, Uplink},
    web_api::Failure,
};

extern "C" {
    fn enrollment_factory_enabled() -> bool;
    fn enrollment_has_client() -> bool;
    fn identity_device_id() -> *const c_char;
    fn enrollment_csr(output: *mut u8, capacity: usize) -> bool;
    fn enrollment_https(
        uplink: Uplink,
        body: *const u8,
        length: usize,
        output: *mut u8,
        capacity: usize,
        received: &mut usize,
    ) -> c_int;
    fn enrollment_install(certificate: *const c_char, chain: *const c_char) -> c_int;
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum Progress {
    Required,
    Pending,
    RestartRequired,
}

static PROGRESS: AtomicU8 = AtomicU8::new(Progress::Required as u8);

pub fn has_client() -> bool {
    unsafe { enrollment_has_client() }
}

pub fn status() -> &'static str {
    if has_client() {
        "enrolled"
    } else if !unsafe { enrollment_factory_enabled() } {
        "disabled"
    } else {
        match PROGRESS.load(Ordering::Acquire) {
            1 => "pending",
            2 => "restart_required",
            _ => "required",
        }
    }
}

pub fn restart_required() -> bool {
    PROGRESS.load(Ordering::Acquire) == Progress::RestartRequired as u8
}

fn claim_format(token: &str) -> bool {
    token.len() == 43
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

enum Reply<'a> {
    Pending,
    Issued {
        certificate: &'a str,
        chain: &'a str,
    },
}

fn reply(code: c_int, payload: &Value) -> Result<Reply<'_>, Failure> {
    let invalid = (503, "invalid_enrollment_response");
    match code {
        202 if payload["state"] == "pending"
            && payload["enrollment_id"]
                .as_str()
                .is_some_and(gateway_protocol::wss::uuid) =>
        {
            Ok(Reply::Pending)
        }
        200 => Ok(Reply::Issued {
            certificate: payload["client_certificate_pem"]
                .as_str()
                .filter(|certificate| !certificate.is_empty())
                .ok_or(invalid)?,
            chain: payload["issuer_chain_pem"].as_str().ok_or(invalid)?,
        }),
        401 | 403 | 404 | 410 => Err((403, "invalid_enrollment_claim")),
        409 => Err((409, "enrollment_key_conflict")),
        201..=299 => Err(invalid),
        _ => Err((503, "enrollment_unavailable")),
    }
}

pub fn submit(token: &str) -> Result<(), Failure> {
    if !claim_format(token) {
        return Err((422, "invalid_enrollment_claim"));
    }
    if has_client() || restart_required() {
        return Err((409, "enrollment_already_installed"));
    }
    if !unsafe { enrollment_factory_enabled() } {
        return Err((403, "enrollment_disabled"));
    }
    if !identity::trusted_time() {
        return Err((409, "enrollment_clock_required"));
    }
    let paths = Paths::read();
    let path = paths
        .preferred(None)
        .ok_or((503, "enrollment_unavailable"))?;
    let _activity = crate::MAINTENANCE_ACTIVITY
        .acquire()
        .ok_or((409, "updater_busy"))?;
    let mut csr = vec![0; 768];
    if !unsafe { enrollment_csr(csr.as_mut_ptr(), csr.len()) } {
        return Err((503, "enrollment_storage"));
    }
    let csr = CStr::from_bytes_until_nul(&csr)
        .ok()
        .and_then(|pem| pem.to_str().ok())
        .ok_or((503, "enrollment_storage"))?;
    let id = unsafe { CStr::from_ptr(identity_device_id()) }
        .to_str()
        .map_err(|_| (503, "enrollment_storage"))?;
    let body = serde_json::to_vec(&json!({"device_id": id, "claim_token": token, "csr_pem": csr}))
        .map_err(|_| (503, "memory"))?;
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(8192)
        .map_err(|_| (503, "memory"))?;
    buffer.resize(8192, 0);
    let mut received = 0;
    let mut request = |uplink| {
        received = 0;
        unsafe {
            enrollment_https(
                uplink,
                body.as_ptr(),
                body.len(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut received,
            )
        }
    };
    let mut code = request(path.uplink);
    if code < 0 && path.uplink == Uplink::Ethernet && paths.cellular.is_some_and(Path::is_current) {
        // A lost response can be retried with the same CSR and claim token.
        code = request(Uplink::Cellular);
    }
    let payload = if matches!(code, 200 | 202) {
        serde_json::from_slice(
            buffer
                .get(..received)
                .ok_or((503, "invalid_enrollment_response"))?,
        )
        .map_err(|_| (503, "invalid_enrollment_response"))?
    } else {
        Value::Null
    };
    let progress = match reply(code, &payload)? {
        Reply::Pending => Progress::Pending,
        Reply::Issued { certificate, chain } => {
            let invalid = (503, "invalid_enrollment_response");
            let certificate = CString::new(certificate).map_err(|_| invalid)?;
            let chain = CString::new(chain).map_err(|_| invalid)?;
            match unsafe { enrollment_install(certificate.as_ptr(), chain.as_ptr()) } {
                1 => Progress::RestartRequired,
                0 => return Err(invalid),
                _ => return Err((503, "enrollment_storage")),
            }
        }
    };
    PROGRESS.store(progress as u8, Ordering::Release);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{claim_format, reply, Reply};
    use serde_json::{json, Value};

    #[test]
    fn accepts_only_the_claim_alphabet_and_size() {
        assert!(claim_format("dUXn_lK-H69X6d8_QflFos5I3hNAN-Qi7dpzA8yVrJ0"));
        assert!(!claim_format(&"+".repeat(43)));
        assert!(!claim_format(&"a".repeat(44)));
    }

    #[test]
    fn accepts_only_pending_transactions_or_issued_bundles() {
        let pending =
            json!({"state":"pending", "enrollment_id":"9ef78bd8-027f-421c-beae-67202bb8ad45"});
        assert!(matches!(reply(202, &pending), Ok(Reply::Pending)));
        assert!(reply(202, &json!({"state":"pending"})).is_err());
        let issued = json!({"client_certificate_pem":"PEM","issuer_chain_pem":""});
        assert!(matches!(
            reply(200, &issued),
            Ok(Reply::Issued {
                certificate: "PEM",
                chain: ""
            })
        ));
        assert!(reply(200, &json!({"client_certificate_pem":"PEM"})).is_err());
        assert_eq!(
            reply(409, &Value::Null).err(),
            Some((409, "enrollment_key_conflict"))
        );
        assert_eq!(
            reply(302, &Value::Null).err(),
            Some((503, "enrollment_unavailable"))
        );
    }
}
