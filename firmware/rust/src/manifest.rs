use core::ffi::{c_char, CStr};
use gateway_protocol::manifest::{self, ImageManifest};

pub fn verify(
    jws: &str,
    pem: &CStr,
    next: Option<&CStr>,
    release: Option<&str>,
) -> Option<ImageManifest> {
    manifest::verify(jws, release, |message, signature| {
        crate::crypto::verify_p256(pem, message, signature)
            || next.is_some_and(|key| crate::crypto::verify_p256(key, message, signature))
    })
}

#[no_mangle]
unsafe extern "C" fn manifest_verify(
    jws: *const c_char,
    pem: *const c_char,
    next: *const c_char,
    release: *const c_char,
    out: &mut ImageManifest,
) -> bool {
    if jws.is_null() || pem.is_null() {
        return false;
    }
    let Ok(jws) = CStr::from_ptr(jws).to_str() else {
        return false;
    };
    let expected = if release.is_null() {
        None
    } else if let Ok(release) = CStr::from_ptr(release).to_str() {
        Some(release)
    } else {
        return false;
    };
    let next = (!next.is_null()).then(|| CStr::from_ptr(next));
    let Some(value) = verify(jws, CStr::from_ptr(pem), next, expected) else {
        return false;
    };
    *out = value;
    true
}
