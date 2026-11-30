use core::ffi::{c_char, CStr};
use gateway_protocol::manifest::{self, ImageManifest};

extern "C" {
    fn verify_p256_signature(
        pem: *const c_char,
        signed: *const u8,
        len: usize,
        signature: *const u8,
    ) -> bool;
}

pub fn verify(jws: &str, pem: &CStr, release: Option<&str>) -> Option<ImageManifest> {
    manifest::verify(jws, release, |message, signature| unsafe {
        verify_p256_signature(
            pem.as_ptr(),
            message.as_ptr(),
            message.len(),
            signature.as_ptr(),
        )
    })
}

#[no_mangle]
unsafe extern "C" fn manifest_verify(
    jws: *const c_char,
    pem: *const c_char,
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
    let Some(value) = verify(jws, CStr::from_ptr(pem), expected) else {
        return false;
    };
    *out = value;
    true
}
