use core::ffi::{c_char, CStr};

extern "C" {
    fn verify_p256_signature(
        pem: *const c_char,
        signed: *const u8,
        len: usize,
        signature: *const u8,
    ) -> bool;
}

pub fn verify_p256(pem: &CStr, message: &[u8], signature: &[u8; 64]) -> bool {
    unsafe {
        verify_p256_signature(
            pem.as_ptr(),
            message.as_ptr(),
            message.len(),
            signature.as_ptr(),
        )
    }
}
