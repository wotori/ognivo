use crate::{
    identity::{fill_random, write_hex},
    web_access,
};
use core::ffi::c_int;

const ROUNDS: u32 = 100_000;
const SALT_BYTES: usize = 16;
const HASH_BYTES: usize = 32;

#[repr(C)]
struct Password {
    salt: [u8; SALT_BYTES * 2 + 1],
    hash: [u8; HASH_BYTES * 2 + 1],
}

impl Password {
    const fn empty() -> Self {
        Self {
            salt: [0; SALT_BYTES * 2 + 1],
            hash: [0; HASH_BYTES * 2 + 1],
        }
    }

    fn valid(&self) -> bool {
        self.salt[SALT_BYTES * 2] == 0 && self.hash[HASH_BYTES * 2] == 0
    }

    fn verify(&self, input: &str) -> bool {
        if !(1..=128).contains(&input.len()) || input.as_bytes().contains(&0) || !self.valid() {
            return false;
        }
        let mut salt = [0; SALT_BYTES];
        for (pair, byte) in self.salt[..SALT_BYTES * 2].chunks_exact(2).zip(&mut salt) {
            let (Some(high), Some(low)) = (digit(pair[0]), digit(pair[1])) else {
                return false;
            };
            *byte = high << 4 | low;
        }
        derive(input, &salt).is_some_and(|hash| {
            web_access::equal(
                self.hash.first_chunk::<{ HASH_BYTES * 2 }>().unwrap(),
                &hash,
            )
        })
    }
}

extern "C" {
    fn web_load_admin(out: &mut Password) -> c_int;
    fn web_factory_password(viewer: bool, out: &mut Password) -> bool;
    fn web_store_admin(password: &Password) -> bool;
    fn web_pbkdf2(
        password: *const u8,
        length: usize,
        salt: *const u8,
        salt_length: usize,
        rounds: u32,
        out: *mut u8,
        out_length: usize,
    ) -> bool;
}

pub enum ChangeError {
    Invalid,
    Storage,
    WindowExpired,
}

fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn derive(input: &str, salt: &[u8; SALT_BYTES]) -> Option<[u8; HASH_BYTES * 2]> {
    let mut hash = [0; HASH_BYTES];
    let ok = unsafe {
        web_pbkdf2(
            input.as_ptr(),
            input.len(),
            salt.as_ptr(),
            salt.len(),
            ROUNDS,
            hash.as_mut_ptr(),
            hash.len(),
        )
    };
    if !ok {
        return None;
    }
    let mut encoded = [0; HASH_BYTES * 2];
    write_hex(&hash, &mut encoded);
    Some(encoded)
}

pub fn authenticate(name: &str, input: &str) -> Option<(bool, bool)> {
    let mut record = Password::empty();
    let stored = unsafe { web_load_admin(&mut record) };
    let viewer = name == "viewer";
    let limited = stored == 1;
    let available = match (stored, viewer) {
        (2, false) => true,
        (2, true) if record.valid() => unsafe { web_factory_password(true, &mut record) },
        (1, false) => unsafe { web_factory_password(false, &mut record) },
        _ => false,
    };
    (available && record.verify(input) && matches!(name, "admin" | "viewer"))
        .then_some((limited, viewer))
}

pub fn change(input: &str, authorized: impl FnOnce() -> bool) -> Result<(), ChangeError> {
    if !(12..=128).contains(&input.len()) || input.as_bytes().contains(&0) {
        return Err(ChangeError::Invalid);
    }
    let mut salt = [0; SALT_BYTES];
    fill_random(&mut salt);
    let Some(hash) = derive(input, &salt) else {
        return Err(ChangeError::Invalid);
    };
    let mut record = Password::empty();
    write_hex(&salt, &mut record.salt[..SALT_BYTES * 2]);
    record.hash[..HASH_BYTES * 2].copy_from_slice(&hash);
    if !authorized() {
        return Err(ChangeError::WindowExpired);
    }
    if unsafe { web_store_admin(&record) } {
        Ok(())
    } else {
        Err(ChangeError::Storage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::{
        ffi::c_void,
        sync::atomic::{AtomicBool, Ordering},
    };

    static HASHED: AtomicBool = AtomicBool::new(false);
    static STORED: AtomicBool = AtomicBool::new(false);

    #[no_mangle]
    extern "C" fn esp_fill_random(out: *mut c_void, length: usize) {
        unsafe { out.cast::<u8>().write_bytes(0x25, length) };
    }

    #[no_mangle]
    extern "C" fn web_pbkdf2(
        _: *const u8,
        _: usize,
        _: *const u8,
        _: usize,
        _: u32,
        out: *mut u8,
        length: usize,
    ) -> bool {
        unsafe { out.write_bytes(0x56, length) };
        HASHED.store(true, Ordering::Relaxed);
        true
    }

    #[no_mangle]
    extern "C" fn web_store_admin(_: &Password) -> bool {
        STORED.store(true, Ordering::Relaxed);
        true
    }

    #[test]
    fn verifies_factory_authorization_after_deriving_the_password() {
        let result = change("bench password", || {
            assert!(HASHED.load(Ordering::Relaxed));
            false
        });
        assert!(matches!(result, Err(ChangeError::WindowExpired)));
        assert!(!STORED.load(Ordering::Relaxed));
        assert!(change("bench password", || true).is_ok());
        assert!(STORED.load(Ordering::Relaxed));
    }
}
