use core::{
    ffi::{c_char, c_void, CStr},
    sync::atomic::{AtomicBool, Ordering},
};

static TIME_TRUSTED: AtomicBool = AtomicBool::new(false);

extern "C" {
    fn esp_fill_random(buffer: *mut c_void, length: usize);
    fn identity_load() -> bool;
    fn identity_device_id() -> *const c_char;
    fn identity_boot_id() -> *mut [u8; 37];
    fn identity_rtc_retained() -> bool;
    fn identity_clock_floor(floor: &mut i64) -> bool;
    fn identity_store_clock_floor(epoch: i64) -> bool;
    fn identity_set_clock(epoch: i64) -> bool;
    fn relay_utc() -> i64;
}

const HEX: &[u8; 16] = b"0123456789abcdef";

pub fn fill_random(bytes: &mut [u8]) {
    unsafe { esp_fill_random(bytes.as_mut_ptr().cast(), bytes.len()) }
}

pub fn write_hex(bytes: &[u8], output: &mut [u8]) {
    debug_assert_eq!(output.len(), bytes.len() * 2);
    for (byte, pair) in bytes.iter().zip(output.chunks_exact_mut(2)) {
        pair[0] = HEX[(byte >> 4) as usize];
        pair[1] = HEX[(byte & 15) as usize];
    }
}

pub fn uuid() -> [u8; 37] {
    let mut random = [0; 16];
    fill_random(&mut random);
    random[6] = (random[6] & 15) | 64;
    random[8] = (random[8] & 63) | 128;
    let mut text = [0; 37];
    write_hex(&random[..4], &mut text[..8]);
    text[8] = b'-';
    write_hex(&random[4..6], &mut text[9..13]);
    text[13] = b'-';
    write_hex(&random[6..8], &mut text[14..18]);
    text[18] = b'-';
    write_hex(&random[8..10], &mut text[19..23]);
    text[23] = b'-';
    write_hex(&random[10..], &mut text[24..36]);
    text
}

pub fn boot_id() -> [u8; 37] {
    // Startup writes this buffer before launching any reader.
    unsafe { *identity_boot_id() }
}

pub fn utc() -> Option<i64> {
    trusted_time().then(|| unsafe { relay_utc() })
}

pub fn start() -> bool {
    // Boot is the sole writer, before the spool and relay read this buffer.
    let provisioned = unsafe {
        identity_boot_id().write(uuid());
        identity_load()
            && CStr::from_ptr(identity_device_id())
                .to_str()
                .is_ok_and(gateway_protocol::wss::uuid)
    };
    if provisioned {
        let mut floor = 0;
        let retained = unsafe {
            identity_rtc_retained()
                && identity_clock_floor(&mut floor)
                && valid_retained_time(relay_utc(), floor)
        };
        TIME_TRUSTED.store(retained, Ordering::Release);
    }
    provisioned
}

const VALID_EPOCH: core::ops::RangeInclusive<i64> = 1_704_067_200..=4_102_444_799;

fn valid_retained_time(epoch: i64, floor: i64) -> bool {
    VALID_EPOCH.contains(&epoch) && VALID_EPOCH.contains(&floor) && epoch >= floor
}

#[no_mangle]
pub extern "C" fn trusted_time() -> bool {
    TIME_TRUSTED.load(Ordering::Acquire)
}

// Only the HTTPS task sets the wall clock. Persist the monotonic floor before
// exposing the new time to TLS and telemetry.
pub fn set_clock(epoch: i64) -> bool {
    if !VALID_EPOCH.contains(&epoch) {
        return false;
    }
    let mut floor = 0;
    if !(unsafe { identity_clock_floor(&mut floor) })
        || epoch < floor
        || !(unsafe { identity_store_clock_floor(epoch) })
    {
        return false;
    }
    let applied = unsafe { identity_set_clock(epoch) };
    TIME_TRUSTED.store(applied, Ordering::Release);
    applied
}

#[cfg(test)]
mod tests {
    use super::valid_retained_time;

    #[test]
    fn retained_time_requires_a_saved_floor_and_excludes_rollback() {
        let floor = 1_800_000_000;
        assert!(valid_retained_time(floor, floor));
        assert!(valid_retained_time(floor + 30, floor));
        assert!(!valid_retained_time(floor - 1, floor));
        assert!(!valid_retained_time(floor, 0));
        assert!(!valid_retained_time(4_102_444_800, floor));
    }
}
