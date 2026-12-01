use core::{
    ffi::{c_char, c_void, CStr},
    sync::atomic::{AtomicBool, Ordering},
};
use gateway_core::maintenance::ActivityGate;
use gateway_protocol::{
    deadline::utc_from_calendar,
    time_bootstrap::VALID_EPOCH,
    wss::report::{CertificateValidity, StartupClockSource},
};

static TIME_TRUSTED: AtomicBool = AtomicBool::new(false);
static CLOCK_WRITE: ActivityGate = ActivityGate::new();

extern "C" {
    fn esp_fill_random(buffer: *mut c_void, length: usize);
    fn identity_load() -> bool;
    fn enrollment_restore();
    fn identity_device_id() -> *const c_char;
    fn identity_boot_id() -> *mut [u8; 37];
    fn identity_rtc_retained() -> bool;
    fn identity_clock_floor(floor: &mut i64) -> bool;
    fn identity_store_clock_floor(epoch: i64) -> bool;
    fn identity_set_clock(epoch: i64) -> bool;
    fn diagnostic_certificates_init();
    fn diagnostic_certificates(out: &mut [CertificateWindow; 2]);
    fn relay_utc() -> i64;
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CertificateWindow {
    status: i32,
    not_before: [i32; 6],
    not_after: [i32; 6],
}

impl CertificateWindow {
    fn validity(self, now: Option<i64>) -> CertificateValidity {
        use CertificateValidity::*;
        if self.status == 0 {
            return Missing;
        }
        let bounds = utc_from_calendar(self.not_before).zip(utc_from_calendar(self.not_after));
        let Some((start, end)) = bounds.filter(|&(start, end)| self.status == 1 && end >= start)
        else {
            return Invalid;
        };
        match now {
            None => UntrustedClock,
            Some(now) if now < start => NotYetValid,
            Some(now) if now > end => Expired,
            Some(now) if end.saturating_sub(now) <= 30 * 86_400 => Expiring,
            Some(_) => Valid,
        }
    }
}

pub fn certificate_validity(now: Option<i64>) -> [CertificateValidity; 2] {
    let mut windows = [CertificateWindow::default(); 2];
    // The adapter parses the provisioned certificates only at startup.
    unsafe { diagnostic_certificates(&mut windows) };
    windows.map(|window| window.validity(now))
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
        unsafe {
            enrollment_restore();
            diagnostic_certificates_init();
        }
        let mut floor = 0;
        let retained = unsafe {
            identity_rtc_retained()
                && identity_clock_floor(&mut floor)
                && valid_retained_time(relay_utc(), floor)
        };
        if retained {
            crate::diagnostics::record_clock_ready(StartupClockSource::Retained);
        }
        TIME_TRUSTED.store(retained, Ordering::Release);
    }
    provisioned
}

fn valid_retained_time(epoch: i64, floor: i64) -> bool {
    VALID_EPOCH.contains(&epoch) && VALID_EPOCH.contains(&floor) && epoch >= floor
}

#[no_mangle]
pub extern "C" fn trusted_time() -> bool {
    TIME_TRUSTED.load(Ordering::Acquire)
}

pub fn set_clock(epoch: i64) -> bool {
    update_clock(epoch, StartupClockSource::Service)
}

pub fn bootstrap_clock(epoch: i64, server_position: u8) -> bool {
    update_clock(epoch, StartupClockSource::Signed { server_position })
}

fn update_clock(epoch: i64, source: StartupClockSource) -> bool {
    let Some(_write) = CLOCK_WRITE.acquire() else {
        return false;
    };
    if !VALID_EPOCH.contains(&epoch)
        || (matches!(source, StartupClockSource::Signed { .. }) && trusted_time())
    {
        return false;
    }
    // Persist the floor before exposing the new time to TLS and telemetry.
    let mut floor = 0;
    if !(unsafe { identity_clock_floor(&mut floor) })
        || epoch < floor
        || !(unsafe { identity_store_clock_floor(epoch) })
    {
        return false;
    }
    let applied = unsafe { identity_set_clock(epoch) };
    if applied {
        crate::diagnostics::record_clock_ready(source);
    }
    TIME_TRUSTED.store(applied, Ordering::Release);
    applied
}

#[cfg(test)]
mod tests {
    use super::{
        bootstrap_clock, set_clock, trusted_time, valid_retained_time, CertificateValidity,
        CertificateWindow,
    };
    use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};
    use gateway_protocol::deadline::parse;

    static FLOOR: AtomicI64 = AtomicI64::new(0);
    static WALL_CLOCK: AtomicI64 = AtomicI64::new(0);
    static STORAGE_READY: AtomicBool = AtomicBool::new(true);

    #[no_mangle]
    extern "C" fn identity_clock_floor(floor: &mut i64) -> bool {
        *floor = FLOOR.load(Ordering::Relaxed);
        true
    }

    #[no_mangle]
    extern "C" fn identity_store_clock_floor(epoch: i64) -> bool {
        if !STORAGE_READY.load(Ordering::Relaxed) {
            return false;
        }
        FLOOR.store(epoch, Ordering::Relaxed);
        true
    }

    #[no_mangle]
    extern "C" fn identity_set_clock(epoch: i64) -> bool {
        assert_eq!(FLOOR.load(Ordering::Relaxed), epoch);
        WALL_CLOCK.store(epoch, Ordering::Relaxed);
        true
    }

    #[test]
    fn signed_time_requires_a_durable_floor_and_cannot_replace_a_trusted_clock() {
        let floor = 1_800_000_000;
        FLOOR.store(floor, Ordering::Relaxed);
        assert!(!bootstrap_clock(floor - 1, 1));
        assert_eq!(WALL_CLOCK.load(Ordering::Relaxed), 0);
        STORAGE_READY.store(false, Ordering::Relaxed);
        assert!(!bootstrap_clock(floor + 1, 1));
        assert!(!trusted_time());
        assert!(crate::diagnostics::startup().clock.is_none());
        assert_eq!(WALL_CLOCK.load(Ordering::Relaxed), 0);
        STORAGE_READY.store(true, Ordering::Relaxed);
        assert!(bootstrap_clock(floor + 1, 2));
        assert!(trusted_time());
        assert!(!bootstrap_clock(floor + 2, 1));
        assert_eq!(WALL_CLOCK.load(Ordering::Relaxed), floor + 1);
        assert!(set_clock(floor + 2));
        assert_eq!(WALL_CLOCK.load(Ordering::Relaxed), floor + 2);
        let clock = crate::diagnostics::startup().clock.unwrap();
        assert_eq!(
            serde_json::to_value(clock).unwrap(),
            serde_json::json!({"ready_ms": clock.ready_ms, "source": "signed", "server_position": 2})
        );
    }

    #[test]
    fn retained_time_requires_a_saved_floor_and_excludes_rollback() {
        let floor = 1_800_000_000;
        assert!(valid_retained_time(floor, floor));
        assert!(valid_retained_time(floor + 30, floor));
        assert!(!valid_retained_time(floor - 1, floor));
        assert!(!valid_retained_time(floor, 0));
        assert!(!valid_retained_time(4_102_444_800, floor));
    }

    #[test]
    fn certificate_report_uses_utc_boundaries_and_requires_trusted_time() {
        use CertificateValidity::*;
        let window = CertificateWindow {
            status: 1,
            not_before: [2026, 1, 1, 0, 0, 0],
            not_after: [2026, 3, 1, 0, 0, 0],
        };
        assert_eq!(window.validity(None), UntrustedClock);
        assert_eq!(window.validity(parse("2025-12-31T23:59:59Z")), NotYetValid);
        assert_eq!(window.validity(parse("2026-01-01T00:00:00Z")), Valid);
        assert_eq!(window.validity(parse("2026-01-30T00:00:00Z")), Expiring);
        assert_eq!(window.validity(parse("2026-03-01T00:00:00Z")), Expiring);
        assert_eq!(window.validity(parse("2026-03-01T00:00:01Z")), Expired);
        assert_eq!(CertificateWindow::default().validity(None), Missing);
        assert_eq!(
            CertificateWindow {
                not_after: [2026, 2, 30, 0, 0, 0],
                ..window
            }
            .validity(None),
            Invalid
        );
        assert_eq!(
            CertificateWindow {
                status: -1,
                ..window
            }
            .validity(None),
            Invalid
        );
    }
}
