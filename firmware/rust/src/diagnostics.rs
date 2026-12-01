use alloc::vec::Vec;
use core::{cell::UnsafeCell, ffi::c_int};
use gateway_core::diagnostics::Journal;
use gateway_protocol::wss::report::{Diagnostic, Level, DIAGNOSTIC_CODES};

#[derive(Clone, Copy)]
struct Event {
    code: &'static str,
    success: bool,
    ms: i64,
}

const DEPTH: usize = 32;
struct Events(UnsafeCell<Journal<Event, DEPTH>>);
static EVENTS: Events = Events(UnsafeCell::new(Journal::new()));
// Только функции ниже обращаются к журналу под spinlock ESP-IDF.
unsafe impl Sync for Events {}

extern "C" {
    fn diagnostics_lock();
    fn diagnostics_unlock();
    fn esp_timer_get_time() -> i64;
}

#[no_mangle]
pub extern "C" fn diag_event(code: c_int, success: bool) {
    let Some(code) = DIAGNOSTIC_CODES.get(code as usize) else {
        return;
    };
    unsafe {
        diagnostics_lock();
        (*EVENTS.0.get()).push(Event {
            code,
            success,
            ms: esp_timer_get_time() / 1000,
        });
        diagnostics_unlock();
    }
}

pub fn events() -> Vec<Diagnostic> {
    latest_events(DEPTH)
}

pub fn latest_events(limit: usize) -> Vec<Diagnostic> {
    let mut snapshot = [None; DEPTH];
    unsafe {
        diagnostics_lock();
        for (slot, event) in snapshot.iter_mut().zip((*EVENTS.0.get()).events()) {
            *slot = Some(event);
        }
        diagnostics_unlock();
    }
    let skip = snapshot.iter().flatten().count().saturating_sub(limit);
    snapshot
        .into_iter()
        .flatten()
        .skip(skip)
        .map(|event| Diagnostic {
            code: event.code.into(),
            level: if event.success {
                Level::Info
            } else {
                Level::Warning
            },
            monotonic_ms: event.ms as u64,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicBool, Ordering};

    static LOCKED: AtomicBool = AtomicBool::new(false);

    #[no_mangle]
    extern "C" fn diagnostics_lock() {
        while LOCKED.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
    }

    #[no_mangle]
    extern "C" fn diagnostics_unlock() {
        LOCKED.store(false, Ordering::Release);
    }
}
