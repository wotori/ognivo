use alloc::vec::Vec;
use core::{
    cell::UnsafeCell,
    ffi::{c_int, c_void},
};
use gateway_core::diagnostics::Journal;
use gateway_protocol::wss::report::{Diagnostic, Level};

use crate::reports::as_cjson;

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
    let codes = [
        "boot",
        "ethernet.address",
        "relay.connected",
        "relay.disconnected",
        "config.apply",
        "service.ap",
        "sensor.reply",
        "ota",
    ];
    let Some(code) = codes.get(code as usize) else {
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
    let mut snapshot = [None; DEPTH];
    unsafe {
        diagnostics_lock();
        for (slot, event) in snapshot.iter_mut().zip((*EVENTS.0.get()).events()) {
            *slot = Some(event);
        }
        diagnostics_unlock();
    }
    snapshot
        .into_iter()
        .flatten()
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

#[no_mangle]
extern "C" fn diag_events() -> *mut c_void {
    as_cjson(serde_json::to_vec(&events()))
}
