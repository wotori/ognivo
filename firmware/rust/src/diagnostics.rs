use core::{
    cell::UnsafeCell,
    ffi::{c_char, c_int, c_void},
};
use gateway_core::diagnostics::Journal;

#[derive(Clone, Copy)]
struct Event {
    code: &'static core::ffi::CStr,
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
    fn cJSON_CreateArray() -> *mut c_void;
    fn cJSON_CreateObject() -> *mut c_void;
    fn cJSON_AddItemToArray(array: *mut c_void, item: *mut c_void) -> c_int;
    fn cJSON_AddNumberToObject(object: *mut c_void, key: *const c_char, number: f64)
        -> *mut c_void;
    fn cJSON_AddStringToObject(
        object: *mut c_void,
        key: *const c_char,
        text: *const c_char,
    ) -> *mut c_void;
    fn cJSON_Delete(object: *mut c_void);
}

#[no_mangle]
extern "C" fn diag_event(code: c_int, success: bool) {
    let codes = [
        c"boot",
        c"ethernet.address",
        c"relay.connected",
        c"relay.disconnected",
        c"config.apply",
        c"service.ap",
        c"sensor.reply",
        c"ota",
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

#[no_mangle]
extern "C" fn diag_events() -> *mut c_void {
    let mut snapshot = [None; DEPTH];
    unsafe {
        diagnostics_lock();
        for (slot, event) in snapshot.iter_mut().zip((*EVENTS.0.get()).events()) {
            *slot = Some(event);
        }
        diagnostics_unlock();
        let array = cJSON_CreateArray();
        if array.is_null() {
            return array;
        }
        for event in snapshot.into_iter().flatten() {
            let object = cJSON_CreateObject();
            if object.is_null() {
                break;
            }
            let level = if event.success { c"info" } else { c"warning" };
            cJSON_AddStringToObject(object, c"code".as_ptr(), event.code.as_ptr());
            cJSON_AddStringToObject(object, c"level".as_ptr(), level.as_ptr());
            cJSON_AddNumberToObject(object, c"monotonic_ms".as_ptr(), event.ms as f64);
            if cJSON_AddItemToArray(array, object) == 0 {
                cJSON_Delete(object);
                break;
            }
        }
        array
    }
}
