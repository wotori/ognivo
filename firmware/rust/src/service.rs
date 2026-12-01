use core::{
    cell::UnsafeCell,
    ffi::{c_char, CStr},
};
use gateway_core::service::{Action, Window};

struct ButtonWindow(UnsafeCell<Window>);

// Every access to the window holds the ESP-IDF spinlock.
unsafe impl Sync for ButtonWindow {}
static WINDOW: ButtonWindow = ButtonWindow(UnsafeCell::new(Window::new()));

extern "C" {
    fn service_lock();
    fn service_unlock();
    fn esp_timer_get_time() -> i64;
}

pub fn deadline() -> Option<i64> {
    unsafe {
        service_lock();
        let result = (*WINDOW.0.get()).deadline(esp_timer_get_time());
        service_unlock();
        result
    }
}

#[no_mangle]
pub extern "C" fn service_window() -> bool {
    deadline().is_some()
}

#[no_mangle]
extern "C" fn ognivo_service_sample(pressed: bool) -> Action {
    unsafe {
        service_lock();
        let action = (*WINDOW.0.get()).sample(pressed, esp_timer_get_time());
        service_unlock();
        action
    }
}

#[no_mangle]
extern "C" fn ognivo_service_started() {
    unsafe {
        service_lock();
        (*WINDOW.0.get()).opened(esp_timer_get_time());
        service_unlock();
    }
}

#[no_mangle]
unsafe extern "C" fn ognivo_service_dns(
    packet: *mut u8,
    size: usize,
    received: usize,
    host: *const c_char,
) -> usize {
    let packet = unsafe { core::slice::from_raw_parts_mut(packet, size) };
    let host = unsafe { CStr::from_ptr(host) };
    gateway_protocol::service_dns::answer(packet, received, host.to_bytes()).unwrap_or(0)
}
