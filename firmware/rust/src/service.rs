use core::{
    cell::UnsafeCell,
    ffi::{c_char, CStr},
};
use gateway_core::service::{Action, Window};

struct ButtonWindow(UnsafeCell<Window>);

// The service button task is the only caller of the mutable window functions.
unsafe impl Sync for ButtonWindow {}
static WINDOW: ButtonWindow = ButtonWindow(UnsafeCell::new(Window::new()));

#[no_mangle]
unsafe extern "C" fn ognivo_service_sample(pressed: bool, now_us: i64) -> Action {
    unsafe { (*WINDOW.0.get()).sample(pressed, now_us) }
}

#[no_mangle]
unsafe extern "C" fn ognivo_service_started(now_us: i64) {
    unsafe { (*WINDOW.0.get()).opened(now_us) };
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
