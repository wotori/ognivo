use core::ffi::{c_char, CStr};

use gateway_protocol::deadline;

#[no_mangle]
unsafe extern "C" fn ognivo_deadline_live(text: *const c_char, now: i64) -> bool {
    let text = unsafe { CStr::from_ptr(text) };
    text.to_str()
        .ok()
        .and_then(deadline::parse)
        .is_some_and(|expires| deadline::is_live(expires, now))
}
