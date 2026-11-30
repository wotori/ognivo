use core::{
    ffi::{c_char, CStr},
    ptr,
};
use gateway_core::web_access;

#[no_mangle]
unsafe extern "C" fn ognivo_web_origin(origin: *const c_char, host: *const c_char) -> bool {
    let origin = unsafe { CStr::from_ptr(origin) };
    let host = unsafe { CStr::from_ptr(host) };
    web_access::valid_origin(origin.to_bytes(), host.to_bytes())
}

#[no_mangle]
unsafe extern "C" fn ognivo_web_host(header: *const c_char, host: *const c_char) -> bool {
    let header = unsafe { CStr::from_ptr(header) };
    let host = unsafe { CStr::from_ptr(host) };
    web_access::valid_host(header.to_bytes(), host.to_bytes())
}

#[no_mangle]
unsafe extern "C" fn ognivo_web_cookie(cookies: *const c_char) -> *const c_char {
    let cookies = unsafe { CStr::from_ptr(cookies) };
    web_access::session_cookie(cookies.to_bytes())
        .map_or(ptr::null(), |token| token.as_ptr().cast())
}

#[no_mangle]
extern "C" fn ognivo_web_login_delay(failures: &mut u32) -> i64 {
    web_access::login_delay(failures)
}

#[no_mangle]
extern "C" fn ognivo_web_session_ttl() -> i64 {
    web_access::SESSION_TTL_US
}

#[no_mangle]
extern "C" fn ognivo_web_access(limited: bool, viewer: bool, write: bool) -> bool {
    web_access::can_access_management(limited, viewer, write)
}
