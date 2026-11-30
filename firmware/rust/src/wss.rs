use core::ffi::{c_char, c_int, CStr};
use gateway_protocol::wss;

#[no_mangle]
unsafe extern "C" fn ognivo_wss_envelope(
    version: c_int,
    kind: *const c_char,
    id: *const c_char,
) -> bool {
    let (Ok(version), Ok(kind), Ok(id)) = (
        u8::try_from(version),
        CStr::from_ptr(kind).to_str(),
        CStr::from_ptr(id).to_str(),
    ) else {
        return false;
    };
    wss::valid_envelope(version, kind, id)
}

#[no_mangle]
unsafe extern "C" fn ognivo_wss_welcome(
    version: c_int,
    selected_version: c_int,
    id: *const c_char,
    session_id: *const c_char,
    reply_to: *const c_char,
    request: *const c_char,
) -> bool {
    let (Ok(version), Ok(selected_version)) =
        (u8::try_from(version), u8::try_from(selected_version))
    else {
        return false;
    };
    let [Ok(id), Ok(session_id), Ok(reply_to), Ok(request)] =
        [id, session_id, reply_to, request].map(|p| CStr::from_ptr(p).to_str())
    else {
        return false;
    };
    wss::valid_welcome(version, selected_version, id, session_id, reply_to, request)
}

#[no_mangle]
extern "C" fn ognivo_wss_limits(
    heartbeat: c_int,
    message: c_int,
    chunk: c_int,
    ports: c_int,
) -> bool {
    let (Ok(heartbeat), Ok(message), Ok(chunk), Ok(ports)) = (
        u8::try_from(heartbeat),
        usize::try_from(message),
        usize::try_from(chunk),
        usize::try_from(ports),
    ) else {
        return false;
    };
    wss::valid_limits(heartbeat, message, chunk, ports)
}
