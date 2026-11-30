use core::{
    ffi::{c_char, CStr},
    slice,
};
use gateway_protocol::wss::{Frame, MAX_MESSAGE_BYTES};

#[repr(C)]
pub struct Negotiation {
    heartbeat: u32,
    message_limit: usize,
    chunk_limit: usize,
    port_limit: usize,
    telemetry: bool,
    sid: [u8; 37],
}

/// Освобождать буфер после возврата можно сразу. Результат содержит свои копии.
#[no_mangle]
unsafe extern "C" fn ognivo_wss_negotiate(
    data: *const u8,
    len: usize,
    request: *const c_char,
    out: &mut Negotiation,
) -> bool {
    let Ok(request) = CStr::from_ptr(request).to_str() else {
        return false;
    };
    let Ok(frame) = Frame::decode(slice::from_raw_parts(data, len), MAX_MESSAGE_BYTES) else {
        return false;
    };
    let Ok(welcome) = frame.welcome(request) else {
        return false;
    };
    let Some(sid) = frame.session_id else {
        return false;
    };
    let mut id = [0; 37];
    id[..36].copy_from_slice(sid.as_bytes());
    *out = Negotiation {
        heartbeat: welcome.heartbeat_interval_s.into(),
        message_limit: welcome.max_message_bytes,
        chunk_limit: welcome.max_data_chunk_bytes,
        port_limit: welcome.max_open_channels,
        telemetry: welcome.telemetry,
        sid: id,
    };
    true
}

#[no_mangle]
unsafe extern "C" fn ognivo_wss_validate(data: *const u8, len: usize, cfg: &Negotiation) -> bool {
    let Ok(frame) = Frame::decode(slice::from_raw_parts(data, len), cfg.message_limit) else {
        return false;
    };
    let Ok(sid) = core::str::from_utf8(&cfg.sid[..36]) else {
        return false;
    };
    frame.in_session(sid).is_ok() && frame.validate_device_input(cfg.chunk_limit).is_ok()
}
