use alloc::{string::String, vec};
use core::ffi::{c_char, c_int, c_void, CStr};
use gateway_protocol::wss::uuid;

use super::{job_report, now, Record, Writer, BOOT_CHECKED};
use crate::{reports::as_cjson, MAINTENANCE_ACTIVITY};
use core::sync::atomic::Ordering;

extern "C" {
    fn httpd_req_recv(request: *mut c_void, buf: *mut u8, len: usize) -> c_int;
    fn api_header(request: *mut c_void, name: *const c_char, buf: *mut u8, cap: usize) -> bool;
    fn api_json(request: *mut c_void, status: c_int, body: *mut c_void) -> c_int;
    fn api_error(request: *mut c_void, status: c_int, code: *const c_char) -> c_int;
}

enum Operation<'a> {
    Create,
    Upload(&'a str),
    Activate(&'a str),
}
type HttpError = (c_int, &'static CStr);

fn operation(uri: &str, method: u32) -> Result<Operation<'_>, HttpError> {
    let remain = uri
        .strip_prefix("/api/v1/firmware/jobs")
        .ok_or((404, c"not_found"))?;
    if remain.is_empty() && method == 1 {
        return Ok(Operation::Create);
    }
    let (id, action) = remain
        .strip_prefix('/')
        .and_then(|rest| rest.split_once('/'))
        .filter(|(id, _)| uuid(id))
        .ok_or((404, c"unknown_job"))?;
    match (method, action) {
        (2, "image") => Ok(Operation::Upload(id)),
        (1, "activate") => Ok(Operation::Activate(id)),
        _ => Err((404, c"not_found")),
    }
}

fn read(request: *mut c_void, data: &mut [u8]) -> c_int {
    unsafe { httpd_req_recv(request, data.as_mut_ptr(), data.len()) }
}

fn read_manifest(request: *mut c_void, length: usize) -> Option<String> {
    if !(1..=8300).contains(&length) {
        return None;
    }
    let mut body = vec![0; length];
    let mut offset = 0;
    let deadline = now().saturating_add(10_000_000);
    while offset < length && now() < deadline {
        let count = usize::try_from(read(request, &mut body[offset..])).ok()?;
        if count == 0 || count > length - offset {
            return None;
        }
        offset += count;
    }
    if offset != length {
        return None;
    }
    let mut json: serde_json::Value = serde_json::from_slice(&body).ok()?;
    match json.get_mut("manifest_jws")?.take() {
        serde_json::Value::String(jws) => Some(jws),
        _ => None,
    }
}

fn idempotency_key(request: *mut c_void, buffer: &mut [u8; 40]) -> Result<&str, HttpError> {
    let result = unsafe {
        api_header(
            request,
            c"Idempotency-Key".as_ptr(),
            buffer.as_mut_ptr(),
            buffer.len(),
        )
    };
    if result {
        if let Some(id) = CStr::from_bytes_until_nul(buffer)
            .ok()
            .and_then(|id| id.to_str().ok())
            .filter(|id| uuid(id))
        {
            return Ok(id);
        }
    }
    Err((400, c"invalid_idempotency_key"))
}

fn http_action(
    request: *mut c_void,
    uri: &str,
    length: usize,
    method: u32,
) -> Result<(c_int, Record), HttpError> {
    if !BOOT_CHECKED.load(Ordering::Acquire) {
        return Err((409, c"updater_busy"));
    }
    let mut writer = Writer::acquire(0).ok_or((409, c"updater_busy"))?;
    match operation(uri, method)? {
        Operation::Create => {
            let mut key = [0; 40];
            let key = idempotency_key(request, &mut key)?;
            let jws = read_manifest(request, length).ok_or((422, c"manifest_rejected"))?;
            let record = writer
                .prepare(key, &jws, None)
                .map_err(|status| (status, c"manifest_rejected"))?;
            Ok((202, record))
        }
        Operation::Upload(id) => {
            let record = writer
                .for_job(id)
                .map_err(|status| (status, c"unknown_job"))?;
            let _activity = MAINTENANCE_ACTIVITY
                .acquire()
                .ok_or((409, c"updater_busy"))?;
            let updated = writer
                .stage(record, length, |data| read(request, data))
                .map_err(|status| (status, c"image_rejected"))?;
            Ok((200, updated))
        }
        Operation::Activate(id) => {
            let record = writer
                .for_job(id)
                .map_err(|status| (status, c"unknown_job"))?;
            let mut key = [0; 40];
            idempotency_key(request, &mut key)?;
            let _activity = MAINTENANCE_ACTIVITY
                .acquire()
                .ok_or((409, c"updater_busy"))?;
            let updated = writer
                .activate(record)
                .map_err(|status| (status, c"not_activated"))?;
            Ok((202, updated))
        }
    }
}

#[no_mangle]
unsafe extern "C" fn ognivo_ota_http(
    request: *mut c_void,
    uri: *const c_char,
    length: usize,
    method: u32,
) -> c_int {
    let uri = unsafe { CStr::from_ptr(uri) }.to_str().unwrap_or_default();
    match http_action(request, uri, length, method) {
        Ok((status, result)) => unsafe {
            api_json(
                request,
                status,
                as_cjson(serde_json::to_vec(&job_report(result))),
            )
        },
        Err((status, reason)) => unsafe { api_error(request, status, reason.as_ptr()) },
    }
}
