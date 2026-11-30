use alloc::{ffi::CString, string::ToString, vec};
use core::{
    ffi::{c_char, c_int, c_void, CStr},
    ptr, slice,
};
use gateway_core::command_journal::{self, Decision, Request, Reservation};
use gateway_protocol::{
    deadline,
    wss::{Frame, RemoteCommand, MAX_MESSAGE_BYTES},
};
use serde_json::{json, Value};

use crate::command_store::CommandStore;

extern "C" {
    fn relay_command_time(now: &mut i64) -> bool;
    fn settings_action(
        op: *const c_char,
        id: *const c_char,
        base: u32,
        data: *const u8,
        len: usize,
        out: *mut u8,
        cap: usize,
    ) -> c_int;
    fn ota_download(
        id: *const c_char,
        manifest: *const c_char,
        release: *const c_char,
        token: *const c_char,
        port: u16,
        host: *const c_char,
    ) -> *mut c_void;
    fn diag_events() -> *mut c_void;
    fn cJSON_Parse(json: *const c_char) -> *mut c_void;
    fn cJSON_AddItemToObject(object: *mut c_void, name: *const c_char, item: *mut c_void) -> c_int;
    fn cJSON_Delete(item: *mut c_void);
    fn cJSON_PrintUnformatted(item: *const c_void) -> *mut c_char;
    fn cJSON_free(item: *mut c_void);
    fn mbedtls_sha256(data: *const u8, count: usize, digest: *mut u8, sha224: c_int) -> c_int;
}

fn cjson(value: Value) -> *mut c_void {
    let encoded = CString::new(value.to_string()).expect("JSON never includes a literal NUL");
    unsafe { cJSON_Parse(encoded.as_ptr()) }
}

fn config(op: &core::ffi::CStr, id: &str, base: u32, data: &[u8]) -> Option<Value> {
    let mut out = vec![0; 6144];
    let id = CString::new(id).ok()?;
    let code = unsafe {
        settings_action(
            op.as_ptr(),
            id.as_ptr(),
            base,
            data.as_ptr(),
            data.len(),
            out.as_mut_ptr(),
            out.len(),
        )
    };
    if code != 200 {
        return None;
    }
    let size = out.iter().position(|ch| *ch == 0)?;
    serde_json::from_slice(&out[..size]).ok()
}

#[no_mangle]
extern "C" fn device_config() -> *mut c_void {
    config(c"config", "", 0, &[]).map_or(ptr::null_mut(), cjson)
}

fn rejected(id: &str, state: &str, reason: &str) -> *mut c_void {
    cjson(json!({"job_id":id,"state":state,"reason":reason}))
}

fn config_result(id: &str, data: Option<Value>) -> *mut c_void {
    data.map_or_else(
        || rejected(id, "failed", "config_rejected"),
        |v| cjson(json!({"job_id":id,"state":v["state"],"config_revision":v["config_revision"]})),
    )
}

#[no_mangle]
unsafe extern "C" fn run_remote_job(
    data: *const u8,
    len: usize,
    host: *const c_char,
) -> *mut c_void {
    // Transport has already checked the session. Read the original bounded
    // message here so routing never relies on cJSON's number conversions.
    let data = unsafe { slice::from_raw_parts(data, len) };
    let Ok(frame) = Frame::decode(data, MAX_MESSAGE_BYTES) else {
        return ptr::null_mut();
    };
    let id = frame.id;
    let Ok(job) = frame.remote_job() else {
        return rejected(id, "failed", "invalid_job");
    };
    let mut now = 0;
    let Some(expires) = deadline::parse(job.expires_at).filter(|&expiry| {
        (unsafe { relay_command_time(&mut now) }) && deadline::is_live(expiry, now)
    }) else {
        return rejected(id, "expired", "deadline");
    };
    let Some(request) = journal_request(&frame, expires) else {
        return rejected(id, "failed", "invalid_job");
    };
    // The relay task serializes calls to this function. Commit the reservation
    // before a command can change configuration or start an update.
    let Ok(mut store) = CommandStore::open() else {
        return rejected(id, "failed", "command_storage");
    };
    match command_journal::reserve(&mut store, request, now) {
        Ok(Decision::Execute(reservation)) => {
            let response = execute(id, job.command, host);
            if persist_result(reservation, &mut store, response) {
                response
            } else {
                unsafe { cJSON_Delete(response) };
                rejected(id, "unknown_outcome", "result_storage")
            }
        }
        Ok(Decision::Replay(result)) => {
            let replayed = CString::new(result).map_or(ptr::null_mut(), |json| unsafe {
                cJSON_Parse(json.as_ptr())
            });
            if replayed.is_null() {
                rejected(id, "unknown_outcome", "result_storage")
            } else {
                replayed
            }
        }
        Ok(Decision::Interrupted) => rejected(id, "unknown_outcome", "interrupted_command"),
        Ok(Decision::Conflict) => rejected(id, "failed", "conflict"),
        Ok(Decision::Busy) => rejected(id, "failed", "busy"),
        Ok(Decision::Expired) => rejected(id, "expired", "deadline"),
        Err(_) => rejected(id, "failed", "command_storage"),
    }
}

fn journal_request(frame: &Frame<'_>, expires: i64) -> Option<Request> {
    let mut body: Value = serde_json::from_str(frame.body.get()).ok()?;
    body.sort_all_objects();
    let encoded = serde_json::to_vec(&(frame.kind, body)).ok()?;
    let mut fingerprint = [0; 32];
    if unsafe { mbedtls_sha256(encoded.as_ptr(), encoded.len(), fingerprint.as_mut_ptr(), 0) } != 0
    {
        return None;
    }
    Request::new(frame.id, fingerprint, expires)
}

fn persist_result(reservation: Reservation, store: &mut CommandStore, result: *mut c_void) -> bool {
    if result.is_null() {
        return false;
    }
    let json = unsafe { cJSON_PrintUnformatted(result) };
    if json.is_null() {
        return false;
    }
    let persisted = reservation.finish(store, unsafe { CStr::from_ptr(json) }.to_bytes());
    unsafe { cJSON_free(json.cast()) };
    persisted.is_ok()
}

fn execute(id: &str, command: RemoteCommand<'_>, host: *const c_char) -> *mut c_void {
    match command {
        RemoteCommand::Apply {
            revision,
            config: value,
        } => {
            let payload = alloc::format!("{{\"config\":{}}}", value.get());
            config_result(id, config(c"start", id, revision, payload.as_bytes()))
        }
        RemoteCommand::Finish {
            confirm,
            target,
            revision,
        } => {
            let op = if confirm { c"confirm_at" } else { c"cancel_at" };
            config_result(id, config(op, target, revision, &[]))
        }
        RemoteCommand::Update {
            release,
            manifest,
            token,
            port,
        } => {
            let result = begin_update(id, manifest, release, token, port, host);
            if result.is_null() {
                return rejected(id, "failed", "release_rejected");
            }
            result
        }
        RemoteCommand::Diagnostics => {
            let response = cjson(json!({"job_id":id,"state":"succeeded"}));
            if !response.is_null() {
                let events = unsafe { diag_events() };
                if !events.is_null()
                    && unsafe { cJSON_AddItemToObject(response, c"events".as_ptr(), events) } == 0
                {
                    unsafe { cJSON_Delete(events) };
                }
            }
            response
        }
        RemoteCommand::Reboot => rejected(id, "failed", "unsupported_command"),
    }
}

fn begin_update(
    id: &str,
    manifest: &str,
    release: &str,
    token: &str,
    port: u16,
    host: *const c_char,
) -> *mut c_void {
    let strings = [id, manifest, release, token].map(CString::new);
    let [Ok(id), Ok(manifest), Ok(release), Ok(token)] = strings else {
        return ptr::null_mut();
    };
    unsafe {
        ota_download(
            id.as_ptr(),
            manifest.as_ptr(),
            release.as_ptr(),
            token.as_ptr(),
            port,
            host,
        )
    }
}
