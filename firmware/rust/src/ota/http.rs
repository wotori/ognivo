use core::{ffi::c_int, sync::atomic::Ordering};
use gateway_protocol::wss::uuid;
use serde_json::Value;

use super::{job_report, Record, Writer, BOOT_CHECKED};
use crate::{
    web_api::{Failure, Method, Request},
    MAINTENANCE_ACTIVITY,
};

enum Operation<'a> {
    Create,
    Upload(&'a str),
    Activate(&'a str),
}

fn operation(uri: &str, method: Method) -> Result<Operation<'_>, Failure> {
    let remain = uri
        .strip_prefix("/api/v1/firmware/jobs")
        .ok_or((404, "not_found"))?;
    if remain.is_empty() && method == Method::Post {
        return Ok(Operation::Create);
    }
    let (id, action) = remain
        .strip_prefix('/')
        .and_then(|rest| rest.split_once('/'))
        .filter(|(id, _)| uuid(id))
        .ok_or((404, "unknown_job"))?;
    match (method, action) {
        (Method::Put, "image") => Ok(Operation::Upload(id)),
        (Method::Post, "activate") => Ok(Operation::Activate(id)),
        _ => Err((404, "not_found")),
    }
}

fn http_action(request: &Request, path: &str) -> Result<(c_int, Record), Failure> {
    if !BOOT_CHECKED.load(Ordering::Acquire) {
        return Err((409, "updater_busy"));
    }
    let mut writer = Writer::acquire(0).ok_or((409, "updater_busy"))?;
    match operation(path, request.method)? {
        Operation::Create => {
            let mut key = [0; 40];
            let key = request.idempotency_key(&mut key)?;
            let raw = request.body(8300).ok_or((422, "manifest_rejected"))?;
            let mut json: Value =
                serde_json::from_slice(&raw).map_err(|_| (422, "manifest_rejected"))?;
            let Some(Value::String(jws)) = json.get_mut("manifest_jws").map(Value::take) else {
                return Err((422, "manifest_rejected"));
            };
            let record = writer
                .prepare(key, &jws, None)
                .map_err(|status| (status, "manifest_rejected"))?;
            Ok((202, record))
        }
        Operation::Upload(id) => {
            let record = writer
                .for_job(id)
                .map_err(|status| (status, "unknown_job"))?;
            let _activity = MAINTENANCE_ACTIVITY
                .acquire()
                .ok_or((409, "updater_busy"))?;
            let updated = writer
                .stage(record, request.length, |data| request.receive(data))
                .map_err(|status| (status, "image_rejected"))?;
            Ok((200, updated))
        }
        Operation::Activate(id) => {
            let record = writer
                .for_job(id)
                .map_err(|status| (status, "unknown_job"))?;
            let mut key = [0; 40];
            request.idempotency_key(&mut key)?;
            let _activity = MAINTENANCE_ACTIVITY
                .acquire()
                .ok_or((409, "updater_busy"))?;
            let updated = writer
                .activate(record)
                .map_err(|status| (status, "not_activated"))?;
            Ok((202, updated))
        }
    }
}

pub fn handle(request: &Request, path: &str) -> Result<c_int, Failure> {
    let (status, record) = http_action(request, path)?;
    request.json(status, serde_json::to_vec(&job_report(record)))
}
