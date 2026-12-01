mod password;

use alloc::{ffi::CString, format, vec::Vec};
use core::ffi::{c_char, c_int, c_void, CStr};
use gateway_core::{
    config::MAX_CONFIG_JSON_BYTES,
    web_access::{self as access, Session},
};
use gateway_protocol::{
    deadline,
    wss::{connection_index, report::SupportReport, uuid},
};
use serde_json::{json, Value};

use crate::{
    diagnostics, enrollment, identity, ota, reports::DeviceSnapshot, service, settings, web_access,
};

const SESSION_COOKIE: &str = "Secure; HttpOnly; SameSite=Strict; Path=/";
const CONTENT_SECURITY: &CStr = c"default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'";

pub type Failure = (c_int, &'static str);
type Response = Result<c_int, Failure>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Put,
    Delete,
}

pub struct Request {
    handle: *mut c_void,
    pub length: usize,
    pub method: Method,
}

extern "C" {
    fn esp_timer_get_time() -> i64;
    fn ota_schedule_restart();
    fn httpd_req_recv(request: *mut c_void, out: *mut u8, length: usize) -> c_int;
    fn httpd_resp_set_hdr(request: *mut c_void, key: *const c_char, value: *const c_char) -> c_int;
    fn web_header(request: *mut c_void, key: *const c_char, out: *mut u8, length: usize) -> usize;
    fn web_send(
        request: *mut c_void,
        status: *const c_char,
        mime: *const c_char,
        body: *const u8,
        length: usize,
    ) -> c_int;
    fn web_host() -> *const c_char;
    fn web_asset(asset: u32, length: &mut usize) -> *const u8;
    fn web_expiration(remaining: u32, out: *mut u8, length: usize) -> bool;
}

pub fn now() -> i64 {
    unsafe { esp_timer_get_time() }
}

impl Request {
    fn header<'a>(&self, key: &CStr, out: &'a mut [u8]) -> Option<&'a [u8]> {
        let length = unsafe { web_header(self.handle, key.as_ptr(), out.as_mut_ptr(), out.len()) };
        if length == 0 || length >= out.len() {
            return None;
        }
        Some(&out[..length])
    }

    pub fn idempotency_key<'a>(&self, out: &'a mut [u8]) -> Result<&'a str, Failure> {
        self.header(c"Idempotency-Key", out)
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
            .filter(|id| uuid(id))
            .ok_or((400, "invalid_idempotency_key"))
    }

    pub fn receive(&self, buffer: &mut [u8]) -> c_int {
        unsafe { httpd_req_recv(self.handle, buffer.as_mut_ptr(), buffer.len()) }
    }

    pub fn body(&self, max: usize) -> Option<Vec<u8>> {
        if !(1..=max).contains(&self.length) {
            return None;
        }
        let end = now().saturating_add(10_000_000);
        let mut body = Vec::new();
        body.try_reserve_exact(self.length).ok()?;
        body.resize(self.length, 0);
        let mut used = 0;
        while used < body.len() {
            if now() >= end {
                return None;
            }
            let read = usize::try_from(self.receive(&mut body[used..])).ok()?;
            if read == 0 || read > body.len() - used {
                return None;
            }
            used += read;
        }
        (!body.contains(&0)).then_some(body)
    }

    fn object(&self, max: usize) -> Option<Value> {
        serde_json::from_slice(&self.body(max)?).ok()
    }

    fn response_header(&self, key: &CStr, value: &CStr) {
        // Header strings stay alive until the immediately following send.
        unsafe { httpd_resp_set_hdr(self.handle, key.as_ptr(), value.as_ptr()) };
    }

    fn send(&self, status: c_int, mime: &CStr, body: &[u8]) -> c_int {
        let status = match status {
            200 => c"200 OK",
            202 => c"202 Accepted",
            204 => c"204 No Content",
            400 => c"400 Bad Request",
            401 => c"401 Unauthorized",
            403 => c"403 Forbidden",
            404 => c"404 Not Found",
            409 => c"409 Conflict",
            412 => c"412 Precondition Failed",
            413 => c"413 Content Too Large",
            422 => c"422 Unprocessable Content",
            428 => c"428 Precondition Required",
            429 => c"429 Too Many Requests",
            _ => c"503 Service Unavailable",
        };
        unsafe {
            web_send(
                self.handle,
                status.as_ptr(),
                mime.as_ptr(),
                body.as_ptr(),
                body.len(),
            )
        }
    }

    pub fn json(&self, status: c_int, encoded: serde_json::Result<Vec<u8>>) -> Response {
        let body = encoded.map_err(|_| (503, "memory"))?;
        let mime = if status >= 400 {
            c"application/problem+json"
        } else {
            c"application/json"
        };
        Ok(self.send(status, mime, &body))
    }

    fn problem(&self, (status, code): Failure) -> c_int {
        self.json(
            status,
            serde_json::to_vec(&json!({"status":status,"code":code,"title":code})),
        )
        .unwrap_or(-1)
    }

    fn asset(&self, index: u32, mime: &CStr) -> Response {
        let mut size = 0;
        let data = unsafe { web_asset(index, &mut size) };
        if data.is_null() || size == 0 {
            return Err((503, "memory"));
        }
        if index == 0 {
            self.response_header(c"Content-Security-Policy", CONTENT_SECURITY);
        }
        Ok(self.send(200, mime, unsafe {
            core::slice::from_raw_parts(data, size)
        }))
    }
}

fn session_response(request: &Request, session: &Session, new: bool) -> Response {
    let mut utc = [0; 32];
    let remaining = session.remaining_seconds(now());
    if !unsafe { web_expiration(remaining, utc.as_mut_ptr(), utc.len()) } {
        return Err((503, "clock_unavailable"));
    }
    let expires = CStr::from_bytes_until_nul(&utc)
        .ok()
        .and_then(|value| value.to_str().ok())
        .ok_or((503, "clock_unavailable"))?;
    let csrf = core::str::from_utf8(&session.csrf).map_err(|_| (503, "memory"))?;
    let value = json!({
        "role":if session.viewer { "viewer" } else { "admin" },
        "csrf_token":csrf, "expires_at":expires, "password_change_required":session.limited
    });
    let cookie = if new {
        let token = core::str::from_utf8(&session.token).map_err(|_| (503, "memory"))?;
        let cookie = format!("gateway_session={token}; {SESSION_COOKIE}; Max-Age={remaining}");
        Some(CString::new(cookie).map_err(|_| (503, "memory"))?)
    } else {
        None
    };
    let body = serde_json::to_vec(&value).map_err(|_| (503, "memory"))?;
    if let Some(cookie) = &cookie {
        request.response_header(c"Set-Cookie", cookie);
    }
    Ok(request.send(200, c"application/json", &body))
}

fn login(request: &Request) -> Response {
    if !web_access::login_allowed(now()) {
        return Err((429, "login_backoff"));
    }
    let form = request.object(512).ok_or((400, "invalid_login"))?;
    let name = form["username"].as_str().unwrap_or_default();
    let value = form["password"].as_str().unwrap_or_default();
    let Some((limited, viewer)) = password::authenticate(name, value) else {
        web_access::login_failed(now());
        return Err((401, "invalid_login"));
    };
    let factory_until = limited.then(require_service).transpose()?;
    session_response(
        request,
        &web_access::open(now(), factory_until, viewer),
        true,
    )
}

const PHYSICAL_SERVICE_REQUIRED: Failure = (403, "physical_service_required");

fn require_service() -> Result<i64, Failure> {
    service::deadline().ok_or(PHYSICAL_SERVICE_REQUIRED)
}

fn check_service(deadline: i64) -> Result<(), Failure> {
    (now() < deadline)
        .then_some(())
        .ok_or(PHYSICAL_SERVICE_REQUIRED)
}

fn configured_session(request: &Request, write: bool) -> Result<Session, Failure> {
    let mut cookies = [0; 384];
    let cookies = request
        .header(c"Cookie", &mut cookies)
        .ok_or((401, "login_required"))?;
    let mut csrf = [0; 70];
    let csrf = write.then(|| {
        request
            .header(c"X-CSRF-Token", &mut csrf)
            .unwrap_or_default()
    });
    web_access::authenticate(cookies, csrf, now()).map_err(|csrf| {
        if csrf {
            (403, "csrf")
        } else {
            (401, "login_required")
        }
    })
}

fn change_password(request: &Request, session: &Session) -> Response {
    let form = request.object(256).ok_or((422, "invalid_password"))?;
    let value = form["password"].as_str().unwrap_or_default();
    password::change(value, || !session.limited || session.active(now())).map_err(|error| {
        match error {
            password::ChangeError::Storage => (503, "storage"),
            password::ChangeError::Invalid => (422, "invalid_password"),
            password::ChangeError::WindowExpired => (401, "login_required"),
        }
    })?;
    web_access::clear();
    Ok(request.send(204, c"application/json", &[]))
}

fn set_clock(request: &Request) -> Response {
    let window = require_service()?;
    let form = request.object(96).ok_or((422, "invalid_time"))?;
    let epoch = form["utc"]
        .as_str()
        .and_then(deadline::parse)
        .ok_or((422, "invalid_time"))?;
    check_service(window)?;
    if !identity::set_clock(epoch) {
        return Err((422, "invalid_time"));
    }
    request.json(200, serde_json::to_vec(&DeviceSnapshot::read().status()))
}

fn device_enrollment(request: &Request) -> Response {
    if request.method == Method::Get {
        return request.json(
            200,
            serde_json::to_vec(&json!({"state": enrollment::status()})),
        );
    }
    let window = require_service()?;
    let form = request
        .object(160)
        .ok_or((422, "invalid_enrollment_claim"))?;
    let claim = form["claim_token"]
        .as_str()
        .ok_or((422, "invalid_enrollment_claim"))?;
    check_service(window)?;
    enrollment::submit(claim)?;
    request.json(
        202,
        serde_json::to_vec(&json!({"state": enrollment::status()})),
    )
}

fn restart_after_enrollment(request: &Request) -> Response {
    let window = require_service()?;
    if !enrollment::restart_required() {
        return Err((409, "enrollment_restart_not_required"));
    }
    // Keep other flash operations excluded until the restart takes effect.
    let activity = crate::MAINTENANCE_ACTIVITY
        .acquire()
        .ok_or((409, "updater_busy"))?;
    check_service(window)?;
    let result = request.send(204, c"application/json", &[]);
    if result == 0 {
        core::mem::forget(activity);
        unsafe { ota_schedule_restart() };
    }
    Ok(result)
}

fn revision(input: &[u8]) -> Option<u32> {
    let inner = input.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    if inner.is_empty() || !inner.iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(inner).ok()?.parse().ok()
}

fn config(request: &Request) -> Response {
    let value = settings::action("config", "", 0, &[])?;
    let active = value["active_revision"].as_u64().ok_or((503, "storage"))?;
    let etag = CString::new(format!("\"{active}\"")).map_err(|_| (503, "memory"))?;
    let body = serde_json::to_vec(&value).map_err(|_| (503, "memory"))?;
    request.response_header(c"ETag", &etag);
    Ok(request.send(200, c"application/json", &body))
}

fn start_trial(request: &Request) -> Response {
    let mut id_buf = [0; 48];
    let id = request.idempotency_key(&mut id_buf)?;
    let mut match_buf = [0; 32];
    let header = request
        .header(c"If-Match", &mut match_buf)
        .ok_or((428, "revision_required"))?;
    let revision = revision(header).ok_or((412, "stale_revision"))?;
    let max_body = MAX_CONFIG_JSON_BYTES + 1024;
    if request.length > max_body {
        return Err((413, "config_too_large"));
    }
    let body = request.body(max_body).ok_or((422, "invalid_config"))?;
    let result = settings::action("start", id, revision, &body)?;
    request.json(202, serde_json::to_vec(&result))
}

fn change_trial(request: &Request, tail: &str) -> Response {
    match request.method {
        Method::Post => {
            let id = tail
                .strip_suffix("/confirm")
                .filter(|id| uuid(id))
                .ok_or((404, "unknown_job"))?;
            let mut key = [0; 48];
            request.idempotency_key(&mut key)?;
            let result = settings::action("confirm", id, 0, &[])?;
            request.json(202, serde_json::to_vec(&result))
        }
        Method::Delete if uuid(tail) => {
            let result = settings::action("cancel", tail, 0, &[])?;
            request.json(202, serde_json::to_vec(&result))
        }
        _ => Err((404, "unknown_job")),
    }
}

fn wake_profile(request: &Request) -> Response {
    let body = request.body(512).ok_or((422, "invalid_request"))?;
    let fields: Value = serde_json::from_slice(&body).map_err(|_| (422, "invalid_request"))?;
    let index = fields["profile"]
        .as_u64()
        .and_then(|value| u8::try_from(value).ok())
        .and_then(connection_index)
        .ok_or((422, "connection_unavailable"))?;
    let revision = fields["config_revision"]
        .as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .ok_or((422, "invalid_target"))?;
    let until = fields["expires_at"]
        .as_str()
        .and_then(deadline::parse)
        .ok_or((422, "invalid_deadline"))?;
    settings::wake_profile(index, revision, until).map_err(|reason| {
        let status = match reason {
            "stale_revision" => 412,
            "connection_busy" | "busy" => 409,
            "time_untrusted" => 503,
            _ => 422,
        };
        (status, reason)
    })?;
    Ok(request.send(204, c"application/json", &[]))
}

fn route(request: &Request, path: &str) -> Response {
    let host = unsafe { CStr::from_ptr(web_host()) }.to_bytes();
    let mut value = [0; 160];
    let found = request
        .header(c"Host", &mut value[..140])
        .ok_or((403, "invalid_host"))?;
    if !access::valid_host(found, host) {
        return Err((403, "invalid_host"));
    }
    let write = request.method != Method::Get;
    if write {
        let origin = request
            .header(c"Origin", &mut value)
            .ok_or((403, "invalid_origin"))?;
        if !access::valid_origin(origin, host) {
            return Err((403, "invalid_origin"));
        }
    }
    match (request.method, path) {
        (Method::Get, "/") => return request.asset(0, c"text/html; charset=utf-8"),
        (Method::Get, "/app.js") => return request.asset(1, c"text/javascript"),
        (Method::Get, "/style.css") => return request.asset(2, c"text/css"),
        (Method::Post, "/api/v1/session") => return login(request),
        _ => (),
    }
    let session = configured_session(request, write)?;
    match (request.method, path) {
        (Method::Get, "/api/v1/session") => return session_response(request, &session, false),
        (Method::Delete, "/api/v1/session") => {
            web_access::close(&session);
            request.response_header(
                c"Set-Cookie",
                c"gateway_session=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
            );
            return Ok(request.send(204, c"application/json", &[]));
        }
        (Method::Put, "/api/v1/admin/password") if !session.viewer => {
            return change_password(request, &session)
        }
        _ => (),
    }
    if !access::can_access_management(session.limited, session.viewer, write) {
        return Err((403, "insufficient_role"));
    }
    match (request.method, path) {
        (Method::Get, "/api/v1/diagnostics") => {
            request.json(200, serde_json::to_vec(&diagnostics::events()))
        }
        (Method::Get, "/api/v1/diagnostics/report") => {
            let startup = diagnostics::startup();
            request.json(
                200,
                serde_json::to_vec(&SupportReport {
                    diagnostics: DeviceSnapshot::read().support(),
                    events: diagnostics::events(),
                    startup,
                }),
            )
        }
        (Method::Get, "/api/v1/status") => {
            request.json(200, serde_json::to_vec(&DeviceSnapshot::read().status()))
        }
        (Method::Put, "/api/v1/time") => set_clock(request),
        (Method::Get | Method::Post, "/api/v1/enrollment") => device_enrollment(request),
        (Method::Post, "/api/v1/enrollment/restart") => restart_after_enrollment(request),
        (Method::Get, "/api/v1/config") => config(request),
        (Method::Post, "/api/v1/config/trials") => start_trial(request),
        (Method::Post, "/api/v1/connections/wake") => wake_profile(request),
        (_, path) if path.starts_with("/api/v1/config/trials/") => {
            change_trial(request, &path["/api/v1/config/trials/".len()..])
        }
        (Method::Get, "/api/v1/firmware/jobs/current") => match ota::report() {
            Some(report) => request.json(200, serde_json::to_vec(&report)),
            None => Ok(request.send(204, c"application/json", &[])),
        },
        (_, path) if write && path.starts_with("/api/v1/firmware/jobs") => {
            ota::http::handle(request, path)
        }
        (Method::Get, path) => {
            let id = path
                .strip_prefix("/api/v1/jobs/")
                .filter(|id| uuid(id))
                .ok_or((404, "not_found"))?;
            if let Some(report) = ota::report().filter(|job| job.job_id == id) {
                request.json(200, serde_json::to_vec(&report))
            } else {
                let result = settings::action("job", id, 0, &[])?;
                request.json(200, serde_json::to_vec(&result))
            }
        }
        _ => Err((404, "not_found")),
    }
}

#[no_mangle]
unsafe extern "C" fn ognivo_web_route(
    handle: *mut c_void,
    uri: *const c_char,
    length: usize,
    method: u32,
) -> c_int {
    let method = match method {
        0 => Method::Get,
        1 => Method::Post,
        2 => Method::Put,
        3 => Method::Delete,
        _ => return -1,
    };
    let request = Request {
        handle,
        length,
        method,
    };
    let path = unsafe { CStr::from_ptr(uri) }.to_str().unwrap_or_default();
    route(&request, path).unwrap_or_else(|error| request.problem(error))
}

#[cfg(test)]
mod tests {
    use super::revision;

    #[test]
    fn if_match_requires_a_quoted_revision_in_range() {
        assert_eq!(revision(b"\"1\""), Some(1));
        assert_eq!(revision(b"\"4294967295\""), Some(u32::MAX));
        for tag in [
            b"1".as_slice(),
            b"W/\"1\"",
            b"\"+1\"",
            b"\"4294967296\"",
            b"\"1\", \"2\"",
        ] {
            assert_eq!(revision(tag), None);
        }
    }
}
