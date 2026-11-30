use core::{
    cell::UnsafeCell,
    ffi::{c_char, c_int, c_void, CStr},
};
use gateway_core::web_access::{self, Auth, Session, Sessions, TOKEN_LEN};

struct HttpSessions(UnsafeCell<Sessions>);

// ESP-IDF invokes these handlers serially from the sole HTTPS server task.
unsafe impl Sync for HttpSessions {}
static SESSIONS: HttpSessions = HttpSessions(UnsafeCell::new(Sessions::new()));

extern "C" {
    fn esp_fill_random(buffer: *mut c_void, length: usize);
    fn mbedtls_ct_memcmp(left: *const c_void, right: *const c_void, length: usize) -> c_int;
}

#[repr(C)]
struct SessionView {
    remaining_seconds: u32,
    limited: bool,
    viewer: bool,
    token: [u8; TOKEN_LEN + 1],
    csrf: [u8; TOKEN_LEN + 1],
}

impl SessionView {
    fn from_session(session: &Session, now: i64) -> Self {
        let mut view = Self {
            remaining_seconds: session.remaining_seconds(now),
            limited: session.limited,
            viewer: session.viewer,
            token: [0; TOKEN_LEN + 1],
            csrf: [0; TOKEN_LEN + 1],
        };
        view.token[..TOKEN_LEN].copy_from_slice(&session.token);
        view.csrf[..TOKEN_LEN].copy_from_slice(&session.csrf);
        view
    }
}

fn equal(left: &[u8; TOKEN_LEN], right: &[u8; TOKEN_LEN]) -> bool {
    unsafe { mbedtls_ct_memcmp(left.as_ptr().cast(), right.as_ptr().cast(), TOKEN_LEN) == 0 }
}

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
unsafe extern "C" fn ognivo_web_login_allowed(now: i64) -> bool {
    unsafe { (&*SESSIONS.0.get()).login_allowed(now) }
}

#[no_mangle]
unsafe extern "C" fn ognivo_web_login_failed(now: i64) {
    unsafe { (&mut *SESSIONS.0.get()).login_failed(now) };
}

#[no_mangle]
unsafe extern "C" fn ognivo_web_session_open(
    now: i64,
    limited: bool,
    viewer: bool,
    out: *mut SessionView,
) {
    let mut random = [[0u8; TOKEN_LEN / 2]; 2];
    unsafe { esp_fill_random(random.as_mut_ptr().cast(), core::mem::size_of_val(&random)) };
    let tokens = random.map(|bytes| {
        let mut token = [0; TOKEN_LEN];
        let digits = b"0123456789abcdef";
        for (byte, pair) in bytes.iter().zip(token.chunks_exact_mut(2)) {
            pair[0] = digits[(byte >> 4) as usize];
            pair[1] = digits[(byte & 15) as usize];
        }
        token
    });
    let session = unsafe { (&mut *SESSIONS.0.get()).open(now, tokens, limited, viewer) };
    unsafe { out.write(SessionView::from_session(session, now)) };
}

#[no_mangle]
unsafe extern "C" fn ognivo_web_session_check(
    cookies: *const c_char,
    csrf: *const c_char,
    now: i64,
    out: *mut SessionView,
) -> c_int {
    let cookies = unsafe { CStr::from_ptr(cookies) }.to_bytes();
    let csrf = (!csrf.is_null()).then(|| unsafe { CStr::from_ptr(csrf) }.to_bytes());
    match unsafe { (&*SESSIONS.0.get()).authenticate(cookies, csrf, now, equal) } {
        Auth::Missing => 0,
        Auth::Csrf => 1,
        Auth::Valid(session) => {
            unsafe { out.write(SessionView::from_session(session, now)) };
            2
        }
    }
}

#[no_mangle]
unsafe extern "C" fn ognivo_web_session_close(view: &SessionView) {
    let token = view.token.first_chunk::<TOKEN_LEN>().unwrap();
    unsafe { (&mut *SESSIONS.0.get()).close(token, equal) };
}

#[no_mangle]
unsafe extern "C" fn ognivo_web_session_clear() {
    unsafe { (&mut *SESSIONS.0.get()).clear() };
}

#[no_mangle]
extern "C" fn ognivo_web_access(limited: bool, viewer: bool, write: bool) -> bool {
    web_access::can_access_management(limited, viewer, write)
}
