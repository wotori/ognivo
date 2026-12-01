use crate::identity::{fill_random, write_hex};
use core::{
    cell::UnsafeCell,
    ffi::{c_int, c_void},
};
use gateway_core::web_access::{Auth, Session, Sessions, TOKEN_LEN};

struct HttpSessions(UnsafeCell<Sessions>);

// ESP-IDF invokes these handlers serially from the sole HTTPS server task.
unsafe impl Sync for HttpSessions {}
static SESSIONS: HttpSessions = HttpSessions(UnsafeCell::new(Sessions::new()));

extern "C" {
    fn mbedtls_ct_memcmp(left: *const c_void, right: *const c_void, length: usize) -> c_int;
}

pub fn equal<const N: usize>(left: &[u8; N], right: &[u8; N]) -> bool {
    unsafe { mbedtls_ct_memcmp(left.as_ptr().cast(), right.as_ptr().cast(), N) == 0 }
}

pub fn login_allowed(now: i64) -> bool {
    unsafe { (&*SESSIONS.0.get()).login_allowed(now) }
}

pub fn login_failed(now: i64) {
    unsafe { (&mut *SESSIONS.0.get()).login_failed(now) };
}

pub fn open(now: i64, factory_until: Option<i64>, viewer: bool) -> Session {
    let mut random = [0; TOKEN_LEN];
    fill_random(&mut random);
    let mut tokens = [[0; TOKEN_LEN]; 2];
    let (token, csrf) = random.split_at(TOKEN_LEN / 2);
    write_hex(token, &mut tokens[0]);
    write_hex(csrf, &mut tokens[1]);
    unsafe {
        (&mut *SESSIONS.0.get())
            .open(now, tokens, factory_until, viewer)
            .clone()
    }
}

pub fn authenticate(cookies: &[u8], csrf: Option<&[u8]>, now: i64) -> Result<Session, bool> {
    match unsafe { (&*SESSIONS.0.get()).authenticate(cookies, csrf, now, equal) } {
        Auth::Missing => Err(false),
        Auth::Csrf => Err(true),
        Auth::Valid(session) => Ok(session.clone()),
    }
}

pub fn close(session: &Session) {
    unsafe { (&mut *SESSIONS.0.get()).close(&session.token, equal) };
}

pub fn clear() {
    unsafe { (&mut *SESSIONS.0.get()).clear() };
}
