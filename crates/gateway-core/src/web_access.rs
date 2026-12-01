pub const TOKEN_LEN: usize = 64;
pub const SESSION_TTL_US: i64 = 900_000_000;

pub fn valid_host(host: &[u8], configured: &[u8]) -> bool {
    !configured.is_empty() && host.eq_ignore_ascii_case(configured)
}

pub fn valid_origin(origin: &[u8], configured: &[u8]) -> bool {
    let Some(scheme) = origin.get(..8) else {
        return false;
    };
    scheme.eq_ignore_ascii_case(b"https://") && valid_host(&origin[8..], configured)
}

pub fn session_cookie(cookies: &[u8]) -> Option<&[u8; TOKEN_LEN]> {
    let mut cookie = None;
    for field in cookies.split(|byte| *byte == b';') {
        let Some(token) = field.trim_ascii_start().strip_prefix(b"gateway_session=") else {
            continue;
        };
        if cookie.is_some() || !token.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        cookie = Some(token.try_into().ok()?);
    }
    cookie
}

type Token = [u8; TOKEN_LEN];

#[derive(Clone)]
pub struct Session {
    pub token: Token,
    pub csrf: Token,
    pub limited: bool,
    pub viewer: bool,
    deadline: i64,
}

impl Session {
    pub fn active(&self, now: i64) -> bool {
        now < self.deadline
    }

    pub fn remaining_seconds(&self, now: i64) -> u32 {
        (self.deadline.saturating_sub(now).clamp(0, SESSION_TTL_US) / 1_000_000) as u32
    }
}

pub enum Auth<'a> {
    Missing,
    Csrf,
    Valid(&'a Session),
}

pub struct Sessions {
    slots: [Option<Session>; 3],
    retry_at: i64,
    failures: u32,
}

impl Default for Sessions {
    fn default() -> Self {
        Self::new()
    }
}

impl Sessions {
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; 3],
            retry_at: 0,
            failures: 0,
        }
    }

    pub fn login_allowed(&self, now: i64) -> bool {
        now >= self.retry_at
    }

    pub fn login_failed(&mut self, now: i64) {
        self.failures = (self.failures + 1).min(6);
        self.retry_at = now.saturating_add((1_i64 << self.failures) * 250_000);
    }

    pub fn open(
        &mut self,
        now: i64,
        tokens: [Token; 2],
        factory_until: Option<i64>,
        viewer: bool,
    ) -> &Session {
        self.failures = 0;
        self.retry_at = 0;
        let [token, csrf] = tokens;
        // Use a free slot, or evict the session with the earliest expiry.
        let index = self
            .slots
            .iter()
            .position(Option::is_none)
            .unwrap_or_else(|| {
                self.slots
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, slot)| slot.as_ref().map(|session| session.deadline))
                    .map_or(0, |(index, _)| index)
            });
        let deadline = now.saturating_add(SESSION_TTL_US);
        self.slots[index].insert(Session {
            token,
            csrf,
            limited: factory_until.is_some(),
            viewer,
            deadline: factory_until.map_or(deadline, |until| until.min(deadline)),
        })
    }

    pub fn authenticate(
        &self,
        cookies: &[u8],
        csrf: Option<&[u8]>,
        now: i64,
        equal: impl Fn(&Token, &Token) -> bool,
    ) -> Auth<'_> {
        let Some(token) = session_cookie(cookies) else {
            return Auth::Missing;
        };
        let Some(session) = self
            .slots
            .iter()
            .flatten()
            .find(|session| session.active(now) && equal(&session.token, token))
        else {
            return Auth::Missing;
        };
        if let Some(provided) = csrf {
            if !provided
                .try_into()
                .is_ok_and(|provided| equal(&session.csrf, provided))
            {
                return Auth::Csrf;
            }
        }
        Auth::Valid(session)
    }

    pub fn close(&mut self, token: &Token, equal: impl Fn(&Token, &Token) -> bool) {
        if let Some(slot) = self.slots.iter_mut().find(|slot| {
            slot.as_ref()
                .is_some_and(|session| equal(&session.token, token))
        }) {
            *slot = None;
        }
    }

    pub fn clear(&mut self) {
        self.slots.fill_with(|| None);
    }
}

pub fn can_access_management(limited: bool, viewer: bool, write: bool) -> bool {
    !(limited || viewer && write)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_the_configured_https_origin_and_unambiguous_cookie() {
        assert!(valid_origin(b"https://Gateway.example", b"gateway.example"));
        assert!(!valid_origin(
            b"https://gateway.example.evil",
            b"gateway.example"
        ));
        assert!(!valid_origin(b"http://gateway.example", b"gateway.example"));
        assert!(!valid_origin(b"https://", b""));
        let token = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let header = b"lang=en; gateway_session=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef; theme=light";
        assert_eq!(session_cookie(header), Some(token));
        assert!(session_cookie(b"gateway_session=bad; gateway_session=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef").is_none());
    }

    #[test]
    fn limits_retries_and_restricts_viewers_and_factory_sessions() {
        let mut sessions = Sessions::new();
        sessions.login_failed(0);
        assert!(!sessions.login_allowed(499_999));
        assert!(sessions.login_allowed(500_000));
        for _ in 0..10 {
            sessions.login_failed(0);
        }
        assert!(!sessions.login_allowed(15_999_999));
        assert!(sessions.login_allowed(16_000_000));
        assert!(can_access_management(false, true, false));
        assert!(!can_access_management(false, true, true));
        assert!(!can_access_management(true, false, false));
    }

    #[test]
    fn expires_evicts_and_revokes_sessions_and_requires_csrf_only_on_writes() {
        use alloc::vec::Vec;

        let mut sessions = Sessions::new();
        let same = |a: &Token, b: &Token| a == b;
        let cookie = |token| {
            let mut bytes = Vec::from(*b"gateway_session=");
            bytes.extend_from_slice(&[token; TOKEN_LEN]);
            bytes
        };
        for (now, token) in b"abcd".iter().copied().enumerate() {
            sessions.open(
                now as i64,
                [[token; TOKEN_LEN], [b'0'; TOKEN_LEN]],
                None,
                token == b'd',
            );
        }
        assert!(matches!(
            sessions.authenticate(&cookie(b'a'), None, 4, same),
            Auth::Missing
        ));
        assert!(matches!(
            sessions.authenticate(&cookie(b'd'), Some(&[]), 4, same),
            Auth::Csrf
        ));
        assert!(
            matches!(sessions.authenticate(&cookie(b'd'), Some(&[b'0'; TOKEN_LEN]), 4, same),
            Auth::Valid(session) if session.viewer)
        );
        assert!(matches!(
            sessions.authenticate(&cookie(b'b'), None, 1 + SESSION_TTL_US, same),
            Auth::Missing
        ));
        sessions.close(&[b'd'; TOKEN_LEN], same);
        assert!(matches!(
            sessions.authenticate(&cookie(b'd'), None, 4, same),
            Auth::Missing
        ));
        sessions.clear();
        assert!(matches!(
            sessions.authenticate(&cookie(b'c'), None, 4, same),
            Auth::Missing
        ));
    }

    #[test]
    fn factory_session_expires_with_the_original_service_window() {
        let mut window = crate::service::Window::new();
        window.opened(0);
        let original_end = window.deadline(0).unwrap();
        let login = original_end - 3_000_000;
        let mut sessions = Sessions::new();
        let token = *b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let csrf = [b'0'; TOKEN_LEN];
        let cookie =
            b"gateway_session=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let session = sessions.open(login, [token, csrf], window.deadline(login), false);
        assert!(session.limited);
        assert_eq!(session.remaining_seconds(login), 3);
        assert!(session.active(original_end - 1));
        assert!(!session.active(original_end));
        let same = |a: &Token, b: &Token| a == b;
        assert!(matches!(
            sessions.authenticate(cookie, Some(&csrf), original_end - 1, same),
            Auth::Valid(_)
        ));
        window.opened(original_end + 1);
        assert!(window.deadline(original_end + 1).is_some());
        assert!(matches!(
            sessions.authenticate(cookie, Some(&csrf), original_end + 1, same),
            Auth::Missing
        ));
    }
}
