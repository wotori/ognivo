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

pub fn login_delay(failures: &mut u32) -> i64 {
    *failures = failures.saturating_add(1).min(6);
    (1_i64 << *failures) * 250_000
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
        let mut failures = 0;
        assert_eq!(login_delay(&mut failures), 500_000);
        for _ in 0..10 {
            login_delay(&mut failures);
        }
        assert_eq!(login_delay(&mut failures), 16_000_000);
        assert!(can_access_management(false, true, false));
        assert!(!can_access_management(false, true, true));
        assert!(!can_access_management(true, false, false));
    }
}
