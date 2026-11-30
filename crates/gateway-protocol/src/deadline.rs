use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub fn parse(text: &str) -> Option<i64> {
    OffsetDateTime::parse(text, &Rfc3339)
        .ok()
        .map(OffsetDateTime::unix_timestamp)
}

pub fn is_live(expires_at: i64, now: i64) -> bool {
    matches!(expires_at.checked_sub(now), Some(1..=86_400))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_a_real_calendar_date_and_bounds_the_delivery_window() {
        let now = parse("2026-12-01T00:00:00Z").unwrap();
        assert_eq!(parse("2026-11-30T21:00:00-03:00"), Some(now));
        assert_eq!(parse("2026-02-30T00:00:00Z"), None);
        assert_eq!(parse("2026-12-01T00:00:00"), None);
        assert!(!is_live(now, now));
        assert!(is_live(now + 86_400, now));
        assert!(!is_live(now + 86_401, now));
    }
}
