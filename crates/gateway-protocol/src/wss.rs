//! Общие правила конверта и согласования параметров WSS v1.
pub use crate::PROTOCOL_VERSION as VERSION;
pub const MAX_MESSAGE_BYTES: usize = 16_384;
pub const MAX_CHUNK_BYTES: usize = 4096;
pub const MAX_OPEN_CHANNELS: usize = 2;
pub const SUBPROTOCOL: &str = "meteor.gateway.v1";

pub fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

pub fn valid_envelope(version: u8, kind: &str, id: &str) -> bool {
    version == VERSION && !kind.is_empty() && kind.len() <= 64 && uuid(id)
}

pub fn valid_welcome(
    version: u8,
    selected_version: u8,
    id: &str,
    session_id: &str,
    reply_to: &str,
    request: &str,
) -> bool {
    valid_envelope(version, "welcome", id)
        && selected_version == VERSION
        && uuid(session_id)
        && uuid(request)
        && reply_to == request
}

pub fn valid_limits(heartbeat: u8, message_bytes: usize, chunk_bytes: usize, ports: usize) -> bool {
    (1..=60).contains(&heartbeat)
        && (512..=MAX_MESSAGE_BYTES).contains(&message_bytes)
        && (1..=MAX_CHUNK_BYTES).contains(&chunk_bytes)
        && ports <= MAX_OPEN_CHANNELS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn welcome_matches_the_initial_request_and_protocol() {
        let request = "90d6dcd0-45d6-45a8-9d84-2ce106341bda";
        let answer = "810fc64f-c28c-4a06-97e1-a5eafbe35965";
        let session = "42e8aed0-d636-47c5-86a6-497dc8b4f503";
        assert!(valid_welcome(1, 1, answer, session, request, request));
        assert!(!valid_welcome(2, 1, answer, session, request, request));
        assert!(!valid_welcome(1, 1, answer, session, answer, request));
        assert!(!valid_welcome(1, 1, answer, "session", request, request));
        assert!(!valid_envelope(1, "", answer));
        assert!(valid_limits(20, 16_384, 4096, 2));
        assert!(!valid_limits(20, 16_385, 4096, 2));
        assert!(!valid_limits(20, 16_384, 4097, 2));
        assert!(!valid_limits(0, 16_384, 4096, 2));
    }
}
