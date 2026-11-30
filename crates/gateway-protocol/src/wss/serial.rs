use super::{uuid, Port, MAX_CHUNK_BYTES};
use alloc::string::String;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Raw,
    Exchange,
}

#[derive(Debug, Deserialize)]
pub struct Open<'a> {
    pub port_id: Port,
    pub mode: Mode,
    pub channel_id: &'a str,
    pub lease_ms: u32,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Channel<'a> {
    pub channel_id: &'a str,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Data<'a> {
    pub channel_id: &'a str,
    pub seq: u32,
    pub data_b64: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultState {
    Ok,
    UnknownOutcome,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ResultBody<'a> {
    pub channel_id: &'a str,
    pub status: ResultState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_b64: Option<&'a str>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ErrorBody<'a> {
    pub code: &'a str,
}

pub enum Command<'a> {
    Open(Open<'a>),
    Close(Channel<'a>),
    Write(Data<'a>),
    Exchange(Data<'a>),
}

impl Data<'_> {
    pub(super) fn valid(&self, limit: usize) -> bool {
        uuid(self.channel_id) && self.seq != u32::MAX && bounded_base64(self.data_b64, limit)
    }

    pub fn decode(&self, buffer: &mut [u8]) -> Option<usize> {
        STANDARD.decode_slice(self.data_b64, buffer).ok()
    }
}

pub fn encode_data(data: &[u8]) -> Option<String> {
    (!data.is_empty() && data.len() <= MAX_CHUNK_BYTES).then(|| STANDARD.encode(data))
}

pub(super) fn bounded_base64(encoded: &str, cap: usize) -> bool {
    if !encoded.is_ascii()
        || encoded.is_empty()
        || !encoded.len().is_multiple_of(4)
        || encoded.len() > cap.div_ceil(3) * 4
    {
        return false;
    }
    let (main, tail) = encoded.split_at(encoded.len() - 4);
    let mut decoded = [0_u8; 3];
    main.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        && STANDARD
            .decode_slice(tail, &mut decoded)
            .is_ok_and(|n| main.len() / 4 * 3 + n <= cap)
}
