//! Общие правила конверта и согласования параметров WSS v1.
pub use crate::PROTOCOL_VERSION as VERSION;
pub const CAP_DURABLE_JOBS: &str = "durable_jobs";
pub const CAP_CONFIG_TRIAL_REPORT: &str = "config_trial_report";
pub const CAP_OTA_DOWNLOAD_REBIND: &str = "ota_download_rebind";
pub const CAP_OTA_APPLIED_SHA256: &str = "ota_applied_sha256";
pub const CAP_ROUTER_VPN: &str = "router_vpn";
pub const CAP_CONNECTION_WAKE: &str = "connection_wake";
pub const MAX_TCP_PROFILES: usize = 8;

pub fn connection_index(profile: u8) -> Option<usize> {
    let index = usize::from(profile.checked_sub(1)?);
    (index < MAX_TCP_PROFILES).then_some(index)
}
pub const MAX_MESSAGE_BYTES: usize = 16_384;
pub const MAX_CHUNK_BYTES: usize = 4096;
pub const MAX_OPEN_CHANNELS: usize = 2;
pub const MAX_TELEMETRY_RECORDS: usize = 16;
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

use alloc::{string::String, vec::Vec};
pub mod report;
pub mod serial;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

#[derive(Debug, Deserialize)]
pub struct Frame<'a> {
    pub v: u8,
    #[serde(rename = "type")]
    pub kind: &'a str,
    pub id: &'a str,
    pub reply_to: Option<&'a str>,
    pub session_id: Option<&'a str>,
    #[serde(borrow)]
    pub body: &'a RawValue,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WireError {
    Size,
    Json,
    Envelope,
    Payload,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Hello {
    pub device_id: String,
    pub serial: String,
    pub model: String,
    pub fw_version: String,
    pub hw_revision: String,
    pub boot_id: String,
    pub supported_versions: Vec<u8>,
    pub ports: Vec<Port>,
    pub capabilities: Vec<String>,
    pub config_revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uplink: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identification_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_chunk_bytes: Option<u16>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Welcome {
    pub selected_version: u8,
    pub heartbeat_interval_s: u8,
    pub max_message_bytes: usize,
    pub max_data_chunk_bytes: usize,
    pub max_open_channels: usize,
    #[serde(default)]
    pub telemetry: bool,
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub router_vpn: bool,
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub serial_interruptions: bool,
    #[serde(default)]
    pub desired_config_revision: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Port {
    Rs232,
    Rs485,
}

pub struct RemoteJob<'a> {
    pub expires_at: &'a str,
    pub command: RemoteCommand<'a>,
    pub download_session_bound: bool,
}

pub enum RemoteCommand<'a> {
    Apply {
        revision: u32,
        config: &'a RawValue,
    },
    Finish {
        confirm: bool,
        target: &'a str,
        revision: u32,
    },
    Update {
        release: &'a str,
        manifest: &'a str,
        token: &'a str,
        port: u16,
    },
    Diagnostics,
    WakeConnection {
        index: usize,
        revision: u32,
    },
    Reboot,
}

#[derive(Deserialize)]
struct Job<'a> {
    job_id: &'a str,
    expires_at: &'a str,
    base_revision: Option<u32>,
    target_job_id: Option<&'a str>,
    config_revision: Option<u32>,
    profile: Option<u8>,
    #[serde(borrow)]
    config: Option<&'a RawValue>,
    release_id: Option<&'a str>,
    manifest_jws: Option<&'a str>,
    download_token: Option<&'a str>,
    #[serde(default)]
    download_session_bound: bool,
    https_port: Option<u16>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TelemetryIds<'a> {
    #[serde(borrow)]
    pub record_ids: Vec<&'a str>,
}

#[derive(Serialize)]
struct Outgoing<'a, T> {
    v: u8,
    #[serde(rename = "type")]
    kind: &'a str,
    id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    session_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reply_to: Option<&'a str>,
    body: T,
}

pub fn encode<T: Serialize>(
    kind: &str,
    id: &str,
    session_id: Option<&str>,
    reply_to: Option<&str>,
    body: T,
    limit: usize,
) -> Result<Vec<u8>, WireError> {
    if !valid_envelope(VERSION, kind, id)
        || session_id.is_some_and(|sid| !uuid(sid))
        || reply_to.is_some_and(|reply| !uuid(reply))
    {
        return Err(WireError::Envelope);
    }
    let packet = Outgoing {
        v: VERSION,
        kind,
        id,
        session_id,
        reply_to,
        body,
    };
    let data = serde_json::to_vec(&packet).map_err(|_| WireError::Json)?;
    if data.len() > limit.min(MAX_MESSAGE_BYTES) {
        return Err(WireError::Size);
    }
    Ok(data)
}

fn body<T: for<'a> Deserialize<'a>>(raw: &RawValue) -> Result<T, WireError> {
    serde_json::from_str(raw.get()).map_err(|_| WireError::Payload)
}

impl<'a> Frame<'a> {
    pub fn decode(bytes: &'a [u8], limit: usize) -> Result<Self, WireError> {
        if bytes.is_empty() || bytes.len() > limit.min(MAX_MESSAGE_BYTES) {
            return Err(WireError::Size);
        }
        let frame: Self = serde_json::from_slice(bytes).map_err(|_| WireError::Json)?;
        if !valid_envelope(frame.v, frame.kind, frame.id)
            || frame.session_id.is_some_and(|id| !uuid(id))
            || frame.reply_to.is_some_and(|id| !uuid(id))
            || !frame.body.get().starts_with('{')
        {
            return Err(WireError::Envelope);
        }
        Ok(frame)
    }

    pub fn hello(&self) -> Result<Hello, WireError> {
        if self.kind != "hello" || self.session_id.is_some() || self.reply_to.is_some() {
            return Err(WireError::Envelope);
        }
        let hello: Hello = body(self.body)?;
        let ports = &hello.ports;
        if !uuid(&hello.device_id)
            || !uuid(&hello.boot_id)
            || hello.model != crate::MODEL
            || !hello.supported_versions.contains(&VERSION)
            || hello.serial.is_empty()
            || hello.fw_version.is_empty()
            || hello.hw_revision.is_empty()
            || ports.len() > 2
            || ports.len() == 2 && ports[0] == ports[1]
            || hello.capabilities.len() > 32
            || hello.identification_hex.as_deref().is_some_and(|id| {
                id.is_empty()
                    || id.len() > 128
                    || !id.len().is_multiple_of(2)
                    || !id.bytes().all(|b| b.is_ascii_hexdigit())
            })
            || hello
                .serial_chunk_bytes
                .is_some_and(|size| !(256..=MAX_CHUNK_BYTES).contains(&(size as usize)))
        {
            return Err(WireError::Payload);
        }
        Ok(hello)
    }

    pub fn welcome(&self, request: &str) -> Result<Welcome, WireError> {
        let welcome: Welcome = body(self.body)?;
        if self.kind != "welcome"
            || !valid_welcome(
                self.v,
                welcome.selected_version,
                self.id,
                self.session_id.unwrap_or_default(),
                self.reply_to.unwrap_or_default(),
                request,
            )
            || !valid_limits(
                welcome.heartbeat_interval_s,
                welcome.max_message_bytes,
                welcome.max_data_chunk_bytes,
                welcome.max_open_channels,
            )
        {
            return Err(WireError::Envelope);
        }
        Ok(welcome)
    }

    pub fn in_session(&self, session: &str) -> Result<(), WireError> {
        if self.session_id != Some(session) {
            return Err(WireError::Envelope);
        }
        Ok(())
    }

    pub fn remote_job(&self) -> Result<RemoteJob<'a>, WireError> {
        let job: Job<'_> = serde_json::from_str(self.body.get()).map_err(|_| WireError::Payload)?;
        if job.job_id != self.id || job.expires_at.is_empty() {
            return Err(WireError::Payload);
        }
        let command = match self.kind {
            "config.apply" => RemoteCommand::Apply {
                revision: job.base_revision.ok_or(WireError::Payload)?,
                config: job
                    .config
                    .filter(|c| c.get().starts_with('{'))
                    .ok_or(WireError::Payload)?,
            },
            "config.confirm" | "config.cancel" => RemoteCommand::Finish {
                confirm: self.kind == "config.confirm",
                target: job
                    .target_job_id
                    .filter(|id| uuid(id))
                    .ok_or(WireError::Payload)?,
                revision: job.config_revision.ok_or(WireError::Payload)?,
            },
            "ota.start" => RemoteCommand::Update {
                release: job
                    .release_id
                    .filter(|r| !r.is_empty() && r.len() <= 128)
                    .ok_or(WireError::Payload)?,
                manifest: job
                    .manifest_jws
                    .filter(|j| !j.is_empty() && j.len() <= 8192)
                    .ok_or(WireError::Payload)?,
                token: job
                    .download_token
                    .filter(|t| uuid(t))
                    .ok_or(WireError::Payload)?,
                port: job
                    .https_port
                    .filter(|p| *p != 0)
                    .ok_or(WireError::Payload)?,
            },
            "device.reboot" => RemoteCommand::Reboot,
            "diagnostics.collect" => RemoteCommand::Diagnostics,
            "connection.wake" => RemoteCommand::WakeConnection {
                index: job
                    .profile
                    .and_then(connection_index)
                    .ok_or(WireError::Payload)?,
                revision: job.config_revision.ok_or(WireError::Payload)?,
            },
            _ => return Err(WireError::Payload),
        };
        Ok(RemoteJob {
            expires_at: job.expires_at,
            download_session_bound: self.kind == "ota.start" && job.download_session_bound,
            command,
        })
    }

    pub fn serial_command(&self, chunk_limit: usize) -> Result<serial::Command<'a>, WireError> {
        let raw = self.body.get();
        let invalid = |_| WireError::Payload;
        match self.kind {
            "serial.open" => {
                let open: serial::Open<'_> = serde_json::from_str(raw).map_err(invalid)?;
                (uuid(open.channel_id) && (100..=60_000).contains(&open.lease_ms))
                    .then_some(serial::Command::Open(open))
                    .ok_or(WireError::Payload)
            }
            "serial.close" => {
                let channel: serial::Channel<'_> = serde_json::from_str(raw).map_err(invalid)?;
                uuid(channel.channel_id)
                    .then_some(serial::Command::Close(channel))
                    .ok_or(WireError::Payload)
            }
            "serial.data" | "serial.exchange" => {
                let data: serial::Data<'_> = serde_json::from_str(raw).map_err(invalid)?;
                if self.kind == "serial.data" && data.valid(chunk_limit) {
                    Ok(serial::Command::Write(data))
                } else if self.kind == "serial.exchange"
                    && data.valid(chunk_limit.min(256))
                    && matches!(data.profile_id, Some("modbus.read" | "rs232.idle"))
                {
                    Ok(serial::Command::Exchange(data))
                } else {
                    Err(WireError::Payload)
                }
            }
            _ => Err(WireError::Payload),
        }
    }

    pub fn telemetry_ack(&self) -> Result<TelemetryIds<'a>, WireError> {
        let ids: TelemetryIds<'_> =
            serde_json::from_str(self.body.get()).map_err(|_| WireError::Payload)?;
        if self.reply_to.is_none()
            || !(1..=MAX_TELEMETRY_RECORDS).contains(&ids.record_ids.len())
            || !ids.record_ids.iter().enumerate().all(|(index, id)| {
                uuid(id)
                    && !ids.record_ids[..index]
                        .iter()
                        .any(|other| id.eq_ignore_ascii_case(other))
            })
        {
            return Err(WireError::Payload);
        }
        Ok(ids)
    }

    pub fn validate_device_input(&self, chunk_limit: usize) -> Result<(), WireError> {
        match self.kind {
            "serial.open" | "serial.close" | "serial.data" | "serial.exchange" => {
                self.serial_command(chunk_limit).map(|_| ())
            }
            "telemetry.ack" => self.telemetry_ack().map(|_| ()),
            "status" if self.reply_to.is_some() => Ok(()),
            "config.apply"
            | "config.confirm"
            | "config.cancel"
            | "ota.start"
            | "device.reboot"
            | "diagnostics.collect"
            | "connection.wake" => self.remote_job().map(|_| ()),
            _ => Err(WireError::Payload),
        }
    }

    pub fn heartbeat<T: serde::de::DeserializeOwned>(
        &self,
    ) -> Result<report::Heartbeat<T>, WireError> {
        if !matches!(self.kind, "heartbeat" | "status") {
            return Err(WireError::Envelope);
        }
        let report: report::Heartbeat<T> = body(self.body)?;
        if report.boot_id.as_deref().is_some_and(|id| !uuid(id))
            || report
                .status
                .as_ref()
                .is_some_and(|status| !uuid(&status.device_id))
        {
            return Err(WireError::Payload);
        }
        Ok(report)
    }

    pub fn job_result(&self) -> Result<report::JobReport, WireError> {
        if self.kind != "job.result" {
            return Err(WireError::Envelope);
        }
        let mut report: report::JobReport = body(self.body)?;
        if self.reply_to != Some(report.job_id.as_str()) {
            return Err(WireError::Payload);
        }
        if report.diagnostics.is_some() {
            if let Some(events) = &mut report.events {
                events.retain(|event| report::DIAGNOSTIC_CODES.contains(&event.code.as_str()));
                events.drain(..events.len().saturating_sub(report::SUPPORT_JOB_EVENTS));
            }
        }
        Ok(report)
    }

    /// Проверяет данные устройства до маршрутизации к оператору или в хранилище.
    pub fn validate_relay_input(&self, chunk_limit: usize) -> Result<(), WireError> {
        let raw = self.body.get();
        let valid = match self.kind {
            "heartbeat" | "status" => return self.heartbeat::<serde_json::Value>().map(|_| ()),
            "telemetry.batch" => {
                let batch: report::TelemetryBatch = body(self.body)?;
                (1..=MAX_TELEMETRY_RECORDS).contains(&batch.records.len())
                    && batch.records.iter().enumerate().all(|(index, record)| {
                        uuid(&record.record_id)
                            && uuid(&record.boot_id)
                            && record.unit_id == 1
                            && record.profile_id == "sht30"
                            && !batch.records[..index].iter().any(|other| {
                                record.record_id.eq_ignore_ascii_case(&other.record_id)
                            })
                    })
            }
            "serial.data" => {
                let data: serial::Data<'_> =
                    serde_json::from_str(raw).map_err(|_| WireError::Payload)?;
                data.valid(chunk_limit.min(MAX_CHUNK_BYTES))
            }
            "serial.opened" | "serial.closed" | "serial.interrupted" => {
                let b: serial::Channel<'_> =
                    serde_json::from_str(raw).map_err(|_| WireError::Payload)?;
                self.reply_to.is_some() == (self.kind != "serial.interrupted") && uuid(b.channel_id)
            }
            "serial.result" => {
                let b: serial::ResultBody<'_> =
                    serde_json::from_str(raw).map_err(|_| WireError::Payload)?;
                self.reply_to.is_some()
                    && uuid(b.channel_id)
                    && match b.status {
                        serial::ResultState::Ok => b
                            .data_b64
                            .is_none_or(|data| serial::bounded_base64(data, 256)),
                        serial::ResultState::UnknownOutcome => b.data_b64.is_none(),
                    }
            }
            "error" => {
                let b: serial::ErrorBody<'_> =
                    serde_json::from_str(raw).map_err(|_| WireError::Payload)?;
                self.reply_to.is_some() && !b.code.is_empty() && b.code.len() <= 64
            }
            "job.result" => return self.job_result().map(|_| ()),
            _ => false,
        };
        if valid {
            Ok(())
        } else {
            Err(WireError::Payload)
        }
    }
}
#[cfg(test)]
mod message_tests {
    use super::*;

    #[test]
    fn telemetry_ack_and_batch_use_the_same_limit_and_require_unique_ids() {
        use alloc::vec::Vec;
        use serde_json::json;

        let id = "90d6dcd0-45d6-45a8-9d84-2ce106341bda";
        let session = "42e8aed0-d636-47c5-86a6-497dc8b4f503";
        let request = "810fc64f-c28c-4a06-97e1-a5eafbe35965";
        let ids = (0..=MAX_TELEMETRY_RECORDS)
            .map(|n| alloc::format!("da0b446f-bd4b-4fe8-8ed1-{n:012x}"))
            .collect::<Vec<_>>();
        for (records, valid) in [
            (&ids[..MAX_TELEMETRY_RECORDS], true),
            (ids.as_slice(), false),
            (&ids[..0], false),
            (&[ids[10].clone(), ids[10].to_ascii_uppercase()], false),
        ] {
            let payload = json!({"records": records.iter().map(|record_id| json!({
                "record_id": record_id, "boot_id": session, "profile_id": "sht30",
                "unit_id": 1, "monotonic_ms": 5, "quality": "read_error",
            })).collect::<Vec<_>>()});
            let batch = encode(
                "telemetry.batch",
                request,
                Some(session),
                None,
                payload,
                MAX_MESSAGE_BYTES,
            )
            .unwrap();
            let ack = encode(
                "telemetry.ack",
                id,
                Some(session),
                Some(request),
                json!({"record_ids": records}),
                MAX_MESSAGE_BYTES,
            )
            .unwrap();
            assert_eq!(
                Frame::decode(&batch, MAX_MESSAGE_BYTES)
                    .unwrap()
                    .validate_relay_input(256)
                    .is_ok(),
                valid
            );
            assert_eq!(
                Frame::decode(&ack, MAX_MESSAGE_BYTES)
                    .unwrap()
                    .telemetry_ack()
                    .is_ok(),
                valid
            );
        }
    }

    #[test]
    fn session_commands_reject_duplicates_wrong_owners_and_overlong_payloads() {
        let wire = br#"{"v":1,"type":"serial.data","id":"90d6dcd0-45d6-45a8-9d84-2ce106341bda","session_id":"42e8aed0-d636-47c5-86a6-497dc8b4f503","body":{"channel_id":"810fc64f-c28c-4a06-97e1-a5eafbe35965","seq":0,"data_b64":"AQI="}}"#;
        let frame = Frame::decode(wire, MAX_MESSAGE_BYTES).unwrap();
        assert!(frame
            .in_session("42e8aed0-d636-47c5-86a6-497dc8b4f503")
            .is_ok());
        assert_eq!(
            frame.in_session("810fc64f-c28c-4a06-97e1-a5eafbe35965"),
            Err(WireError::Envelope)
        );
        assert!(frame.validate_device_input(2).is_ok());
        assert_eq!(frame.validate_device_input(1), Err(WireError::Payload));
        assert!(frame.validate_relay_input(2).is_ok());
        assert_eq!(frame.validate_relay_input(1), Err(WireError::Payload));
        assert!(Frame::decode(wire, wire.len() - 1).is_err());
        let duplicate = core::str::from_utf8(wire)
            .unwrap()
            .replace("\"seq\":0", "\"seq\":0,\"seq\":1");
        assert!(Frame::decode(duplicate.as_bytes(), MAX_MESSAGE_BYTES)
            .unwrap()
            .validate_device_input(2)
            .is_err());
        assert!(!serial::bounded_base64("AAAAAR==", 4));
    }
    #[test]
    fn serial_interruption_is_an_unsolicited_event_for_a_valid_channel() {
        let id = "90d6dcd0-45d6-45a8-9d84-2ce106341bda";
        let sid = "42e8aed0-d636-47c5-86a6-497dc8b4f503";
        let channel_id = "810fc64f-c28c-4a06-97e1-a5eafbe35965";
        for (reply_to, channel_id, valid) in [
            (None, channel_id, true),
            (Some(id), channel_id, false),
            (None, "not-a-channel", false),
        ] {
            let input = encode(
                "serial.interrupted",
                id,
                Some(sid),
                reply_to,
                serial::Channel { channel_id },
                MAX_MESSAGE_BYTES,
            )
            .unwrap();
            let frame = Frame::decode(&input, MAX_MESSAGE_BYTES).unwrap();
            assert_eq!(frame.validate_relay_input(256).is_ok(), valid);
            assert!(frame.validate_device_input(256).is_err());
        }
    }

    #[test]
    fn roundtrips_typed_reports_and_preserves_reply_correlation() {
        use report::{CredentialMode, Heartbeat, JobReport, JobState};
        let id = "90d6dcd0-45d6-45a8-9d84-2ce106341bda";
        let sid = "42e8aed0-d636-47c5-86a6-497dc8b4f503";
        let command = "810fc64f-c28c-4a06-97e1-a5eafbe35965";
        let report = JobReport::new(command.into(), JobState::UnknownOutcome);
        let sent = encode(
            "job.result",
            id,
            Some(sid),
            Some(command),
            report,
            MAX_MESSAGE_BYTES,
        )
        .unwrap();
        let frame = Frame::decode(&sent, MAX_MESSAGE_BYTES).unwrap();
        assert!(frame.in_session(sid).is_ok());
        assert_eq!(frame.job_result().unwrap().state, JobState::UnknownOutcome);
        assert!(matches!(
            Frame::decode(&sent, sent.len() - 1),
            Err(WireError::Size)
        ));
        let uncorrelated = encode(
            "job.result",
            id,
            Some(sid),
            Some(id),
            JobReport::new(command.into(), JobState::Succeeded),
            MAX_MESSAGE_BYTES,
        )
        .unwrap();
        assert!(Frame::decode(&uncorrelated, MAX_MESSAGE_BYTES)
            .unwrap()
            .job_result()
            .is_err());

        let heartbeat = Heartbeat::<serde_json::Value> {
            boot_id: Some(command.into()),
            uptime_ms: Some(600),
            status: None,
            config: None,
            firmware_job: None,
            credential_mode: Some(CredentialMode::Active),
        };
        let sent = encode(
            "heartbeat",
            id,
            Some(sid),
            None,
            heartbeat,
            MAX_MESSAGE_BYTES,
        )
        .unwrap();
        let frame = Frame::decode(&sent, MAX_MESSAGE_BYTES).unwrap();
        let report = frame.heartbeat::<serde_json::Value>().unwrap();
        assert_eq!(report.uptime_ms, Some(600));
        assert_eq!(report.credential_mode, Some(CredentialMode::Active));
    }

    #[test]
    fn accepts_a_maximum_chunk_with_base64_padding() {
        let data = alloc::vec![42; MAX_CHUNK_BYTES];
        let encoded = serial::encode_data(&data).unwrap();
        let message = serial::Data {
            channel_id: "810fc64f-c28c-4a06-97e1-a5eafbe35965",
            seq: 1,
            data_b64: &encoded,
            profile_id: None,
        };
        assert!(message.valid(MAX_CHUNK_BYTES));
        let mut output = [0; MAX_CHUNK_BYTES];
        assert_eq!(message.decode(&mut output), Some(MAX_CHUNK_BYTES));
        assert_eq!(output.as_slice(), data.as_slice());
    }
}
