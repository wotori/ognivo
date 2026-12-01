use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::net::Ipv4Addr;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Link {
    Online,
    Offline,
    Connecting,
    Maintenance,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeQuality {
    Trusted,
    Estimated,
    Unknown,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    Idle,
    Leased,
    Disabled,
    Exchanging,
    Fault,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PortStatus {
    pub state: PortState,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub timeouts: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crc_errors: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overruns: Option<u64>,
    #[serde(flatten)]
    pub additional: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PortStatuses {
    pub rs232: PortStatus,
    pub rs485: PortStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum TcpIdentificationFailureReason {
    Timeout = 1,
    Mismatch = 2,
    Transport = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct TcpIdentificationFailure {
    pub reason: TcpIdentificationFailureReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_position: Option<u8>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct DeviceStatus {
    pub device_id: String,
    pub serial: String,
    pub fw_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    pub hw_revision: String,
    pub link: Link,
    pub time_quality: TimeQuality,
    pub observed_at: Option<String>,
    pub ports: PortStatuses,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_slot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_config_revision: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_measurements: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free_internal_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_internal_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free_psram_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_identification_failures: Option<Vec<Option<TcpIdentificationFailure>>>,
    #[serde(flatten)]
    pub additional: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ConfigReport<Config> {
    pub active_revision: u32,
    pub active_config: Config,
    pub trial_job_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trial: Option<ConfigTrial>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_trial: Option<ConfigTrialOutcome>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ConfigTrial {
    pub job_id: String,
    pub config_revision: u32,
    pub state: ConfigTrialState,
    pub remaining_seconds: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ethernet_reconnect: Option<EthernetReconnect>,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum EthernetReconnect {
    Dhcp,
    Static { address: Ipv4Addr },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigTrialState {
    Applying,
    AwaitingConfirmation,
    Reverting,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ConfigTrialOutcome {
    pub job_id: String,
    pub config_revision: u32,
    pub state: ConfigTrialOutcomeState,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigTrialOutcomeState {
    Succeeded,
    Cancelled,
    RolledBack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Succeeded,
    AwaitingImage,
    Receiving,
    Rebooting,
    Failed,
    AwaitingConfirmation,
    RolledBack,
    Cancelled,
    Expired,
    UnknownOutcome,
    Staged,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    FirmwareUpdate,
    Config,
    Reboot,
    Diagnostics,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Diagnostic {
    pub code: String,
    pub level: Level,
    pub monotonic_ms: u64,
    #[serde(default, skip_serializing_if = "core::ops::Not::not")]
    pub previous_boot: bool,
}

pub const DIAG_OTA_HEALTH_REJECTED: u8 = 8;
pub const DIAG_OTA_ROLLBACK: u8 = 9;

pub const DIAG_DRY_CONTACTS: [[u8; 2]; 3] = [[10, 11], [12, 13], [14, 15]];

pub const DIAG_ETHERNET_PATH_CHANGED: u8 = 16;

pub const DIAG_CELLULAR_PATH_CHANGED: u8 = 17;

pub const DIAGNOSTIC_CODES: [&str; 18] = [
    "boot",
    "ethernet.address",
    "relay.connected",
    "relay.disconnected",
    "config.apply",
    "service.ap",
    "sensor.reply",
    "ota",
    "ota.health_rejected",
    "ota.rollback",
    "input.1.open",
    "input.1.closed",
    "input.2.open",
    "input.2.closed",
    "input.3.open",
    "input.3.closed",
    "ethernet.path_changed",
    "cellular.path_changed",
];
pub const SUPPORT_JOB_EVENTS: usize = 20;

#[derive(Debug, Serialize)]
pub struct SupportReport {
    pub diagnostics: SupportDiagnostics,
    pub events: Vec<Diagnostic>,
    pub startup: StartupDiagnostics,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct StartupDiagnostics {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ethernet_address_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clock: Option<StartupClock>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_online_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct StartupClock {
    pub ready_ms: u64,
    #[serde(flatten)]
    pub source: StartupClockSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum StartupClockSource {
    Retained,
    Signed { server_position: u8 },
    Service,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SupportDiagnostics {
    pub schema_version: u8,
    pub uptime_ms: u64,
    pub ethernet_up: bool,
    pub relay_online: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_position: Option<u8>,
    pub time_trusted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_certificate_validity: Option<CertificateValidity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_client_certificate_validity: Option<CertificateValidity>,
    pub task_count: u32,
    pub free_internal_bytes: u32,
    pub minimum_internal_bytes: u32,
    pub free_psram_bytes: u32,
    pub effective_config_revision: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_trial: Option<ConfigTrialState>,
    pub active_slot: SupportSlot,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ota_state: Option<JobState>,
    pub telemetry_capacity: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telemetry_queued: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telemetry_storage: Option<SupportTelemetryStorage>,
    pub dropped_measurements: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dry_contacts: Option<[SupportDryContact; 3]>,
    pub rs232: SupportPort,
    pub rs485: SupportPort,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
pub struct SupportDryContact {
    pub closed: Option<bool>,
    pub transitions: u32,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SupportTelemetryStorage {
    pub nvs_capacity: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nvs_queued: Option<u16>,
    pub microsd: SupportMicroSd,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SupportMicroSd {
    pub state: MicroSdState,
    pub capacity: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queued: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MicroSdState {
    Disabled,
    Unavailable,
    Ready,
    InvalidJournal,
    IoError,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportSlot {
    #[serde(rename = "ota_0")]
    Ota0,
    #[serde(rename = "ota_1")]
    Ota1,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CertificateValidity {
    Missing,
    Invalid,
    UntrustedClock,
    NotYetValid,
    Valid,
    Expiring,
    Expired,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SupportPort {
    pub state: PortState,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub timeouts: u64,
    pub crc_errors: u64,
    pub overruns: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_rx_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_tx_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modbus_reply_ms: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct JobReport {
    pub job_id: String,
    pub state: JobState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<JobKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_revision: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress_percent: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_slot: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<Diagnostic>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<SupportDiagnostics>,
}

impl JobReport {
    pub fn new(job_id: String, state: JobState) -> Self {
        Self {
            job_id,
            state,
            kind: None,
            reason: None,
            config_revision: None,
            progress_percent: None,
            active_slot: None,
            applied_version: None,
            applied_sha256: None,
            events: None,
            diagnostics: None,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Heartbeat<Config> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<DeviceStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<ConfigReport<Config>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware_job: Option<JobReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_mode: Option<CredentialMode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialMode {
    Active,
    Trial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MeasurementQuality {
    Good,
    ReadError,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Measurement {
    pub record_id: String,
    pub boot_id: String,
    pub profile_id: String,
    pub unit_id: u8,
    pub monotonic_ms: u64,
    pub quality: MeasurementQuality,
    pub utc_epoch: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature_c: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub humidity_percent: Option<f64>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct TelemetryBatch {
    pub records: Vec<Measurement>,
}
