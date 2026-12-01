use crate::uplink::Uplink;
use alloc::string::String;
use core::{
    ffi::{c_char, CStr},
    fmt::Write,
    mem::MaybeUninit,
};
use gateway_protocol::{
    wss::{
        report::{
            DeviceStatus, Link, PortState, PortStatus, PortStatuses, SupportDiagnostics,
            SupportPort, SupportSlot, TimeQuality,
        },
        Hello, Port, CAP_CONFIG_TRIAL_REPORT, CAP_DURABLE_JOBS, CAP_OTA_APPLIED_SHA256,
        CAP_OTA_DOWNLOAD_REBIND, VERSION,
    },
    MODEL,
};

const HW_REVISION: &str = "bench-1";

#[repr(C)]
#[derive(Copy, Clone)]
struct PortSnapshot {
    rx: u64,
    tx: u64,
    timeouts: u64,
    errors: u64,
    overruns: u64,
    last_rx: u64,
    last_tx: u64,
    last_modbus_reply: u64,
    enabled: bool,
    busy: bool,
}

#[repr(C)]
pub struct DeviceSnapshot {
    id: *const c_char,
    serial: *const c_char,
    boot: *const c_char,
    version: *const c_char,
    slot: *const c_char,
    ports: [PortSnapshot; 2],
    revision: u32,
    dropped: u32,
    internal_free: u32,
    internal_minimum: u32,
    psram_free: u32,
    task_count: u32,
    build: [u8; 8],
    time_trusted: bool,
    ethernet_up: bool,
}

extern "C" {
    fn device_snapshot(out: *mut DeviceSnapshot);
}

impl PortSnapshot {
    fn state(self) -> PortState {
        match (self.enabled, self.busy) {
            (false, _) => PortState::Disabled,
            (true, false) => PortState::Idle,
            (true, true) => PortState::Leased,
        }
    }

    fn support(self) -> SupportPort {
        SupportPort {
            state: self.state(),
            rx_bytes: self.rx,
            tx_bytes: self.tx,
            timeouts: self.timeouts,
            crc_errors: self.errors,
            overruns: self.overruns,
            last_rx_ms: self.last_rx.checked_sub(1),
            last_tx_ms: self.last_tx.checked_sub(1),
            last_modbus_reply_ms: self.last_modbus_reply.checked_sub(1),
        }
    }
}

impl From<PortSnapshot> for PortStatus {
    fn from(port: PortSnapshot) -> Self {
        Self {
            state: port.state(),
            rx_bytes: port.rx,
            tx_bytes: port.tx,
            timeouts: port.timeouts,
            crc_errors: Some(port.errors),
            overruns: Some(port.overruns),
            additional: Default::default(),
        }
    }
}

impl DeviceSnapshot {
    pub fn support(&self) -> SupportDiagnostics {
        let [rs232, rs485] = self.ports.map(PortSnapshot::support);
        let telemetry = crate::telemetry::queue_usage();
        let relay_position = crate::wss::active_relay_position();
        let utc = crate::identity::utc();
        let [local_certificate, relay_client_certificate] =
            crate::identity::certificate_validity(utc);
        SupportDiagnostics {
            schema_version: 1,
            uptime_ms: (crate::tcp::now() / 1000) as u64,
            ethernet_up: self.ethernet_up,
            relay_online: relay_position.is_some(),
            relay_position,
            time_trusted: utc.is_some(),
            local_certificate_validity: Some(local_certificate),
            relay_client_certificate_validity: Some(relay_client_certificate),
            task_count: self.task_count,
            free_internal_bytes: self.internal_free,
            minimum_internal_bytes: self.internal_minimum,
            free_psram_bytes: self.psram_free,
            effective_config_revision: self.revision,
            config_trial: crate::settings::diagnostic_trial_state(),
            active_slot: match unsafe { CStr::from_ptr(self.slot) }.to_bytes() {
                b"ota_0" => SupportSlot::Ota0,
                b"ota_1" => SupportSlot::Ota1,
                _ => SupportSlot::Unknown,
            },
            ota_state: crate::ota::diagnostic_state(),
            telemetry_capacity: telemetry.nvs_capacity + telemetry.microsd.capacity,
            telemetry_queued: telemetry
                .nvs_queued
                .map(|queued| queued + telemetry.microsd.queued.unwrap_or_default()),
            telemetry_storage: Some(telemetry),
            dropped_measurements: self.dropped,
            dry_contacts: crate::diagnostics::contact_status(),
            rs232,
            rs485,
        }
    }

    pub fn read() -> Self {
        let mut snapshot = MaybeUninit::uninit();
        // The SDK adapter initializes every field. Its strings are owned by the
        // firmware and remain valid while the device is running.
        unsafe {
            device_snapshot(snapshot.as_mut_ptr());
            snapshot.assume_init()
        }
    }

    fn string(&self, source: *const c_char) -> String {
        unsafe { CStr::from_ptr(source) }
            .to_string_lossy()
            .into_owned()
    }

    pub fn boot_id(&self) -> String {
        self.string(self.boot)
    }

    fn build_id(&self) -> String {
        let mut build_id = String::with_capacity(16);
        for byte in self.build {
            let _ = write!(&mut build_id, "{byte:02x}");
        }
        build_id
    }

    pub fn hello(&self, uplink: Uplink) -> Hello {
        Hello {
            device_id: self.string(self.id),
            serial: self.string(self.serial),
            model: MODEL.into(),
            fw_version: self.string(self.version),
            hw_revision: HW_REVISION.into(),
            boot_id: self.boot_id(),
            supported_versions: [VERSION].into(),
            ports: [Port::Rs232, Port::Rs485].into(),
            capabilities: [
                "status",
                "web_config",
                "signed_ota",
                "remote_config",
                "raw",
                "exchange",
                "modbus_gateway",
                "telemetry",
                CAP_DURABLE_JOBS,
                CAP_CONFIG_TRIAL_REPORT,
                CAP_OTA_DOWNLOAD_REBIND,
                CAP_OTA_APPLIED_SHA256,
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            config_revision: self.revision,
            build_id: Some(self.build_id()),
            uplink: Some(uplink.label().into()),
            identification_hex: None,
            serial_chunk_bytes: None,
        }
    }

    pub fn status(&self) -> DeviceStatus {
        let [rs232, rs485] = self.ports.map(PortStatus::from);
        let mut additional = alloc::collections::BTreeMap::new();
        if let Some(uplink) = crate::wss::active_uplink() {
            additional.insert("uplink".into(), serde_json::json!(uplink.label()));
        }
        let connections = crate::connections::status();
        if !connections.states.is_empty() {
            additional.insert(
                "tcp_connections".into(),
                serde_json::json!(connections.states),
            );
            additional.insert(
                "tcp_client_address_positions".into(),
                serde_json::json!(connections.address_positions),
            );
            additional.insert(
                "tcp_client_uplinks".into(),
                serde_json::json!(connections.uplinks),
            );
            additional.insert("tcp_wake_supported".into(), serde_json::Value::Bool(true));
        }
        DeviceStatus {
            device_id: self.string(self.id),
            serial: self.string(self.serial),
            fw_version: self.string(self.version),
            build_id: Some(self.build_id()),
            hw_revision: HW_REVISION.into(),
            link: if crate::wss::active_relay_position().is_some() {
                Link::Online
            } else {
                Link::Offline
            },
            time_quality: if self.time_trusted {
                TimeQuality::Trusted
            } else {
                TimeQuality::Unknown
            },
            observed_at: None,
            ports: PortStatuses { rs232, rs485 },
            active_slot: Some(self.string(self.slot)),
            active_config_revision: Some(self.revision),
            dropped_measurements: Some(self.dropped),
            free_internal_bytes: Some(self.internal_free),
            minimum_internal_bytes: Some(self.internal_minimum),
            free_psram_bytes: Some(self.psram_free),
            tcp_identification_failures: connections
                .identification_failures
                .iter()
                .any(Option::is_some)
                .then_some(connections.identification_failures),
            additional,
        }
    }
}
