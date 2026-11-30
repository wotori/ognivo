use alloc::{ffi::CString, string::String, vec::Vec};
use core::{
    ffi::{c_char, c_void, CStr},
    fmt::Write,
    mem::MaybeUninit,
    ptr,
};
use gateway_protocol::{
    wss::{
        report::{DeviceStatus, Link, PortState, PortStatus, PortStatuses, TimeQuality},
        Hello, Port, CAP_DURABLE_JOBS, VERSION,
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
    build: [u8; 8],
    online: bool,
    time_trusted: bool,
}

extern "C" {
    fn device_snapshot(out: *mut DeviceSnapshot);
    fn cJSON_Parse(data: *const c_char) -> *mut c_void;
}

pub fn as_cjson(encoded: serde_json::Result<Vec<u8>>) -> *mut c_void {
    let Some(encoded) = encoded.ok().and_then(|bytes| CString::new(bytes).ok()) else {
        return ptr::null_mut();
    };
    unsafe { cJSON_Parse(encoded.as_ptr()) }
}

impl From<PortSnapshot> for PortStatus {
    fn from(port: PortSnapshot) -> Self {
        let state = match (port.enabled, port.busy) {
            (false, _) => PortState::Disabled,
            (true, false) => PortState::Idle,
            (true, true) => PortState::Leased,
        };
        Self {
            state,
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

    pub fn hello(&self) -> Hello {
        let mut build_id = String::with_capacity(16);
        for byte in self.build {
            let _ = write!(&mut build_id, "{byte:02x}");
        }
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
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            config_revision: self.revision,
            build_id: Some(build_id),
            uplink: Some("ethernet".into()),
        }
    }

    pub fn status(&self) -> DeviceStatus {
        let [rs232, rs485] = self.ports.map(PortStatus::from);
        DeviceStatus {
            device_id: self.string(self.id),
            serial: self.string(self.serial),
            fw_version: self.string(self.version),
            hw_revision: HW_REVISION.into(),
            link: if self.online {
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
            additional: Default::default(),
        }
    }
}

#[no_mangle]
extern "C" fn device_status() -> *mut c_void {
    as_cjson(serde_json::to_vec(&DeviceSnapshot::read().status()))
}
