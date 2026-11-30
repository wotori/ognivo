use alloc::{string::ToString, vec};
use core::{
    ffi::{c_char, CStr},
    ptr, slice,
};
use gateway_core::config::{endpoint, Config, Ethernet, Serial, Snapshot};
use gateway_core::modbus_access::ModbusAccess;
use gateway_protocol::wss::report::ConfigReport;
use serde_json::{json, Value};

#[repr(C)]
struct Uart {
    baud: u32,
    data: u8,
    parity: u8,
    stop: u8,
    enabled: u8,
}
#[repr(C)]
struct Applied {
    uart: [Uart; 2],
    dhcp: u32,
    address: u32,
    mask: u32,
    gateway: u32,
    dns: [u32; 2],
    hosts: [[u8; 128]; 2],
    ports: [u16; 2],
    revision: u32,
    modbus: ModbusAccess,
}
extern "C" {
    fn settings_read(buf: *mut u8, cap: usize) -> i32;
    fn settings_store(buf: *const u8, len: usize) -> i32;
    fn settings_confirm_ready() -> bool;
    fn settings_queue(value: *const Applied, trial: i32);
    fn settings_default_host() -> *const c_char;
    fn settings_default_port() -> u16;
    fn settings_modbus_access(out: &mut ModbusAccess);
}
fn uart(p: &Serial) -> Uart {
    Uart {
        baud: p.baud_rate,
        data: p.data_bits,
        parity: match p.parity.as_str() {
            "odd" => 1,
            "even" => 2,
            _ => 0,
        },
        stop: p.stop_bits,
        enabled: match p.mode.as_str() {
            "raw" => 1,
            "modbus_gateway" => 2,
            _ => 0,
        },
    }
}
fn queue(s: &Snapshot) {
    let c = s.effective();
    let mut out = Applied {
        uart: [uart(&c.ports.rs232), uart(&c.ports.rs485)],
        dhcp: 1,
        address: 0,
        mask: 0,
        gateway: 0,
        dns: [0; 2],
        hosts: [[0; 128]; 2],
        ports: [0; 2],
        revision: s.revision,
        modbus: ModbusAccess::from_config(&c.ports.rs485).unwrap_or_default(),
    };
    if let Ethernet::Static {
        address,
        prefix_length,
        gateway,
        dns,
    } = &c.network.ethernet
    {
        out.dhcp = 0;
        out.address = u32::from(*address).to_be();
        out.mask = (u32::MAX << (32 - *prefix_length)).to_be();
        out.gateway = gateway.map_or(0, |a| u32::from(a).to_be());
        for (i, ip) in dns.iter().enumerate() {
            out.dns[i] = u32::from(*ip).to_be();
        }
    }
    for (i, uri) in c.relay.endpoints.iter().enumerate() {
        if let Some((h, p)) = endpoint(uri) {
            out.hosts[i][..h.len()].copy_from_slice(h.as_bytes());
            out.ports[i] = p;
        }
    }
    unsafe { settings_queue(&out, s.pending.is_some() as i32) }
}

fn load() -> Result<Snapshot, &'static str> {
    let mut data = vec![0; 16384];
    let n = unsafe { settings_read(data.as_mut_ptr(), data.len()) };
    if n == 0 {
        let host = unsafe { CStr::from_ptr(settings_default_host()) }
            .to_str()
            .map_err(|_| "identity")?;
        let s = Snapshot::new(Config::bench(host, unsafe { settings_default_port() }));
        return if s.active.valid() {
            Ok(s)
        } else {
            Err("identity")
        };
    }
    if n < 0 {
        return Err("storage");
    }
    let s: Snapshot = serde_json::from_slice(&data[..n as usize]).map_err(|_| "storage")?;
    if !s.active.valid() || !s.effective().valid() {
        return Err("storage");
    }
    Ok(s)
}
fn store(s: &Snapshot) -> Result<(), &'static str> {
    let data = serde_json::to_vec(s).map_err(|_| "storage")?;
    if data.len() > 16384 || unsafe { settings_store(data.as_ptr(), data.len()) } != 0 {
        return Err("storage");
    }
    Ok(())
}
fn job(s: &Snapshot, id: &str) -> Result<Value, &'static str> {
    let (state, revision) = if let Some(p) = s.pending.as_ref().filter(|p| p.id == id) {
        ("awaiting_confirmation", p.base + 1)
    } else if let Some(o) = s.last.as_ref().filter(|o| o.id == id) {
        (o.state.as_str(), s.revision)
    } else {
        return Err("not_found");
    };
    Ok(json!({"job_id":id,"kind":"config","state":state,"config_revision":revision}))
}
fn execute(op: &str, id: &str, base: u32, data: &[u8]) -> Result<Value, &'static str> {
    let mut s = load()?;
    match op {
        "boot" => {
            if s.pending.is_some() {
                s.recover();
                store(&s)?;
            }
            queue(&s);
            Ok(Value::Null)
        }
        "config" => serde_json::to_value(ConfigReport {
            active_revision: s.revision,
            active_config: s.active,
            trial_job_id: s.pending.map(|p| p.id),
        })
        .map_err(|_| "storage"),
        "job" => job(&s, id),
        "start" => {
            let mut obj: Value = serde_json::from_slice(data).map_err(|_| "invalid_config")?;
            if obj.as_object().is_none_or(|o| o.len() != 1) {
                return Err("invalid_config");
            }
            let c: Config =
                serde_json::from_value(obj["config"].take()).map_err(|_| "invalid_config")?;
            // This board profile has no VPN attestation. A site profile must authorize that policy.
            if c.relay.policy != "mtls" {
                return Err("unsupported_policy");
            }
            let was_pending = s.pending.is_some();
            s.start(base, id, c)?;
            if !was_pending && s.pending.is_some() {
                store(&s)?;
                queue(&s);
            }
            job(&s, id)
        }
        "confirm" | "cancel" | "confirm_at" | "cancel_at" | "expire" => {
            let target = if op == "expire" {
                s.pending
                    .as_ref()
                    .map(|p| p.id.clone())
                    .ok_or("not_found")?
            } else {
                id.to_string()
            };
            if matches!(op, "confirm_at" | "cancel_at")
                && s.trial_revision(&target).ok_or("not_found")? != base
            {
                return Err("stale_revision");
            }
            let state = match op {
                "confirm" | "confirm_at" => "succeeded",
                "cancel" | "cancel_at" => "cancelled",
                _ => "rolled_back",
            };
            if s.last
                .as_ref()
                .is_some_and(|last| last.id == target && last.state == state)
            {
                return job(&s, &target);
            }
            if state == "succeeded" && !unsafe { settings_confirm_ready() } {
                return Err("candidate_unavailable");
            }
            s.finish(&target, state)?;
            store(&s)?;
            queue(&s);
            job(&s, &target)
        }
        _ => Err("not_found"),
    }
}

#[no_mangle]
unsafe extern "C" fn ognivo_settings(
    op: *const c_char,
    id: *const c_char,
    base: u32,
    body: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let s = |p| CStr::from_ptr(p).to_str().unwrap_or("");
    let data = if len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(body, len)
    };
    let (status, reply) = match execute(s(op), s(id), base, data) {
        Ok(v) => (200, v),
        Err(e) => {
            let code = match e {
                "stale_revision" => 412,
                "busy" | "conflict" | "no_such_trial" | "candidate_unavailable" => 409,
                "not_found" => 404,
                "storage" | "identity" => 503,
                _ => 422,
            };
            (code, json!({"title":e,"status":code,"code":e}))
        }
    };
    let encoded = reply.to_string();
    if encoded.len() + 1 > cap {
        return 503;
    }
    ptr::copy_nonoverlapping(encoded.as_ptr(), out, encoded.len());
    *out.add(encoded.len()) = 0;
    status
}

#[no_mangle]
pub extern "C" fn settings_permit(unit: u8, function: u8, first: u16, last: u16) -> bool {
    let mut policy = ModbusAccess::default();
    unsafe { settings_modbus_access(&mut policy) };
    policy.permits(unit, function, first, last)
}
