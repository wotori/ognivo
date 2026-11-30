use crate::{diagnostics::diag_event, ota, port_access::Maintenance, MAINTENANCE_ACTIVITY};
use alloc::{string::ToString, vec};
use core::{
    cell::UnsafeCell,
    ffi::{c_char, c_int, CStr},
    ptr, slice,
    sync::atomic::{AtomicU32, Ordering},
};
use gateway_core::{
    config::{endpoint, Config, Ethernet, Serial, Snapshot},
    maintenance::Activity,
};
use gateway_core::{
    modbus_access::ModbusAccess,
    settings_schedule::{Schedule, Tick},
};
use gateway_protocol::wss::report::ConfigReport;
use serde_json::{json, Value};

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Uart {
    baud: u32,
    data: u8,
    parity: u8,
    stop: u8,
    enabled: u8,
}
#[repr(C)]
#[derive(Clone, Copy)]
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
    fn settings_storage_init() -> bool;
    fn settings_spawn_watch() -> bool;
    fn settings_lock(wait_ms: u32) -> bool;
    fn settings_unlock();
    fn settings_snapshot_lock();
    fn settings_snapshot_unlock();
    fn settings_rollback_failed();
    fn settings_net_dhcp(enabled: bool) -> bool;
    fn settings_net_address(address: u32, mask: u32, gateway: u32) -> bool;
    fn settings_net_dns(backup: bool, address: u32) -> bool;
    fn esp_timer_get_time() -> i64;
    fn port_configure(port: c_int, baud: u32, bits: u8, parity: u8, stop: u8) -> bool;
    fn settings_default_host() -> *const c_char;
    fn settings_default_port() -> u16;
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
fn board_config(c: &Config, revision: u32) -> Applied {
    let mut out = Applied {
        uart: [uart(&c.ports.rs232), uart(&c.ports.rs485)],
        dhcp: 1,
        address: 0,
        mask: 0,
        gateway: 0,
        dns: [0; 2],
        hosts: [[0; 128]; 2],
        ports: [0; 2],
        revision,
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
    out
}

impl Default for Applied {
    fn default() -> Self {
        Self {
            uart: Default::default(),
            dhcp: 0,
            address: 0,
            mask: 0,
            gateway: 0,
            dns: [0; 2],
            hosts: [[0; 128]; 2],
            ports: [0; 2],
            revision: 0,
            modbus: ModbusAccess::default(),
        }
    }
}

struct Runtime {
    schedule: Schedule<Applied>,
    installed: Option<Applied>,
    healthy: bool,
    trial: Option<Activity<'static>>,
    confirmed: Option<Applied>,
    restored_expired: bool,
}

struct ActionState(UnsafeCell<Runtime>);
// The action mutex protects scheduling and all program/apply operations.
unsafe impl Sync for ActionState {}

static ACTIONS: ActionState = ActionState(UnsafeCell::new(Runtime {
    schedule: Schedule::new(),
    installed: None,
    healthy: false,
    trial: None,
    confirmed: None,
    restored_expired: false,
}));

struct Published(UnsafeCell<Option<Applied>>);
// The SDK spinlock protects short reads and copies of the published snapshot.
unsafe impl Sync for Published {}

static PUBLISHED: Published = Published(UnsafeCell::new(None));
static EPOCH: AtomicU32 = AtomicU32::new(0);

struct Access(core::marker::PhantomData<*mut ()>);

impl Access {
    fn take(wait_ms: u32) -> Option<Self> {
        unsafe { settings_lock(wait_ms) }.then(|| Self(core::marker::PhantomData))
    }

    fn runtime(&mut self) -> &mut Runtime {
        unsafe { &mut *ACTIONS.0.get() }
    }
}

impl Drop for Access {
    fn drop(&mut self) {
        unsafe { settings_unlock() };
    }
}

fn now() -> i64 {
    unsafe { esp_timer_get_time() }
}

fn publish(value: Option<Applied>) {
    unsafe {
        settings_snapshot_lock();
        *PUBLISHED.0.get() = value;
        EPOCH.fetch_add(1, Ordering::Release);
        settings_snapshot_unlock();
    }
}

fn published() -> Option<Applied> {
    unsafe {
        settings_snapshot_lock();
        let value = *PUBLISHED.0.get();
        settings_snapshot_unlock();
        value
    }
}

fn program(value: Applied, previous: Option<Applied>) -> bool {
    for (index, uart) in value.uart.iter().enumerate() {
        if !unsafe {
            port_configure(
                index as c_int + 1,
                uart.baud,
                uart.data,
                uart.parity,
                uart.stop,
            )
        } {
            return false;
        }
    }
    if previous.is_some_and(|p| {
        p.dhcp == value.dhcp
            && p.address == value.address
            && p.mask == value.mask
            && p.gateway == value.gateway
            && p.dns == value.dns
    }) {
        return true;
    }
    unsafe {
        settings_net_dhcp(value.dhcp != 0)
            && (value.dhcp != 0
                || (settings_net_address(value.address, value.mask, value.gateway)
                    && settings_net_dns(false, value.dns[0])
                    && settings_net_dns(true, value.dns[1])))
    }
}

impl Runtime {
    fn queue(&mut self, snapshot: &Snapshot, now: i64) {
        self.confirmed = Some(board_config(&snapshot.active, snapshot.revision));
        self.restored_expired = false;
        self.schedule.queue(
            board_config(snapshot.effective(), snapshot.revision),
            snapshot.pending.is_some(),
            now,
        );
    }

    fn apply(&mut self, target: Applied) -> bool {
        let Some(_maintenance) = Maintenance::acquire(50) else {
            return false;
        };
        let previous = self.installed.filter(|_| self.healthy);
        if program(target, previous) {
            self.installed = Some(target);
            self.healthy = true;
            self.schedule.applied();
            if !self.schedule.is_trial() {
                self.trial = None;
            }
            publish(Some(target));
            diag_event(4, true);
            return true;
        }

        // Driver updates can fail between the two UARTs or midway through a
        // network change. Restore all parameters under the same port lease.
        let restored = self.installed.is_some_and(|value| program(value, None));
        if self.healthy != restored {
            self.healthy = restored;
            publish(self.installed.filter(|_| restored));
        }
        diag_event(4, false);
        false
    }
}

#[no_mangle]
extern "C" fn settings_init() -> bool {
    if !unsafe { settings_storage_init() } {
        return false;
    }
    let Some(mut guard) = Access::take(1000) else {
        return false;
    };
    let runtime = guard.runtime();
    if execute(runtime, "boot", "", 0, &[], now()).is_err()
        || !runtime
            .schedule
            .queued()
            .is_some_and(|target| runtime.apply(target))
    {
        return false;
    }
    drop(guard);
    unsafe { settings_spawn_watch() }
}

#[no_mangle]
extern "C" fn settings_watch_tick() {
    let Some(mut guard) = Access::take(50) else {
        return;
    };
    let runtime = guard.runtime();
    let time = now();
    match runtime.schedule.tick(time) {
        Tick::Apply(target) => {
            runtime.apply(target);
        }
        Tick::ExpireTrial => {
            if execute(runtime, "expire", "", 0, &[], time).is_err() {
                unsafe { settings_rollback_failed() };
                if !runtime.restored_expired {
                    runtime.restored_expired =
                        runtime.confirmed.is_some_and(|value| runtime.apply(value));
                }
            }
        }
        Tick::Idle => (),
    }
}

#[no_mangle]
extern "C" fn settings_snapshot(out: &mut Applied) {
    *out = published().unwrap_or_default();
}

#[no_mangle]
pub extern "C" fn settings_ready() -> bool {
    published().is_some()
}

#[no_mangle]
pub extern "C" fn settings_epoch() -> u32 {
    EPOCH.load(Ordering::Acquire)
}

pub fn settings_port_mode(port: c_int) -> u8 {
    if !(1..=2).contains(&port) {
        return 0;
    }
    published().map_or(0, |config| config.uart[port as usize - 1].enabled)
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
fn execute(
    runtime: &mut Runtime,
    op: &str,
    id: &str,
    base: u32,
    data: &[u8],
    time: i64,
) -> Result<Value, &'static str> {
    let mut s = load()?;
    match op {
        "boot" => {
            if s.pending.is_some() {
                s.recover();
                store(&s)?;
            }
            runtime.queue(&s, time);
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
                // Hold until confirmation or rollback has reached the board.
                let trial = MAINTENANCE_ACTIVITY.acquire().ok_or("busy")?;
                if ota::activation_pending() {
                    return Err("busy");
                }
                store(&s)?;
                runtime.trial = Some(trial);
                runtime.queue(&s, time);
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
            if state == "succeeded" && !(runtime.healthy && runtime.schedule.can_confirm(time)) {
                return Err("candidate_unavailable");
            }
            s.finish(&target, state)?;
            store(&s)?;
            runtime.queue(&s, time);
            job(&s, &target)
        }
        _ => Err("not_found"),
    }
}

#[no_mangle]
unsafe extern "C" fn settings_action(
    op: *const c_char,
    id: *const c_char,
    base: u32,
    body: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let Some(mut guard) = Access::take(1000) else {
        return 503;
    };
    let s = |p| CStr::from_ptr(p).to_str().unwrap_or("");
    let data = if len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(body, len)
    };
    let (status, reply) = match execute(guard.runtime(), s(op), s(id), base, data, now()) {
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

pub fn settings_permit(unit: u8, function: u8, first: u16, last: u16) -> bool {
    published().is_some_and(|config| config.modbus.permits(unit, function, first, last))
}

#[cfg(test)]
mod lock_tests {
    use super::Access;
    use core::sync::atomic::{AtomicBool, Ordering};

    static LOCKED: AtomicBool = AtomicBool::new(false);

    #[no_mangle]
    extern "C" fn settings_lock(_: u32) -> bool {
        !LOCKED.swap(true, Ordering::Relaxed)
    }

    #[no_mangle]
    extern "C" fn settings_unlock() {
        assert!(LOCKED.swap(false, Ordering::Relaxed));
    }

    #[test]
    fn timed_out_settings_request_leaves_the_lock_held() {
        let access = Access::take(0).unwrap();
        assert!(Access::take(0).is_none());
        assert!(LOCKED.load(Ordering::Relaxed));
        drop(access);
        assert!(!LOCKED.load(Ordering::Relaxed));
        assert!(Access::take(0).is_some());
    }
}
