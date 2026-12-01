use crate::{
    connections::ProfileStates, diagnostics::diag_event, ota, port_access::Maintenance,
    MAINTENANCE_ACTIVITY,
};
use alloc::{string::ToString, sync::Arc, vec::Vec};
use core::{
    cell::UnsafeCell,
    ffi::{c_char, c_int, CStr},
    sync::atomic::{AtomicU32, Ordering},
};
use gateway_core::{
    config::{
        Config, Ethernet, Relay, Serial, Snapshot, DEFAULT_SHT30_INTERVAL_SECONDS,
        MAX_CONFIG_JSON_BYTES, MAX_CONFIG_SNAPSHOT_BYTES,
    },
    connection::Connection,
    maintenance::Activity,
};
use gateway_core::{
    modbus_access::ModbusAccess,
    settings_schedule::{Schedule, Tick},
};
use gateway_protocol::wss::report::{
    ConfigReport, ConfigTrial, ConfigTrialOutcome, ConfigTrialOutcomeState, ConfigTrialState,
    EthernetReconnect,
};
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
#[derive(Clone, Copy, Default)]
struct Applied {
    uart: [Uart; 2],
    dhcp: u32,
    address: u32,
    mask: u32,
    gateway: u32,
    dns: [u32; 2],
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
    fn settings_default_host() -> *const c_char;
    fn settings_vpn_relay_ips() -> *const c_char;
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
    out
}

pub struct Links {
    pub relay: Relay,
    pub profiles: Vec<Connection>,
    pub mirrors: [crate::connections::mirror::Feed; 2],
}

#[derive(Clone)]
struct Plan {
    board: Applied,
    sht30_interval_seconds: u16,
    links: Arc<Links>,
}

impl Plan {
    fn new(config: &Config, revision: u32) -> Self {
        use gateway_protocol::modbus::SHT30;

        let board = board_config(config, revision);
        let last = SHT30.first + SHT30.count - 1;
        let sht30_interval_seconds = if board.uart[1].enabled == 2
            && board
                .modbus
                .permits(SHT30.unit, SHT30.function, SHT30.first, last)
        {
            config
                .sht30_interval_seconds
                .unwrap_or(DEFAULT_SHT30_INTERVAL_SECONDS)
        } else {
            0
        };
        Self {
            board,
            sht30_interval_seconds,
            links: Arc::new(Links {
                relay: config.relay.clone(),
                profiles: config.connections.clone(),
                mirrors: Default::default(),
            }),
        }
    }
}

struct Runtime {
    schedule: Schedule<Plan>,
    installed: Option<Plan>,
    healthy: bool,
    trial: Option<Activity<'static>>,
    confirmed: Option<Plan>,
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

struct PublishedPlan {
    plan: Plan,
    profile_states: Arc<ProfileStates>,
}

struct Published(UnsafeCell<Option<PublishedPlan>>);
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

fn publish(value: Option<Plan>) {
    let value = value.map(|plan| PublishedPlan {
        plan,
        // A worker finishing on the old plan cannot report against the new profile order.
        profile_states: Arc::new(ProfileStates::default()),
    });
    let old = unsafe {
        settings_snapshot_lock();
        let old = core::mem::replace(&mut *PUBLISHED.0.get(), value);
        EPOCH.fetch_add(1, Ordering::Release);
        settings_snapshot_unlock();
        old
    };
    drop(old);
}

fn published() -> Option<Applied> {
    unsafe {
        settings_snapshot_lock();
        let value = (*PUBLISHED.0.get()).as_ref().map(|p| p.plan.board);
        settings_snapshot_unlock();
        value
    }
}

pub fn sht30_interval_seconds() -> u16 {
    unsafe {
        settings_snapshot_lock();
        let seconds = (*PUBLISHED.0.get())
            .as_ref()
            .map_or(0, |p| p.plan.sht30_interval_seconds);
        settings_snapshot_unlock();
        seconds
    }
}

pub struct NetworkSnapshot {
    pub links: Arc<Links>,
    pub profile_states: Arc<ProfileStates>,
    pub epoch: u32,
}

pub fn network_snapshot() -> Option<NetworkSnapshot> {
    unsafe {
        settings_snapshot_lock();
        let value = (*PUBLISHED.0.get()).as_ref().map(|p| NetworkSnapshot {
            links: p.plan.links.clone(),
            profile_states: p.profile_states.clone(),
            epoch: EPOCH.load(Ordering::Relaxed),
        });
        settings_snapshot_unlock();
        value
    }
}

fn program(value: Applied, previous: Option<Applied>) -> bool {
    for (index, uart) in value.uart.iter().enumerate() {
        let timing =
            crate::serial_io::PortTiming::new(uart.baud, uart.data, uart.parity, uart.stop);
        if !crate::serial_io::configure_base(index as c_int + 1, timing) {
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
    fn trial_state(&self, now: i64) -> Option<(ConfigTrialState, u32)> {
        let remaining = self.schedule.remaining_seconds(now)?;
        let state = if remaining == 0 {
            ConfigTrialState::Reverting
        } else if self.healthy && self.schedule.can_confirm(now) {
            ConfigTrialState::AwaitingConfirmation
        } else {
            ConfigTrialState::Applying
        };
        Some((state, remaining))
    }

    fn report(&self, snapshot: Snapshot, now: i64) -> ConfigReport<Config> {
        let trial = snapshot.pending.as_ref().and_then(|candidate| {
            let (state, remaining_seconds) = self.trial_state(now)?;
            let ethernet_reconnect = match (
                &snapshot.active.network.ethernet,
                &candidate.config.network.ethernet,
            ) {
                (Ethernet::Dhcp, Ethernet::Dhcp) => None,
                (Ethernet::Static { .. }, Ethernet::Dhcp) => Some(EthernetReconnect::Dhcp),
                (
                    Ethernet::Static {
                        address: active, ..
                    },
                    Ethernet::Static { address, .. },
                ) if active == address => None,
                (_, Ethernet::Static { address, .. }) => {
                    Some(EthernetReconnect::Static { address: *address })
                }
            };
            Some(ConfigTrial {
                job_id: candidate.id.clone(),
                config_revision: candidate.base.checked_add(1)?,
                state,
                remaining_seconds,
                ethernet_reconnect,
            })
        });
        // Report a terminal outcome after the effective configuration has reached the board.
        // While the next trial is active, this outcome still describes the preceding trial.
        let last_trial = snapshot.last.and_then(|outcome| {
            if !self.healthy || (snapshot.pending.is_none() && self.schedule.has_queued()) {
                return None;
            }
            let state = match outcome.state.as_str() {
                "succeeded" => ConfigTrialOutcomeState::Succeeded,
                "cancelled" => ConfigTrialOutcomeState::Cancelled,
                "rolled_back" => ConfigTrialOutcomeState::RolledBack,
                _ => return None,
            };
            Some(ConfigTrialOutcome {
                job_id: outcome.id,
                config_revision: outcome.base.checked_add(1)?,
                state,
            })
        });
        ConfigReport {
            active_revision: snapshot.revision,
            active_config: snapshot.active,
            trial_job_id: snapshot.pending.map(|candidate| candidate.id),
            trial,
            last_trial,
        }
    }

    fn queue(&mut self, snapshot: &Snapshot, now: i64) {
        self.confirmed = Some(Plan::new(&snapshot.active, snapshot.revision));
        self.restored_expired = false;
        self.schedule.queue(
            Plan::new(snapshot.effective(), snapshot.revision),
            snapshot.pending.is_some(),
            now,
        );
    }

    fn apply(&mut self, target: Plan) -> bool {
        let Some(_maintenance) = Maintenance::acquire(50) else {
            return false;
        };
        let previous = self
            .installed
            .as_ref()
            .filter(|_| self.healthy)
            .map(|p| p.board);
        if program(target.board, previous) {
            self.installed = Some(target.clone());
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
        let restored = self
            .installed
            .as_ref()
            .is_some_and(|value| program(value.board, None));
        if self.healthy != restored {
            self.healthy = restored;
            publish(self.installed.clone().filter(|_| restored));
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
    crate::diagnostics::initialize();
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
    crate::diagnostics::tick();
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
                    runtime.restored_expired = runtime
                        .confirmed
                        .clone()
                        .is_some_and(|value| runtime.apply(value));
                }
            }
        }
        Tick::Idle => (),
    }
    drop(guard);
    crate::connections::tick(time);
}

#[no_mangle]
extern "C" fn settings_snapshot(out: &mut Applied) {
    *out = published().unwrap_or_default();
}

#[no_mangle]
pub extern "C" fn settings_ready() -> bool {
    published().is_some()
}

pub fn wake_profile(index: usize, revision: u32, until: i64) -> Result<(), &'static str> {
    let mut guard = Access::take(50).ok_or("busy")?;
    let runtime = guard.runtime();
    if runtime.schedule.is_trial() || runtime.schedule.has_queued() {
        return Err("busy");
    }
    let installed = runtime
        .installed
        .as_ref()
        .filter(|_| runtime.healthy)
        .ok_or("connection_unavailable")?;
    if installed.board.revision != revision {
        return Err("stale_revision");
    }
    crate::connections::wake(&installed.links.profiles, settings_epoch(), index, until)
}

pub fn settings_epoch() -> u32 {
    EPOCH.load(Ordering::Acquire)
}

pub fn settings_port_mode(port: c_int) -> u8 {
    if !(1..=2).contains(&port) {
        return 0;
    }
    published().map_or(0, |config| config.uart[port as usize - 1].enabled)
}

fn vpn_routes() -> Result<Option<&'static str>, &'static str> {
    let list = unsafe { settings_vpn_relay_ips() };
    if list.is_null() {
        Ok(None)
    } else {
        unsafe { CStr::from_ptr(list) }
            .to_str()
            .map(Some)
            .map_err(|_| "identity")
    }
}

fn load() -> Result<Snapshot, &'static str> {
    let vpn = vpn_routes()?;
    let mut data = Vec::new();
    data.try_reserve_exact(MAX_CONFIG_SNAPSHOT_BYTES)
        .map_err(|_| "storage")?;
    data.resize(MAX_CONFIG_SNAPSHOT_BYTES, 0);
    let n = unsafe { settings_read(data.as_mut_ptr(), data.len()) };
    if n == 0 {
        let host = unsafe { CStr::from_ptr(settings_default_host()) }
            .to_str()
            .map_err(|_| "identity")?;
        let mut config = Config::bench(host, unsafe { settings_default_port() });
        if vpn.is_some() {
            config.relay.policy = "vpn_required".into();
        }
        let s = Snapshot::new(config);
        return if s.active.valid() && s.active.relay.matches_factory_route(vpn) {
            Ok(s)
        } else {
            Err("identity")
        };
    }
    let data = data
        .get(..usize::try_from(n).map_err(|_| "storage")?)
        .ok_or("storage")?;
    let s: Snapshot = serde_json::from_slice(data).map_err(|_| "storage")?;
    if !s.active.valid()
        || !s.effective().valid()
        || !s.active.relay.matches_factory_route(vpn)
        || !s.effective().relay.matches_factory_route(vpn)
    {
        return Err("storage");
    }
    Ok(s)
}
fn store(s: &Snapshot) -> Result<(), &'static str> {
    let data = serde_json::to_vec(s).map_err(|_| "storage")?;
    if data.len() > MAX_CONFIG_SNAPSHOT_BYTES
        || unsafe { settings_store(data.as_ptr(), data.len()) } != 0
    {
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
        "config" => serde_json::to_value(runtime.report(s, time)).map_err(|_| "storage"),
        "job" => job(&s, id),
        "start" => {
            let mut obj: Value = serde_json::from_slice(data).map_err(|_| "invalid_config")?;
            if obj.as_object().is_none_or(|o| o.len() != 1) {
                return Err("invalid_config");
            }
            let candidate = obj["config"].take();
            if candidate.to_string().len() > MAX_CONFIG_JSON_BYTES {
                return Err("config_too_large");
            }
            let c: Config = serde_json::from_value(candidate).map_err(|_| "invalid_config")?;
            if !c.relay.matches_factory_route(vpn_routes()?) {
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

pub fn action(op: &str, id: &str, base: u32, data: &[u8]) -> Result<Value, (i32, &'static str)> {
    let mut guard = Access::take(1000).ok_or((503, "storage"))?;
    execute(guard.runtime(), op, id, base, data, now()).map_err(|error| {
        let status = match error {
            "stale_revision" => 412,
            "config_too_large" => 413,
            "busy" | "conflict" | "no_such_trial" | "candidate_unavailable" => 409,
            "not_found" => 404,
            "storage" | "identity" => 503,
            _ => 422,
        };
        (status, error)
    })
}

pub fn diagnostic_trial_state() -> Option<ConfigTrialState> {
    Access::take(0)?
        .runtime()
        .trial_state(now())
        .map(|(state, _)| state)
}

pub fn settings_permit(unit: u8, function: u8, first: u16, last: u16) -> bool {
    published().is_some_and(|config| config.modbus.permits(unit, function, first, last))
}

#[cfg(test)]
pub(crate) fn with_bench_config(test: impl FnOnce()) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            publish(None);
        }
    }
    publish(Some(Plan::new(&Config::bench("relay.test", 443), 0)));
    let _reset = Reset;
    test();
}

#[cfg(test)]
mod tests {
    use super::{
        Access, Config, ConfigTrialOutcomeState, ConfigTrialState, Runtime, Schedule, Snapshot,
    };
    use super::{Ethernet, EthernetReconnect};
    use alloc::vec;
    use core::sync::atomic::{AtomicBool, Ordering};

    static LOCKED: AtomicBool = AtomicBool::new(false);
    static SNAPSHOT_LOCKED: AtomicBool = AtomicBool::new(false);

    #[no_mangle]
    extern "C" fn settings_lock(_: u32) -> bool {
        !LOCKED.swap(true, Ordering::Relaxed)
    }

    #[no_mangle]
    extern "C" fn settings_unlock() {
        assert!(LOCKED.swap(false, Ordering::Relaxed));
    }

    #[no_mangle]
    extern "C" fn settings_snapshot_lock() {
        assert!(!SNAPSHOT_LOCKED.swap(true, Ordering::Relaxed));
    }

    #[no_mangle]
    extern "C" fn settings_snapshot_unlock() {
        assert!(SNAPSHOT_LOCKED.swap(false, Ordering::Relaxed));
    }

    #[test]
    fn sampling_uses_effective_interval_only_on_a_permitted_modbus_port() {
        let mut config = Config::bench("relay.test", 443);
        assert_eq!(super::Plan::new(&config, 0).sht30_interval_seconds, 10);
        config.sht30_interval_seconds = Some(30);
        assert_eq!(super::Plan::new(&config, 1).sht30_interval_seconds, 30);
        config.sht30_interval_seconds = Some(0);
        assert_eq!(super::Plan::new(&config, 2).sht30_interval_seconds, 0);
        config.sht30_interval_seconds = Some(30);
        config.ports.rs485.allowed_unit_ids = vec![2];
        assert_eq!(super::Plan::new(&config, 2).sht30_interval_seconds, 0);
        config.ports.rs485.allowed_unit_ids = vec![1];
        config.ports.rs485.mode = "raw".into();
        assert_eq!(super::Plan::new(&config, 2).sht30_interval_seconds, 0);
    }

    #[test]
    fn reports_only_applied_candidates_and_completed_rollbacks() {
        let active = Config::bench("relay.test", 443);
        let mut snapshot = Snapshot::new(active.clone());
        let mut runtime = Runtime {
            schedule: Schedule::new(),
            installed: None,
            healthy: true,
            trial: None,
            confirmed: None,
            restored_expired: false,
        };
        let address = "192.0.2.20".parse().unwrap();
        let mut candidate = active;
        candidate.network.ethernet = Ethernet::Static {
            address,
            prefix_length: 24,
            gateway: None,
            dns: vec![],
        };
        snapshot.start(0, "trial", candidate).unwrap();
        runtime.queue(&snapshot, 0);
        let trial = runtime.report(snapshot.clone(), 0).trial.unwrap();
        assert_eq!(trial.config_revision, 1);
        assert_eq!(trial.remaining_seconds, 90);
        assert_eq!(
            trial.ethernet_reconnect,
            Some(EthernetReconnect::Static { address })
        );
        assert!(matches!(trial.state, ConfigTrialState::Applying));

        runtime.schedule.applied();
        let trial = runtime.report(snapshot.clone(), 500_000).trial.unwrap();
        assert!(matches!(
            trial.state,
            ConfigTrialState::AwaitingConfirmation
        ));
        let trial = runtime.report(snapshot.clone(), 90_000_000).trial.unwrap();
        assert_eq!(trial.remaining_seconds, 0);
        assert!(matches!(trial.state, ConfigTrialState::Reverting));

        snapshot.finish("trial", "rolled_back").unwrap();
        runtime.queue(&snapshot, 90_000_000);
        assert!(runtime
            .report(snapshot.clone(), 90_000_000)
            .last_trial
            .is_none());
        runtime.schedule.applied();
        let report = runtime.report(snapshot, 91_000_000);
        assert_eq!(report.active_revision, 0);
        let outcome = report.last_trial.unwrap();
        assert_eq!(outcome.job_id, "trial");
        assert_eq!(outcome.config_revision, 1);
        assert!(matches!(outcome.state, ConfigTrialOutcomeState::RolledBack));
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
