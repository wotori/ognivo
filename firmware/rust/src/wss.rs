mod transport;

use alloc::{ffi::CString, vec::Vec};
use core::{
    ffi::{c_void, CStr},
    ptr,
    sync::atomic::{AtomicU8, Ordering},
};
use gateway_core::config::{endpoint, Relay};
use gateway_protocol::wss::{
    self,
    report::{CredentialMode, Heartbeat, DIAG_ETHERNET_PATH_CHANGED},
    Frame, Welcome, MAX_MESSAGE_BYTES,
};

use crate::{
    channels::{Channels, Sample},
    commands, identity, ota,
    reports::DeviceSnapshot,
    rotation, serial_io, settings, telemetry, time_bootstrap,
};
use transport::Transport;

type Buffer = [u8; MAX_MESSAGE_BYTES];

extern "C" {
    fn esp_timer_get_time() -> i64;
    fn board_ethernet_path(out: &mut NetworkPath) -> bool;
    fn relay_spawn(task: extern "C" fn(*mut c_void));
    fn relay_finish();
    fn relay_link_changed(online: bool);
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct NetworkPath {
    address: u32,
    mask: u32,
    gateway: u32,
    generation: u32,
}

impl NetworkPath {
    fn read() -> Option<Self> {
        let mut path = Self::default();
        unsafe { board_ethernet_path(&mut path) }.then_some(path)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SessionContext {
    path: NetworkPath,
    configuration_epoch: u32,
}

impl SessionContext {
    fn read(configuration_epoch: u32) -> Option<Self> {
        Some(Self {
            path: NetworkPath::read()?,
            configuration_epoch,
        })
    }

    fn is_current(self) -> bool {
        Self::read(settings::settings_epoch()) == Some(self)
    }
}

#[derive(Clone, Copy)]
struct PacketId([u8; 37]);

impl PacketId {
    fn new() -> Self {
        Self(identity::uuid())
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0[..36]).unwrap_or_default()
    }
}

struct Online;
static ACTIVE_RELAY_POSITION: AtomicU8 = AtomicU8::new(0);

pub fn active_relay_position() -> Option<u8> {
    match ACTIVE_RELAY_POSITION.load(Ordering::Acquire) {
        0 => None,
        position => Some(position),
    }
}

impl Online {
    fn start(position: u8) -> Self {
        ACTIVE_RELAY_POSITION.store(position, Ordering::Release);
        unsafe { relay_link_changed(true) };
        Self
    }
}

impl Drop for Online {
    fn drop(&mut self) {
        ACTIVE_RELAY_POSITION.store(0, Ordering::Release);
        unsafe { relay_link_changed(false) };
    }
}

struct Heartbeats {
    interval_us: i64,
    last_ack: i64,
    next_at: i64,
    pending: [Option<PacketId>; 3],
    next_slot: usize,
}

impl Heartbeats {
    fn new(now: i64, interval_seconds: u8) -> Self {
        Self {
            interval_us: i64::from(interval_seconds) * 1_000_000,
            last_ack: now,
            next_at: 0,
            pending: [None; 3],
            next_slot: 0,
        }
    }

    fn expired(&self, now: i64) -> bool {
        now.saturating_sub(self.last_ack) > self.interval_us * 3
    }

    fn sent(&mut self, id: PacketId, now: i64) {
        self.pending[self.next_slot] = Some(id);
        self.next_slot = (self.next_slot + 1) % self.pending.len();
        self.next_at = now.saturating_add(self.interval_us);
    }

    fn acknowledge(&mut self, reply_to: &str, now: i64) -> bool {
        if let Some(slot) = self
            .pending
            .iter_mut()
            .find(|id| id.is_some_and(|id| id.as_str() == reply_to))
        {
            self.last_ack = now;
            *slot = None;
            return true;
        }
        false
    }
}

fn now() -> i64 {
    unsafe { esp_timer_get_time() }
}

struct Endpoint<'a> {
    host: &'a CStr,
    port: u16,
    position: u8,
}

fn session(
    transport: Transport,
    buffer: &mut Buffer,
    endpoint: Endpoint<'_>,
    context: SessionContext,
    relay: &Relay,
    rotation: &mut rotation::Scheduler,
    trial: Option<&mut rotation::Trial>,
) -> bool {
    if !context.is_current() {
        return false;
    }
    let request = PacketId::new();
    let snapshot = DeviceSnapshot::read();
    let boot_id = snapshot.boot_id();
    let mut hello = snapshot.hello();
    hello.identification_hex = relay.identification_hex.clone();
    hello.serial_chunk_bytes = relay.serial_chunk_bytes;
    hello.capabilities.push(wss::CAP_CONNECTION_WAKE.into());
    let vpn = relay.requires_vpn();
    if vpn {
        hello.capabilities.push(wss::CAP_ROUTER_VPN.into());
    }
    if !transport.send(wss::encode(
        "hello",
        request.as_str(),
        None,
        None,
        hello,
        MAX_MESSAGE_BYTES,
    )) {
        return false;
    }
    let Ok(welcome) = transport.receive(buffer, MAX_MESSAGE_BYTES, now() + 5_000_000) else {
        return false;
    };
    let Ok(mut config) = welcome.welcome(request.as_str()) else {
        return false;
    };
    let Some(session_id) = welcome.session_id.map(alloc::string::String::from) else {
        return false;
    };
    if config.router_vpn != vpn || !context.is_current() {
        return false;
    }
    if let Some(max) = relay.serial_chunk_bytes {
        config.max_data_chunk_bytes = config.max_data_chunk_bytes.min(usize::from(max));
    }
    let _online = Online::start(endpoint.position);
    let channels = Channels::new(config.max_open_channels, config.max_data_chunk_bytes);
    let interval = config.heartbeat_interval_s;
    ActiveSession {
        transport,
        id: session_id,
        boot_id,
        context,
        config,
        channels,
        heartbeats: Heartbeats::new(now(), interval),
        batch_in_flight: None,
        endpoint,
        trial_deadline: trial.is_some().then(|| now().saturating_add(10_000_000)),
        rotation,
        trial,
    }
    .run(buffer);
    true
}

struct ActiveSession<'a> {
    transport: Transport,
    id: alloc::string::String,
    boot_id: alloc::string::String,
    context: SessionContext,
    config: Welcome,
    channels: Channels,
    heartbeats: Heartbeats,
    batch_in_flight: Option<PacketId>,
    endpoint: Endpoint<'a>,
    rotation: &'a mut rotation::Scheduler,
    trial: Option<&'a mut rotation::Trial>,
    trial_deadline: Option<i64>,
}

impl ActiveSession<'_> {
    fn heartbeat(&mut self, time: i64) -> bool {
        let id = PacketId::new();
        let sid = Some(self.id.as_str());
        let limit = self.config.max_message_bytes;
        let trial = self.trial.is_some();
        let status = Heartbeat {
            boot_id: Some(self.boot_id.clone()),
            uptime_ms: Some((time / 1000) as u64),
            status: (!trial).then(|| DeviceSnapshot::read().status()),
            config: (!trial).then(commands::config_report).flatten(),
            firmware_job: (!trial).then(ota::report).flatten(),
            credential_mode: Some(if trial {
                CredentialMode::Trial
            } else {
                CredentialMode::Active
            }),
        };
        if !self.transport.send(wss::encode(
            "heartbeat",
            id.as_str(),
            sid,
            None,
            status,
            limit,
        )) {
            return false;
        }
        self.heartbeats.sent(id, time);
        if self.config.telemetry && !trial {
            if let Some(batch) = telemetry::offer() {
                let id = self.batch_in_flight.get_or_insert_with(PacketId::new);
                return self.transport.send(wss::encode(
                    "telemetry.batch",
                    id.as_str(),
                    sid,
                    None,
                    batch,
                    limit,
                ));
            }
        }
        true
    }

    fn run(mut self, buffer: &mut Buffer) {
        let limit = self.config.max_message_bytes;
        while self.context.is_current() {
            let time = now();
            self.channels.expire();
            if self.trial_deadline.is_some_and(|deadline| time >= deadline)
                || self.heartbeats.expired(time)
                || time >= self.heartbeats.next_at && !self.heartbeat(time)
            {
                break;
            }
            if !(0..2).all(|index| {
                self.channels.sample(index).is_none_or(|sample| {
                    if matches!(sample, Sample::Interrupted(_)) && !self.config.serial_interruptions
                    {
                        return true;
                    }
                    self.transport
                        .send(sample.encode(PacketId::new().as_str(), &self.id, limit))
                })
            }) {
                break;
            }
            let ready = self.transport.poll(10);
            if ready < 0 {
                break;
            }
            if ready == 0 {
                continue;
            }
            let Ok(frame) = self.transport.receive(buffer, limit, time + 3_000_000) else {
                break;
            };
            if !self.context.is_current()
                || frame.in_session(&self.id).is_err()
                || !self.handle(&frame)
            {
                break;
            }
        }
    }

    fn handle(&mut self, frame: &Frame<'_>) -> bool {
        if self.trial.is_some() && frame.kind != "status" {
            return true;
        }
        let limit = self.config.max_message_bytes;
        match frame.kind {
            "telemetry.ack" => {
                let Ok(ack) = frame.telemetry_ack() else {
                    return false;
                };
                if self
                    .batch_in_flight
                    .is_some_and(|id| frame.reply_to == Some(id.as_str()))
                    && telemetry::acknowledge(&ack.record_ids)
                {
                    self.batch_in_flight = None;
                }
                true
            }
            "status" => {
                let Some(reply_to) = frame.reply_to else {
                    return false;
                };
                let time = now();
                if !self.heartbeats.acknowledge(reply_to, time) {
                    return true;
                }
                if let Some(trial) = &mut self.trial {
                    trial.confirm();
                    return false;
                }
                !self
                    .rotation
                    .poll(self.endpoint.host, self.endpoint.port, time)
            }
            "serial.open" | "serial.close" | "serial.data" | "serial.exchange" => {
                let Ok(command) = frame.serial_command(self.config.max_data_chunk_bytes) else {
                    return false;
                };
                let response = self.channels.handle(command);
                self.transport.send(response.encode(
                    PacketId::new().as_str(),
                    &self.id,
                    frame.id,
                    limit,
                ))
            }
            _ => {
                let Ok(job) = frame.remote_job() else {
                    return false;
                };
                let result = commands::run(frame, job, self.endpoint.host);
                self.transport.send(wss::encode(
                    "job.result",
                    PacketId::new().as_str(),
                    Some(self.id.as_str()),
                    Some(frame.id),
                    result,
                    limit,
                ))
            }
        }
    }
}

struct Retry {
    backoff_ms: u32,
    cursor: usize,
}

impl Retry {
    const fn new() -> Self {
        Self {
            backoff_ms: 1_000,
            cursor: 0,
        }
    }

    fn endpoint(&mut self, count: usize) -> usize {
        let selection = self.cursor % count;
        self.cursor = (selection + 1) % count;
        selection
    }

    fn delay(&mut self, connected: bool, jitter: u32) -> u32 {
        if connected {
            self.backoff_ms = 1_000;
        }
        if !connected && self.cursor != 0 {
            return 250 + jitter % 250;
        }
        let wait = self.backoff_ms + jitter % 500;
        self.backoff_ms = (self.backoff_ms * 2).min(60_000);
        wait
    }
}

pub fn start() {
    unsafe { relay_spawn(task) };
}

extern "C" fn task(_: *mut c_void) {
    let mut buffer = Vec::new();
    if buffer.try_reserve_exact(MAX_MESSAGE_BYTES).is_err() {
        unsafe { relay_finish() };
        return;
    }
    buffer.resize(MAX_MESSAGE_BYTES, 0);
    let buffer: &mut Buffer = buffer.as_mut_slice().try_into().expect("relay buffer size");
    let mut retry = Retry::new();
    let time_source = time_bootstrap::Source::factory();
    let mut time_retry = Retry::new();
    let mut next_time_attempt = 0;
    let mut rotation = rotation::Scheduler::new();
    let mut previous_context = None;
    let mut ethernet_seen = false;
    loop {
        let Some(settings::NetworkSnapshot { links, epoch, .. }) = settings::network_snapshot()
        else {
            serial_io::delay(1_000);
            continue;
        };
        let Some(context) = SessionContext::read(epoch) else {
            if previous_context.take().is_some() {
                crate::diagnostics::diag_event(DIAG_ETHERNET_PATH_CHANGED.into(), false);
            }
            serial_io::delay(1_000);
            continue;
        };
        if !ethernet_seen {
            crate::diagnostics::record_ethernet_ready();
            ethernet_seen = true;
        }
        if previous_context != Some(context) {
            if previous_context
                .is_some_and(|previous: SessionContext| previous.path != context.path)
            {
                crate::diagnostics::diag_event(DIAG_ETHERNET_PATH_CHANGED.into(), true);
            }
            previous_context = Some(context);
            retry = Retry::new();
            time_retry = Retry::new();
            next_time_attempt = 0;
        }
        let relay = &links.relay;
        if !identity::trusted_time() {
            if let Some(source) = time_source.as_ref().filter(|_| now() >= next_time_attempt) {
                let slot = time_retry.endpoint(relay.endpoints.len());
                if let Some(host) =
                    endpoint(&relay.endpoints[slot]).and_then(|(host, _)| CString::new(host).ok())
                {
                    let _ = source.synchronize(&host, (slot + 1) as u8);
                }
                let mut jitter = [0; 4];
                identity::fill_random(&mut jitter);
                next_time_attempt = now().saturating_add(
                    i64::from(time_retry.delay(false, u32::from_ne_bytes(jitter))) * 1_000,
                );
                // Re-check the configuration epoch before opening mTLS.
                continue;
            }
        }
        if !identity::trusted_time() || !crate::enrollment::has_client() {
            serial_io::delay(1_000);
            continue;
        }
        if !context.is_current() {
            continue;
        }
        if rotation.enabled() {
            // Confirmation must use the same node for its HTTPS request and
            // WSS heartbeat. The factory endpoint identifies that node.
            let primary = relay.endpoints.iter().enumerate().find_map(|(index, url)| {
                let (host, port) = endpoint(url)?;
                let host = CString::new(host).ok()?;
                rotation::factory_endpoint(&host, port).then_some((index, host, port))
            });
            if let Some((index, host, port)) = primary {
                if let Some(mut trial) = rotation.take_trial(now()) {
                    if let Some(transport) = Transport::connect(&host, port, trial.credentials()) {
                        session(
                            transport,
                            buffer,
                            Endpoint {
                                host: &host,
                                port,
                                position: (index + 1) as u8,
                            },
                            context,
                            relay,
                            &mut rotation,
                            Some(&mut trial),
                        );
                    }
                    // A failed trial reconnects with the active pair, using the
                    // regular relay failover list if the factory endpoint is down.
                    retry = Retry::new();
                    continue;
                }
            }
        }
        let slot = retry.endpoint(relay.endpoints.len());
        let connected = endpoint(&relay.endpoints[slot])
            .and_then(|(host, port)| {
                let host = CString::new(host).ok()?;
                let transport = Transport::connect(&host, port, ptr::null())?;
                Some(session(
                    transport,
                    buffer,
                    Endpoint {
                        host: &host,
                        port,
                        position: (slot + 1) as u8,
                    },
                    context,
                    relay,
                    &mut rotation,
                    None,
                ))
            })
            .unwrap_or(false);
        if !context.is_current() {
            continue;
        }
        let mut jitter = [0; 4];
        identity::fill_random(&mut jitter);
        serial_io::delay(retry.delay(connected, u32::from_ne_bytes(jitter)));
    }
}

#[cfg(test)]
mod tests {
    use super::{active_relay_position, NetworkPath, Online, Retry, SessionContext};
    use core::sync::atomic::{AtomicU32, Ordering};

    static MOCK_LINK: AtomicU32 = AtomicU32::new(0);
    static MOCK_GATEWAY: AtomicU32 = AtomicU32::new(1);

    #[no_mangle]
    extern "C" fn board_ethernet_path(path: &mut NetworkPath) -> bool {
        let generation = MOCK_LINK.load(Ordering::Relaxed);
        if generation == 0 {
            return false;
        }
        *path = NetworkPath {
            address: 2,
            mask: 255,
            gateway: MOCK_GATEWAY.load(Ordering::Relaxed),
            generation,
        };
        true
    }

    #[test]
    fn relay_context_expires_on_path_loss_same_ip_reconnect_or_gateway_change() {
        let epoch = crate::settings::settings_epoch();
        assert!(SessionContext::read(epoch).is_none());
        MOCK_LINK.store(1, Ordering::Relaxed);
        let original = SessionContext::read(epoch).unwrap();
        assert!(original.is_current());

        MOCK_LINK.store(0, Ordering::Relaxed);
        assert!(!original.is_current());
        MOCK_LINK.store(2, Ordering::Relaxed);
        let reconnected = SessionContext::read(epoch).unwrap();
        assert_eq!(reconnected.path.address, original.path.address);
        assert!(!original.is_current());
        assert!(reconnected.is_current());

        MOCK_GATEWAY.store(3, Ordering::Relaxed);
        assert!(!reconnected.is_current());
        let new_context = SessionContext::read(epoch).unwrap();
        assert!(new_context.is_current());
        assert!(!SessionContext::read(epoch.wrapping_add(1))
            .unwrap()
            .is_current());
        MOCK_LINK.store(0, Ordering::Relaxed);
    }

    #[no_mangle]
    extern "C" fn relay_link_changed(_online: bool) {}

    #[test]
    fn relay_position_exists_only_during_an_authenticated_session() {
        assert_eq!(active_relay_position(), None);
        let online = Online::start(3);
        assert_eq!(active_relay_position(), Some(3));
        drop(online);
        assert_eq!(active_relay_position(), None);
    }

    #[test]
    fn alternates_provisioned_endpoints_and_caps_backoff() {
        let mut retry = Retry::new();
        assert_eq!(retry.endpoint(3), 0);
        assert_eq!(retry.delay(false, 502), 252);
        assert_eq!(retry.endpoint(3), 1);
        assert_eq!(retry.endpoint(3), 2);
        assert_eq!(retry.endpoint(1), 0);
        for ms in [1_000, 2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000] {
            assert_eq!(retry.delay(false, 502), ms + 2);
        }
        assert_eq!(retry.delay(true, 0), 1_000);
        assert_eq!(retry.delay(false, 0), 2_000);
    }
}
