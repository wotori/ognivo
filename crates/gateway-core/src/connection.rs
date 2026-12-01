//! Network mapping for a physical serial interface.
use alloc::{string::String, vec::Vec};
use core::net::Ipv4Addr;
use core::sync::atomic::{AtomicU8, Ordering};
use gateway_protocol::wss::Port;
use serde::{Deserialize, Serialize};

pub const MAX_CONNECTIONS: usize = gateway_protocol::wss::MAX_TCP_PROFILES;
pub const MAX_WAKE_SECONDS: i64 = 300;
pub const MAX_DIRECT_SOCKETS: u8 = 8;
pub const MAX_ADDRESSES: usize = 8;
pub const MAX_RAW_FRAME: usize = 1024;
/// Key used only when importing a configuration from an older build.
#[doc(hidden)]
pub const PREVIOUS_SERIAL_HEX_KEY: &str = "eldis_serial_hex";
const MAX_RAW_DELIMITER_BYTES: usize = 16;
pub const MAX_PREAMBLE_BYTES: usize = 192;
pub const MAX_IDENTIFICATION_ACK_BYTES: usize = 64;
const MINUTES_PER_DAY: u16 = 1440;
const MAX_UTC_WINDOWS: usize = 8;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ConnectionInput")]
pub struct Connection {
    pub enabled: bool,
    pub port: Port,
    pub protocol: Protocol,
    pub transport: Transport,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub utc_hours: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub utc_windows: Vec<UtcWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<RawFrame>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<RawSerial>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identification_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identification_ack: Option<IdentificationAck>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectionInput {
    enabled: bool,
    port: Port,
    protocol: Protocol,
    transport: Transport,
    #[serde(default)]
    utc_hours: Vec<u8>,
    #[serde(default)]
    utc_windows: Vec<UtcWindow>,
    frame: Option<RawFrame>,
    serial: Option<RawSerial>,
    identification_hex: Option<String>,
    #[serde(rename = "eldis_serial_hex")]
    previous_serial_hex: Option<SerialHex>,
    identification_ack: Option<IdentificationAck>,
}

impl TryFrom<ConnectionInput> for Connection {
    type Error = &'static str;

    fn try_from(input: ConnectionInput) -> Result<Self, Self::Error> {
        let identification_hex = match (input.identification_hex, input.previous_serial_hex) {
            (Some(_), Some(_)) => return Err("multiple identification formats"),
            (None, Some(previous)) => Some(previous.to_hex().ok_or("invalid serial preamble")?),
            (hex, None) => hex,
        };
        Ok(Self {
            enabled: input.enabled,
            port: input.port,
            protocol: input.protocol,
            transport: input.transport,
            utc_hours: input.utc_hours,
            utc_windows: input.utc_windows,
            frame: input.frame,
            serial: input.serial,
            identification_hex,
            identification_ack: input.identification_ack,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UtcWindow {
    pub start_minute: u16,
    pub end_minute: u16,
}

impl UtcWindow {
    fn valid(self) -> bool {
        self.start_minute < MINUTES_PER_DAY
            && self.end_minute <= MINUTES_PER_DAY
            && self.start_minute != self.end_minute
    }

    fn contains(self, minute: u16) -> bool {
        if self.start_minute < self.end_minute {
            (self.start_minute..self.end_minute).contains(&minute)
        } else {
            minute >= self.start_minute || minute < self.end_minute
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Raw,
    RawMonitor,
    ModbusTcp,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Transport {
    Client {
        addresses: Vec<Address>,
        #[serde(default, skip_serializing_if = "ClientNetwork::is_default")]
        network: ClientNetwork,
    },
    Server {
        tcp_port: u16,
        allowed_sources: Vec<Ipv4Addr>,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientNetwork {
    #[default]
    Ethernet,
    Lte,
    EthernetThenLte,
    LteThenEthernet,
}

impl ClientNetwork {
    fn is_default(&self) -> bool {
        *self == Self::Ethernet
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Address {
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawFrame {
    pub idle_ms: u16,
    pub max_bytes: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wait_ms: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delimiter_hex: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSerial {
    pub rx: SerialFormat,
    pub tx: SerialFormat,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SerialFormat {
    pub baud_rate: u32,
    pub data_bits: u8,
    pub parity: Parity,
    pub stop_bits: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Parity {
    None,
    Odd,
    Even,
}

pub(crate) fn valid_line(baud_rate: u32, data_bits: u8, stop_bits: u8) -> bool {
    (300..=230_400).contains(&baud_rate) && matches!(data_bits, 7 | 8) && matches!(stop_bits, 1 | 2)
}

impl SerialFormat {
    fn valid(self) -> bool {
        valid_line(self.baud_rate, self.data_bits, self.stop_bits)
    }
}

// Input-only conversion of the structured field in older configuration snapshots.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SerialHex {
    serial_number: u32,
    custom_id_hex: String,
}

impl SerialHex {
    fn to_hex(&self) -> Option<String> {
        if self.serial_number == 0
            || self.custom_id_hex.len() != 32
            || !valid_hex(&self.custom_id_hex, 16)
        {
            return None;
        }
        let [a, b, c, d] = self.serial_number.to_le_bytes();
        Some(alloc::format!(
            "{a:02x}{b:02x}{c:02x}{d:02x}{}{}",
            self.custom_id_hex.to_ascii_lowercase(),
            "00000000000000000000000000000000"
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentificationAck {
    pub expected_hex: String,
    pub timeout_ms: u16,
}

impl IdentificationAck {
    fn valid(&self) -> bool {
        valid_hex(&self.expected_hex, MAX_IDENTIFICATION_ACK_BYTES)
            && (50..=5000).contains(&self.timeout_ms)
    }
}

impl RawFrame {
    pub(crate) fn valid(&self) -> bool {
        let capacity = usize::from(self.max_bytes);
        self.idle_ms <= 1000
            && (1..=MAX_RAW_FRAME).contains(&capacity)
            && self.max_wait_ms.is_none_or(|ms| (1..=60_000).contains(&ms))
            && self
                .delimiter_hex
                .as_deref()
                .is_none_or(|hex| valid_hex(hex, capacity.min(MAX_RAW_DELIMITER_BYTES)))
    }
}

impl Default for RawFrame {
    fn default() -> Self {
        Self {
            idle_ms: 150,
            max_bytes: 256,
            max_wait_ms: None,
            delimiter_hex: None,
        }
    }
}

// Identifiers are opaque bytes, never credentials or inferred modem IDs.
pub fn valid_hex(text: &str, max_bytes: usize) -> bool {
    !text.is_empty()
        && text.len() <= max_bytes * 2
        && text.len().is_multiple_of(2)
        && text.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !valid_hex(text, MAX_PREAMBLE_BYTES) {
        return None;
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => b - b'0',
        _ => b.to_ascii_lowercase() - b'a' + 10,
    };
    Some(
        text.as_bytes()
            .chunks_exact(2)
            .map(|p| (digit(p[0]) << 4) | digit(p[1]))
            .collect(),
    )
}

pub fn valid_host(host: &str) -> bool {
    host.len() <= 127
        && host.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Connection {
    pub fn socket_cost(&self) -> u8 {
        match self.transport {
            Transport::Client { .. } => 1,
            Transport::Server { .. } => 2,
        }
    }

    pub fn preamble(&self) -> Option<Vec<u8>> {
        self.identification_hex.as_deref().and_then(decode_hex)
    }

    pub fn scheduled(&self, unix_seconds: Option<i64>) -> bool {
        self.enabled
            && ((self.utc_hours.is_empty() && self.utc_windows.is_empty())
                || unix_seconds.is_some_and(|time| {
                    self.scheduled_minute(
                        time.div_euclid(60).rem_euclid(MINUTES_PER_DAY.into()) as u16
                    )
                }))
    }

    fn scheduled_minute(&self, minute: u16) -> bool {
        if !self.utc_windows.is_empty() {
            self.utc_windows
                .iter()
                .any(|window| window.contains(minute))
        } else {
            self.utc_hours.is_empty() || self.utc_hours.contains(&((minute / 60) as u8))
        }
    }

    fn schedule_starts(&self) -> impl Iterator<Item = u16> + '_ {
        self.utc_hours
            .iter()
            .map(|hour| u16::from(*hour) * 60)
            .chain(self.utc_windows.iter().map(|window| window.start_minute))
    }

    pub(crate) fn conflicts_with(&self, other: &Self) -> bool {
        if !self.enabled || !other.enabled {
            return false;
        }
        if matches!(
            (&self.transport, &other.transport),
            (Transport::Server { tcp_port: a, .. }, Transport::Server { tcp_port: b, .. }) if a == b
        ) {
            return true;
        }
        // A transparent byte stream has no transaction boundaries for sharing a UART.
        self.protocol == Protocol::Raw
            && other.protocol == Protocol::Raw
            && self.port == other.port
            && core::iter::once(0)
                .chain(self.schedule_starts())
                .chain(other.schedule_starts())
                .any(|minute| self.scheduled_minute(minute) && other.scheduled_minute(minute))
    }

    pub fn valid(&self) -> bool {
        if self.utc_hours.len() > 24
            || self.utc_windows.len() > MAX_UTC_WINDOWS
            || (!self.utc_hours.is_empty() && !self.utc_windows.is_empty())
            || !self
                .utc_hours
                .iter()
                .enumerate()
                .all(|(i, h)| *h < 24 && !self.utc_hours[..i].contains(h))
            || !self.utc_windows.iter().enumerate().all(|(i, window)| {
                window.valid()
                    && !self.utc_windows[..i].iter().any(|prior| {
                        prior.contains(window.start_minute) || window.contains(prior.start_minute)
                    })
            })
        {
            return false;
        }
        if self.protocol == Protocol::RawMonitor && (self.frame.is_some() || self.serial.is_some())
        {
            return false;
        }
        if self.protocol == Protocol::ModbusTcp {
            if self.port != Port::Rs485
                || self.frame.is_some()
                || self.serial.is_some()
                || self.identification_hex.is_some()
                || self.identification_ack.is_some()
            {
                return false;
            }
        } else if self.frame.as_ref().is_some_and(|frame| !frame.valid())
            || self
                .serial
                .is_some_and(|line| !line.rx.valid() || !line.tx.valid())
            || self
                .identification_hex
                .as_deref()
                .is_some_and(|id| !valid_hex(id, MAX_PREAMBLE_BYTES))
            || self
                .identification_ack
                .as_ref()
                .is_some_and(|ack| !ack.valid() || self.identification_hex.is_none())
        {
            return false;
        }
        match &self.transport {
            Transport::Client { addresses, .. } => {
                (1..=MAX_ADDRESSES).contains(&addresses.len())
                    && addresses.iter().enumerate().all(|(i, a)| {
                        valid_host(&a.host)
                            && a.port != 0
                            && !addresses[..i]
                                .iter()
                                .any(|b| a.port == b.port && a.host.eq_ignore_ascii_case(&b.host))
                    })
            }
            Transport::Server {
                tcp_port,
                allowed_sources,
            } => {
                // HTTPS and the existing provisioned bench listeners own their ports.
                !matches!(tcp_port, 0 | 443 | 1502 | 4001)
                    && (1..=8).contains(&allowed_sources.len())
                    && allowed_sources.iter().enumerate().all(|(i, a)| {
                        !a.is_unspecified()
                            && !a.is_multicast()
                            && !a.is_broadcast()
                            && !a.is_loopback()
                            && !allowed_sources[..i].contains(a)
                    })
            }
        }
    }
}

pub(crate) fn fits_socket_budget(profiles: &[Connection]) -> bool {
    // The total can increase only at a start. Midnight covers windows carried over from yesterday.
    let enabled = profiles.iter().filter(|profile| profile.enabled);
    core::iter::once(0)
        .chain(enabled.clone().flat_map(Connection::schedule_starts))
        .all(|minute| {
            enabled
                .clone()
                .filter(|profile| profile.scheduled_minute(minute))
                .map(|profile| usize::from(profile.socket_cost()))
                .sum::<usize>()
                <= usize::from(MAX_DIRECT_SOCKETS)
        })
}

#[derive(Clone, Copy)]
struct Wake {
    utc_until: i64,
    tick_until_us: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WakeError {
    Unavailable,
    Deadline,
    Busy,
}

pub struct Wakes([Option<Wake>; MAX_CONNECTIONS]);

impl Default for Wakes {
    fn default() -> Self {
        Self::new()
    }
}

impl Wakes {
    pub const fn new() -> Self {
        Self([None; MAX_CONNECTIONS])
    }

    pub fn active(&self, index: usize, utc: i64, tick_us: i64) -> bool {
        self.0
            .get(index)
            .copied()
            .flatten()
            .is_some_and(|wake| utc < wake.utc_until && tick_us < wake.tick_until_us)
    }

    pub fn accept(
        &mut self,
        profiles: &[Connection],
        index: usize,
        utc: i64,
        tick_us: i64,
        until: i64,
    ) -> Result<(), WakeError> {
        if profiles.len() > MAX_CONNECTIONS || !profiles.get(index).is_some_and(|p| p.enabled) {
            return Err(WakeError::Unavailable);
        }
        let seconds = until.saturating_sub(utc);
        if !(1..=MAX_WAKE_SECONDS).contains(&seconds) {
            return Err(WakeError::Deadline);
        }
        let next = Wake {
            utc_until: until,
            tick_until_us: tick_us.saturating_add(seconds * 1_000_000),
        };
        if self.0[index].is_some_and(|previous| previous.utc_until >= until) {
            return if self.active(index, utc, tick_us) {
                Ok(())
            } else {
                Err(WakeError::Deadline)
            };
        }

        // At most five UTC minute boundaries can occur before expiry.
        let next_minute = utc.saturating_add(60 - utc.rem_euclid(60));
        let boundaries = (0..5).map(|offset| next_minute.saturating_add(offset * 60));
        for time in core::iter::once(utc)
            .chain(boundaries)
            .take_while(|time| *time < until)
        {
            let mut sockets = 0usize;
            let mut raw_ports = 0u8;
            for (slot, profile) in profiles.iter().enumerate() {
                let requested_here = slot == index;
                let was_awake = self.active(slot, utc, tick_us)
                    && self.0[slot].is_some_and(|wake| wake.utc_until > time);
                if !profile.enabled
                    || !(requested_here || was_awake || profile.scheduled(Some(time)))
                {
                    continue;
                }
                sockets += usize::from(profile.socket_cost());
                if profile.protocol == Protocol::Raw {
                    let bit = match profile.port {
                        Port::Rs232 => 1,
                        Port::Rs485 => 2,
                    };
                    if raw_ports & bit != 0 {
                        return Err(WakeError::Busy);
                    }
                    raw_ports |= bit;
                }
            }
            if sockets > usize::from(MAX_DIRECT_SOCKETS) {
                return Err(WakeError::Busy);
            }
        }
        self.0[index] = Some(next);
        Ok(())
    }
}

/// Covers the overlap while profiles from the old schedule or revision close.
#[derive(Default)]
pub struct SocketBudget(AtomicU8);

impl SocketBudget {
    pub const fn new() -> Self {
        Self(AtomicU8::new(0))
    }

    pub fn acquire(&self, profile: &Connection) -> Option<SocketReservation<'_>> {
        let count = profile.socket_cost();
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                let next = used + count;
                (next <= MAX_DIRECT_SOCKETS).then_some(next)
            })
            .ok()?;
        Some(SocketReservation {
            budget: self,
            count,
        })
    }
}

pub struct SocketReservation<'a> {
    budget: &'a SocketBudget,
    count: u8,
}

impl Drop for SocketReservation<'_> {
    fn drop(&mut self) {
        self.budget.0.fetch_sub(self.count, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use serde_json::{from_value, json, to_value};

    fn raw() -> Connection {
        from_value(json!({
            "enabled": true, "port": "rs232", "protocol": "raw",
            "transport": {"mode": "client", "addresses": [
                {"host": "primary.test", "port": 4201}, {"host": "backup.test", "port": 4201}
            ]},
            "utc_hours": [8, 14], "frame": {"idle_ms": 150, "max_bytes": 256},
            "identification_hex": "0002bD00"
        }))
        .unwrap()
    }

    #[test]
    fn client_network_defaults_to_ethernet_and_is_rejected_on_servers() {
        let old = raw();
        let mut payload = to_value(&old).unwrap();
        assert!(payload["transport"].get("network").is_none());
        for network in ["lte", "ethernet_then_lte", "lte_then_ethernet"] {
            payload["transport"]["network"] = json!(network);
            let parsed: Connection = from_value(payload.clone()).unwrap();
            assert!(parsed.valid());
            assert_eq!(to_value(parsed).unwrap(), payload);
        }
        payload["transport"]["network"] = json!("ethernet");
        assert_eq!(from_value::<Connection>(payload.clone()).unwrap(), old);
        payload["transport"] = json!({"mode":"server", "tcp_port":4201,
            "allowed_sources":["192.0.2.1"], "network":"lte"});
        assert!(from_value::<Connection>(payload).is_err());
    }

    #[test]
    fn accepts_directional_formats_only_for_raw_profiles() {
        let mut profile = raw();
        assert_eq!(profile.serial, None);
        let rx = SerialFormat {
            baud_rate: 9_600,
            data_bits: 8,
            parity: Parity::None,
            stop_bits: 1,
        };
        let mut tx = SerialFormat {
            baud_rate: 19_200,
            data_bits: 7,
            parity: Parity::Even,
            stop_bits: 2,
        };
        profile.serial = Some(RawSerial { rx, tx });
        assert!(profile.valid());
        assert_eq!(
            from_value::<Connection>(to_value(&profile).unwrap()).unwrap(),
            profile
        );

        tx.baud_rate = 299;
        profile.serial = Some(RawSerial { rx, tx });
        assert!(!profile.valid());

        profile.port = Port::Rs485;
        profile.protocol = Protocol::ModbusTcp;
        profile.frame = None;
        profile.identification_hex = None;
        profile.serial = Some(RawSerial { rx, tx: rx });
        assert!(!profile.valid());
        profile.serial = None;
        assert!(profile.valid());
    }

    #[test]
    fn client_configuration_is_compatible_with_old_snapshots() {
        let mut config = Config::bench("relay.test", 443);
        let old = to_value(&config).unwrap();
        assert!(old.get("connections").is_none());
        assert!(old["relay"].get("identification_hex").is_none());
        assert_eq!(from_value::<Config>(old).unwrap(), config);

        config.connections.push(raw());
        config.relay.identification_hex = Some("0012".into());
        config.relay.serial_chunk_bytes = Some(256);
        for i in 1..MAX_ADDRESSES + 1 {
            config
                .relay
                .endpoints
                .push(alloc::format!("wss://relay{i}.test/device/v1/connect"));
        }
        assert!(config.valid());
        assert_eq!(
            from_value::<Config>(to_value(&config).unwrap()).unwrap(),
            config
        );
        config
            .relay
            .endpoints
            .push("wss://excess.test/device/v1/connect".into());
        assert!(!config.valid());
    }

    #[test]
    fn respects_clock_schedule() {
        let mut profile = raw();
        assert!(!profile.scheduled(None));
        assert!(!profile.scheduled(Some(7 * 3600 + 3599)));
        assert!(profile.scheduled(Some(24 * 3600 + 8 * 3600)));
        assert!(!profile.scheduled(Some(9 * 3600)));
        profile.utc_hours.clear();
        assert!(profile.scheduled(None));
        profile.enabled = false;
        assert!(!profile.scheduled(None));
    }

    #[test]
    fn validates_raw_frame_options_and_preserves_legacy_json() {
        let mut profile = raw();
        assert_eq!(
            to_value(&profile.frame).unwrap(),
            json!({"idle_ms": 150, "max_bytes": 256})
        );
        assert_eq!(decode_hex("0002bD00").unwrap(), [0, 2, 0xbd, 0]);
        assert_eq!(decode_hex("01x"), None);

        let mut frame = RawFrame {
            max_wait_ms: Some(60_000),
            delimiter_hex: Some("0d0A".into()),
            ..RawFrame::default()
        };
        profile.frame = Some(frame.clone());
        assert!(profile.valid());
        assert_eq!(
            from_value::<Connection>(to_value(&profile).unwrap()).unwrap(),
            profile
        );

        for hex in ["", "f", "fg", "00112233445566778899aabbccddeeff00"] {
            frame.delimiter_hex = Some(hex.into());
            profile.frame = Some(frame.clone());
            assert!(!profile.valid(), "{hex}");
        }
        frame.delimiter_hex = Some("0d0a".into());
        frame.max_bytes = 1;
        profile.frame = Some(frame.clone());
        assert!(!profile.valid());
        frame.max_bytes = 2;
        for ms in [0, 60_001] {
            frame.max_wait_ms = Some(ms);
            profile.frame = Some(frame.clone());
            assert!(!profile.valid(), "{ms}");
        }
    }

    #[test]
    fn checks_that_acknowledgement_has_a_preamble_and_bounded_bytes_and_time() {
        let mut profile = raw();
        assert!(to_value(&profile)
            .unwrap()
            .get("identification_ack")
            .is_none());
        let mut ack = IdentificationAck {
            expected_hex: "00aF".into(),
            timeout_ms: 5000,
        };
        profile.identification_ack = Some(ack.clone());
        assert!(profile.valid());
        assert_eq!(
            from_value::<Connection>(to_value(&profile).unwrap()).unwrap(),
            profile
        );
        profile.identification_hex = None;
        assert!(!profile.valid());
        profile.identification_hex = Some("00".repeat(36));
        profile.protocol = Protocol::RawMonitor;
        profile.frame = None;
        assert!(profile.valid());
        for hex in [
            "".into(),
            "a".into(),
            "xx".into(),
            "00".repeat(MAX_IDENTIFICATION_ACK_BYTES + 1),
        ] {
            ack.expected_hex = hex;
            profile.identification_ack = Some(ack.clone());
            assert!(!profile.valid());
        }
        ack.expected_hex = "ab".repeat(MAX_IDENTIFICATION_ACK_BYTES);
        for timeout in [49, 5001] {
            ack.timeout_ms = timeout;
            profile.identification_ack = Some(ack.clone());
            assert!(!profile.valid());
        }
        ack.timeout_ms = 50;
        profile.identification_ack = Some(ack);
        assert!(profile.valid());
        profile.protocol = Protocol::ModbusTcp;
        profile.port = Port::Rs485;
        profile.identification_hex = None;
        assert!(!profile.valid());
    }

    #[test]
    fn reads_old_preamble_and_writes_hex_for_both_firmware_versions() {
        let mut original = to_value(raw()).unwrap();
        original
            .as_object_mut()
            .unwrap()
            .remove("identification_hex");
        original[PREVIOUS_SERIAL_HEX_KEY] = json!({
            "serial_number": 0x12345678,
            "custom_id_hex": "000000000000000000000000000000AB",
        });
        let mut profile: Connection = from_value(original.clone()).unwrap();
        let preamble = profile.preamble().unwrap();
        assert_eq!(preamble.len(), 36);
        assert_eq!(preamble[..4], [0x78, 0x56, 0x34, 0x12]);
        assert_eq!(preamble[4..19], [0; 15]);
        assert_eq!(preamble[19], 0xab);
        assert_eq!(preamble[20..], [0; 16]);
        assert!(profile.valid());
        let saved = to_value(&profile).unwrap();
        assert_eq!(
            saved["identification_hex"],
            alloc::format!("78563412{}ab{}", "0".repeat(30), "0".repeat(32))
        );
        assert!(saved.get(PREVIOUS_SERIAL_HEX_KEY).is_none());
        assert_eq!(from_value::<Connection>(saved).unwrap(), profile);
        original["identification_hex"] = json!("abcd");
        assert!(from_value::<Connection>(original.clone()).is_err());
        original
            .as_object_mut()
            .unwrap()
            .remove("identification_hex");
        original[PREVIOUS_SERIAL_HEX_KEY]["serial_number"] = json!(0);
        assert!(from_value::<Connection>(original).is_err());
        profile.identification_hex = Some("ab".repeat(MAX_PREAMBLE_BYTES));
        assert!(profile.valid());
        profile.identification_hex.as_mut().unwrap().push_str("cd");
        assert!(!profile.valid());
    }

    #[test]
    fn rejects_profile_conflicts_and_unsafe_or_inconsistent_settings() {
        let mut config = Config::bench("relay.test", 443);
        let modbus: Connection = from_value(json!({
            "enabled": true, "port": "rs485", "protocol": "modbus_tcp",
            "transport": {"mode": "server", "tcp_port": 4502, "allowed_sources": ["192.0.2.9"]}
        }))
        .unwrap();
        let mut competing = raw();
        competing.utc_hours = alloc::vec![20];
        config.connections = alloc::vec![raw(), modbus, competing];
        assert!(config.valid());
        config.connections[2].utc_hours.push(8);
        assert!(!config.valid());
        config.connections[2].enabled = false;
        assert!(config.valid());
        config.connections[1].identification_hex = Some("01".into());
        assert!(!config.valid());
        config.connections[1].identification_hex = None;
        config.connections[1].transport = Transport::Server {
            tcp_port: 443,
            allowed_sources: alloc::vec![Ipv4Addr::new(192, 0, 2, 9)],
        };
        assert!(!config.valid());
        config.connections[0].frame.as_mut().unwrap().max_bytes = 1025;
        assert!(!config.connections[0].valid());
    }

    #[test]
    fn eight_profiles_share_an_hourly_socket_budget() {
        let mut config = Config::bench("relay.test", 443);
        let mut profile = raw();
        profile.port = Port::Rs485;
        profile.protocol = Protocol::ModbusTcp;
        profile.frame = None;
        profile.identification_hex = None;
        profile.utc_hours = alloc::vec![8];
        config.connections = (0..MAX_CONNECTIONS)
            .map(|index| {
                let mut profile = profile.clone();
                profile.transport = Transport::Client {
                    network: ClientNetwork::Ethernet,
                    addresses: (0..MAX_ADDRESSES)
                        .map(|backup| Address {
                            host: alloc::format!("meter-{index}-replica-{backup}.bench.example"),
                            port: 4201,
                        })
                        .collect(),
                };
                profile
            })
            .collect();
        assert!(config.valid());
        assert!(serde_json::to_vec(&config).unwrap().len() <= crate::config::MAX_CONFIG_JSON_BYTES);
        let mut snapshot = crate::config::Snapshot::new(config.clone());
        let mut candidate = config.clone();
        candidate.sht30_interval_seconds = Some(42);
        snapshot.start(0, "first", candidate.clone()).unwrap();
        snapshot.finish("first", "cancelled").unwrap();
        candidate.sht30_interval_seconds = Some(43);
        snapshot.start(0, "second", candidate.clone()).unwrap();
        let persisted = serde_json::to_vec(&snapshot).unwrap();
        assert!(persisted.len() <= crate::config::MAX_CONFIG_SNAPSHOT_BYTES);
        let mut loaded: crate::config::Snapshot = serde_json::from_slice(&persisted).unwrap();
        assert_eq!(loaded.effective(), &candidate);
        loaded.recover();
        assert_eq!(loaded.effective(), &config);

        config.connections[0].transport = Transport::Server {
            tcp_port: 4502,
            allowed_sources: alloc::vec![Ipv4Addr::new(192, 0, 2, 9)],
        };
        assert!(!config.valid());
        config.connections[7].utc_hours = alloc::vec![9];
        assert!(config.valid());
        config.connections[0].enabled = false;
        config.connections[7].utc_hours = alloc::vec![8];
        assert!(config.valid());
        config.connections.push(profile);
        assert!(!config.valid());
    }

    #[test]
    fn wake_is_bounded_and_respects_the_next_scheduled_uart_owner() {
        let mut on_demand = raw();
        on_demand.utc_hours = alloc::vec![10];
        let mut scheduled = raw();
        scheduled.utc_hours = alloc::vec![8];
        let profiles = [on_demand, scheduled];
        let utc = 8 * 3600 - 60;
        let mut wakes = Wakes::new();
        assert_eq!(
            wakes.accept(&profiles, 0, utc, 0, utc + 61),
            Err(WakeError::Busy)
        );
        assert_eq!(wakes.accept(&profiles, 0, utc, 0, utc + 60), Ok(()));
        assert!(wakes.active(0, utc + 1, 59_000_000));
        assert_eq!(
            wakes.accept(&profiles, 0, utc + 1, 59_000_000, utc + 60),
            Ok(())
        );
        assert!(!wakes.active(0, utc + 1, 60_000_000));
        assert_eq!(
            wakes.accept(&profiles, 0, utc + 1, 60_000_000, utc + 60),
            Err(WakeError::Deadline),
        );
        assert!(!wakes.active(0, utc + 60, 1_000_000));
        assert_eq!(
            wakes.accept(&profiles, 1, utc, 0, utc + 40),
            Err(WakeError::Busy)
        );
        assert_eq!(
            wakes.accept(&profiles, 0, utc, 0, utc + 301),
            Err(WakeError::Deadline)
        );
        assert_eq!(
            wakes.accept(&profiles, 4, utc, 0, utc + 1),
            Err(WakeError::Unavailable)
        );
    }

    fn window(start_minute: u16, end_minute: u16) -> UtcWindow {
        UtcWindow {
            start_minute,
            end_minute,
        }
    }

    #[test]
    fn minute_windows_round_trip_and_use_half_open_boundaries_even_at_midnight() {
        let mut profile = raw();
        profile.utc_hours.clear();
        profile.utc_windows =
            alloc::vec![window(8 * 60 + 15, 8 * 60 + 45), window(23 * 60 + 30, 60)];
        assert!(profile.valid());
        assert_eq!(
            from_value::<Connection>(to_value(&profile).unwrap()).unwrap(),
            profile
        );
        assert!(!profile.scheduled(None));
        for (second, active) in [
            (-1, true),
            (0, true),
            (3599, true),
            (3600, false),
            (8 * 3600 + 899, false),
            (8 * 3600 + 900, true),
            (8 * 3600 + 2699, true),
            (8 * 3600 + 2700, false),
        ] {
            assert_eq!(profile.scheduled(Some(second)), active);
        }
        profile.utc_windows.push(window(30, 90));
        assert!(!profile.valid());
        profile.utc_windows = alloc::vec![window(15, 15)];
        assert!(!profile.valid());
        profile.utc_windows = alloc::vec![window(1439, 1440)];
        assert!(profile.valid());
        profile.utc_hours.push(8);
        assert!(!profile.valid());
    }

    #[test]
    fn minute_windows_share_uart_and_socket_budget_with_legacy_hours() {
        let legacy = raw();
        let mut narrow = legacy.clone();
        narrow.utc_hours.clear();
        narrow.utc_windows = alloc::vec![window(9 * 60, 9 * 60 + 1)];
        assert!(!narrow.conflicts_with(&legacy));
        narrow.utc_windows[0].start_minute -= 1;
        assert!(narrow.conflicts_with(&legacy));

        narrow.protocol = Protocol::RawMonitor;
        narrow.frame = None;
        let mut profiles = alloc::vec![legacy; 7];
        narrow.transport = Transport::Server {
            tcp_port: 4502,
            allowed_sources: alloc::vec![Ipv4Addr::new(192, 0, 2, 9)],
        };
        profiles.push(narrow.clone());
        assert!(!fits_socket_budget(&profiles));
        profiles[7].utc_windows = alloc::vec![window(23 * 60 + 55, 5)];
        assert!(fits_socket_budget(&profiles));
        for profile in &mut profiles[..7] {
            profile.utc_hours.push(0);
        }
        assert!(!fits_socket_budget(&profiles));
    }

    #[test]
    fn wake_checks_each_minute_and_ends_before_an_adjacent_scheduled_owner() {
        let mut scheduled = raw();
        scheduled.utc_hours.clear();
        scheduled.utc_windows = alloc::vec![window(8 * 60 + 18, 8 * 60 + 19)];
        let profiles = [raw(), scheduled];
        let utc = 8 * 3600 + 15 * 60 + 59;
        let boundary = 8 * 3600 + 18 * 60;
        let mut wakes = Wakes::new();
        assert_eq!(
            wakes.accept(&profiles, 0, utc, 0, boundary + 1),
            Err(WakeError::Busy)
        );
        assert_eq!(wakes.accept(&profiles, 0, utc, 0, boundary), Ok(()));
    }

    #[test]
    fn waking_a_tcp_server_accounts_for_two_sockets() {
        let mut client = raw();
        client.port = Port::Rs485;
        client.protocol = Protocol::ModbusTcp;
        client.utc_hours.clear();
        client.frame = None;
        client.identification_hex = None;
        let mut profiles = alloc::vec![client.clone(); 7];
        client.utc_hours = alloc::vec![8];
        client.transport = Transport::Server {
            tcp_port: 4502,
            allowed_sources: alloc::vec![Ipv4Addr::new(192, 0, 2, 9)],
        };
        profiles.push(client);
        let mut wakes = Wakes::new();
        assert_eq!(wakes.accept(&profiles, 7, 0, 0, 120), Err(WakeError::Busy));
        profiles[0].enabled = false;
        assert_eq!(wakes.accept(&profiles, 7, 0, 0, 120), Ok(()));
        assert_eq!(
            wakes.accept(&profiles, 0, 0, 0, 120),
            Err(WakeError::Unavailable)
        );
    }

    #[test]
    fn mirrors_share_a_source_uart_without_reserving_write_access() {
        let mut source = raw();
        let mut mirror = source.clone();
        mirror.protocol = Protocol::RawMonitor;
        mirror.frame = None;
        mirror.utc_hours.clear();
        let mut config = Config::bench("relay.test", 443);
        config.connections = alloc::vec![mirror.clone()];
        assert!(!config.valid());
        config.connections.push(source.clone());
        assert!(config.valid());
        let mut wakes = Wakes::new();
        assert_eq!(wakes.accept(&config.connections, 1, 0, 0, 120), Ok(()));

        source.enabled = false;
        config.connections[1] = source;
        assert!(!config.valid());
        config.connections[1].enabled = true;
        mirror.frame = Some(RawFrame::default());
        config.connections[0] = mirror;
        assert!(!config.valid());
    }

    #[test]
    fn reservations_protect_management_during_a_profile_change() {
        let client = raw();
        let mut server = client.clone();
        server.transport = Transport::Server {
            tcp_port: 4502,
            allowed_sources: alloc::vec![Ipv4Addr::new(192, 0, 2, 9)],
        };
        let sockets = SocketBudget::new();
        let first = sockets.acquire(&server).unwrap();
        let _others = [
            sockets.acquire(&server).unwrap(),
            sockets.acquire(&client).unwrap(),
            sockets.acquire(&client).unwrap(),
            sockets.acquire(&client).unwrap(),
            sockets.acquire(&client).unwrap(),
        ];
        assert!(sockets.acquire(&client).is_none());
        drop(first);
        let _replacement = sockets.acquire(&server).unwrap();
        assert!(sockets.acquire(&client).is_none());
    }
}
