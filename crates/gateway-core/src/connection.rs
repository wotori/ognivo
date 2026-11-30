//! Network mapping for a physical serial interface.
use alloc::{string::String, vec::Vec};
use core::net::Ipv4Addr;
use gateway_protocol::wss::Port;
use serde::{Deserialize, Serialize};

pub const MAX_CONNECTIONS: usize = 3;
pub const MAX_ADDRESSES: usize = 8;
pub const MAX_RAW_FRAME: usize = 1024;
pub const MAX_PREAMBLE_BYTES: usize = 192;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    pub enabled: bool,
    pub port: Port,
    pub protocol: Protocol,
    pub transport: Transport,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub utc_hours: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<RawFrame>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identification_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eldis_serial_hex: Option<EldisSerialHex>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Raw,
    ModbusTcp,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Transport {
    Client {
        addresses: Vec<Address>,
    },
    Server {
        tcp_port: u16,
        allowed_sources: Vec<Ipv4Addr>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Address {
    pub host: String,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawFrame {
    pub idle_ms: u16,
    pub max_bytes: u16,
}

/// Legacy "Serial number + HEX" profile accepted by the METEOR reader.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EldisSerialHex {
    pub serial_number: u32,
    pub custom_id_hex: String,
}

impl EldisSerialHex {
    pub fn encode(&self) -> Option<[u8; 36]> {
        if self.serial_number == 0 || self.custom_id_hex.len() != 32 {
            return None;
        }
        let custom_id = decode_hex(&self.custom_id_hex)?;
        let mut bytes = [0; 36];
        bytes[..4].copy_from_slice(&self.serial_number.to_le_bytes());
        bytes[4..20].copy_from_slice(&custom_id);
        Some(bytes)
    }
}

impl RawFrame {
    /// A packet is complete at the configured size or after a quiet line.
    pub fn ready(self, buffered: usize, idle_us: i64) -> bool {
        buffered > 0
            && (buffered >= self.max_bytes as usize || idle_us >= i64::from(self.idle_ms) * 1000)
    }
}

impl Default for RawFrame {
    fn default() -> Self {
        Self {
            idle_ms: 150,
            max_bytes: 256,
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
    pub fn preamble(&self) -> Option<Vec<u8>> {
        if let Some(id) = &self.eldis_serial_hex {
            return id.encode().map(|bytes| bytes.to_vec());
        }
        self.identification_hex.as_deref().and_then(decode_hex)
    }

    pub fn scheduled(&self, unix_seconds: Option<i64>) -> bool {
        self.enabled
            && (self.utc_hours.is_empty()
                || unix_seconds.is_some_and(|time| {
                    self.utc_hours
                        .contains(&(time.div_euclid(3600).rem_euclid(24) as u8))
                }))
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
            && (self.utc_hours.is_empty()
                || other.utc_hours.is_empty()
                || self
                    .utc_hours
                    .iter()
                    .any(|hour| other.utc_hours.contains(hour)))
    }

    pub fn valid(&self) -> bool {
        if self.utc_hours.len() > 24
            || !self
                .utc_hours
                .iter()
                .enumerate()
                .all(|(i, h)| *h < 24 && !self.utc_hours[..i].contains(h))
        {
            return false;
        }
        if self.protocol == Protocol::ModbusTcp {
            if self.port != Port::Rs485
                || self.frame.is_some()
                || self.identification_hex.is_some()
                || self.eldis_serial_hex.is_some()
            {
                return false;
            }
        } else if self.frame.is_some_and(|f| {
            f.idle_ms > 1000 || !(1..=MAX_RAW_FRAME).contains(&(f.max_bytes as usize))
        }) || self
            .identification_hex
            .as_deref()
            .is_some_and(|id| !valid_hex(id, MAX_PREAMBLE_BYTES))
            || self
                .eldis_serial_hex
                .as_ref()
                .is_some_and(|id| self.identification_hex.is_some() || id.encode().is_none())
        {
            return false;
        }
        match &self.transport {
            Transport::Client { addresses } => {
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
    fn respects_clock_schedule_and_raw_frame_boundaries() {
        let mut profile = raw();
        assert!(!profile.scheduled(None));
        assert!(!profile.scheduled(Some(7 * 3600 + 3599)));
        assert!(profile.scheduled(Some(24 * 3600 + 8 * 3600)));
        assert!(!profile.scheduled(Some(9 * 3600)));
        profile.utc_hours.clear();
        assert!(profile.scheduled(None));
        profile.enabled = false;
        assert!(!profile.scheduled(None));

        let frame = profile.frame.unwrap();
        assert!(!frame.ready(0, 151_000));
        assert!(!frame.ready(255, 149_999));
        assert!(frame.ready(1, 150_000));
        assert!(frame.ready(256, 0));
        assert_eq!(decode_hex("0002bD00").unwrap(), [0, 2, 0xbd, 0]);
        assert_eq!(decode_hex("01x"), None);
    }

    #[test]
    fn builds_the_eldis_serial_hex_frame_with_exact_lengths() {
        let mut profile = raw();
        profile.identification_hex = None;
        profile.eldis_serial_hex = Some(EldisSerialHex {
            serial_number: 0x12345678,
            custom_id_hex: "00000000000000000000000000000002".into(),
        });
        let preamble = profile.preamble().unwrap();
        assert_eq!(preamble.len(), 36);
        assert_eq!(preamble[..4], [0x78, 0x56, 0x34, 0x12]);
        assert_eq!(preamble[4..19], [0; 15]);
        assert_eq!(preamble[19], 2);
        assert_eq!(preamble[20..], [0; 16]);
        assert!(profile.valid());
        profile.identification_hex = Some("ab".repeat(MAX_PREAMBLE_BYTES));
        assert!(!profile.valid());
        profile.eldis_serial_hex = None;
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
}
