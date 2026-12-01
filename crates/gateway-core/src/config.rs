//! Confirmed and candidate configurations share one atomic storage record.
use crate::connection::{
    fits_socket_budget, valid_hex, valid_host, valid_line, Connection, Protocol, MAX_CONNECTIONS,
};
use alloc::{format, string::String, vec::Vec};
use core::net::Ipv4Addr;
use gateway_protocol::wss::{Port, MAX_CHUNK_BYTES};
use serde::{Deserialize, Serialize};

pub const MAX_RELAY_ENDPOINTS: usize = 9;
pub const MAX_CONFIG_JSON_BYTES: usize = 8 * 1024;
// A snapshot may contain the confirmed configuration, a trial and the previous outcome.
pub const MAX_CONFIG_SNAPSHOT_BYTES: usize = 3 * MAX_CONFIG_JSON_BYTES + 512;
pub const DEFAULT_SHT30_INTERVAL_SECONDS: u16 = 10;
pub const MAX_SHT30_INTERVAL_SECONDS: u16 = 3600;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: u8,
    pub network: Network,
    pub relay: Relay,
    pub ports: Ports,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connections: Vec<Connection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sht30_interval_seconds: Option<u16>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub ethernet: Ethernet,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
pub enum Ethernet {
    Dhcp,
    Static {
        address: Ipv4Addr,
        prefix_length: u8,
        gateway: Option<Ipv4Addr>,
        #[serde(default)]
        dns: Vec<Ipv4Addr>,
    },
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    pub policy: String,
    pub endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identification_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_chunk_bytes: Option<u16>,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ports {
    pub rs232: Serial,
    pub rs485: Serial,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteRange {
    pub unit_id: u8,
    pub first_address: u16,
    pub last_address: u16,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Serial {
    pub mode: String,
    pub baud_rate: u32,
    pub data_bits: u8,
    pub parity: String,
    pub stop_bits: u8,
    #[serde(default = "default_units")]
    pub allowed_unit_ids: Vec<u8>,
    #[serde(default)]
    pub allowed_write_functions: Vec<u8>,
    #[serde(default)]
    pub write_ranges: Vec<WriteRange>,
}
fn default_units() -> Vec<u8> {
    alloc::vec![1]
}
impl Serial {
    pub(crate) fn valid_permissions(&self) -> bool {
        self.allowed_unit_ids.len() <= 247
            && self
                .allowed_unit_ids
                .iter()
                .enumerate()
                .all(|(i, u)| (1..=247).contains(u) && !self.allowed_unit_ids[..i].contains(u))
            && self.allowed_write_functions.len() <= 4
            && self
                .allowed_write_functions
                .iter()
                .enumerate()
                .all(|(i, f)| {
                    matches!(f, 5 | 6 | 15 | 16) && !self.allowed_write_functions[..i].contains(f)
                })
            && self.write_ranges.len() <= 16
            && self.write_ranges.iter().all(|r| {
                self.allowed_unit_ids.contains(&r.unit_id) && r.first_address <= r.last_address
            })
    }
}
impl Relay {
    pub fn requires_vpn(&self) -> bool {
        self.policy == "vpn_required"
    }

    pub fn matches_factory_route(&self, provisioned_ipv4: Option<&str>) -> bool {
        match provisioned_ipv4 {
            None => !self.requires_vpn(),
            Some(addresses) => {
                self.requires_vpn()
                    && self.endpoints.iter().all(|uri| {
                        endpoint(uri).is_some_and(|(host, _)| {
                            host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_private())
                                && addresses.split(',').any(|allowed| host == allowed)
                        })
                    })
            }
        }
    }
}

pub fn endpoint(uri: &str) -> Option<(&str, u16)> {
    let authority = uri
        .strip_prefix("wss://")?
        .strip_suffix("/device/v1/connect")?;
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (authority, 443),
    };
    (port > 0 && valid_host(host)).then_some((host, port))
}
impl Config {
    pub fn bench(host: &str, port: u16) -> Self {
        let rs232 = Serial {
            mode: "raw".into(),
            baud_rate: 9600,
            data_bits: 8,
            parity: "none".into(),
            stop_bits: 1,
            allowed_unit_ids: default_units(),
            allowed_write_functions: Vec::new(),
            write_ranges: Vec::new(),
        };
        Self {
            schema_version: 1,
            network: Network {
                ethernet: Ethernet::Dhcp,
            },
            relay: Relay {
                policy: "mtls".into(),
                endpoints: alloc::vec![format!("wss://{host}:{port}/device/v1/connect")],
                identification_hex: None,
                serial_chunk_bytes: None,
            },
            ports: Ports {
                rs485: Serial {
                    mode: "modbus_gateway".into(),
                    ..rs232.clone()
                },
                rs232,
            },
            connections: Vec::new(),
            sht30_interval_seconds: None,
        }
    }
    pub fn valid(&self) -> bool {
        if self.schema_version != 1
            || !matches!(self.relay.policy.as_str(), "mtls" | "vpn_required")
            || !(1..=MAX_RELAY_ENDPOINTS).contains(&self.relay.endpoints.len())
            || self.relay.endpoints.iter().enumerate().any(|(i, entry)| {
                !endpoint(entry).is_some_and(|(host, _)| {
                    !self.relay.requires_vpn()
                        || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_private())
                }) || self.relay.endpoints[..i].contains(entry)
            })
            || self
                .relay
                .identification_hex
                .as_deref()
                .is_some_and(|id| !valid_hex(id, 64))
            || self
                .relay
                .serial_chunk_bytes
                .is_some_and(|size| !(256..=MAX_CHUNK_BYTES).contains(&(size as usize)))
            || self
                .sht30_interval_seconds
                .is_some_and(|interval| interval > MAX_SHT30_INTERVAL_SECONDS)
            || self.connections.len() > MAX_CONNECTIONS
            || self.connections.iter().enumerate().any(|(i, profile)| {
                !profile.valid()
                    || (profile.enabled && !self.connection_port_valid(profile))
                    || self.connections[..i]
                        .iter()
                        .any(|other| profile.conflicts_with(other))
            })
            || !fits_socket_budget(&self.connections)
        {
            return false;
        }
        if let Ethernet::Static {
            address,
            prefix_length,
            gateway,
            dns,
        } = &self.network.ethernet
        {
            let unicast = |ip: &Ipv4Addr| {
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_broadcast()
                    && !ip.is_loopback()
            };
            if !unicast(address)
                || !(1..=32).contains(prefix_length)
                || dns.len() > 2
                || !dns.iter().all(unicast)
            {
                return false;
            }
            let mask = u32::MAX << (32 - *prefix_length);
            if gateway
                .is_some_and(|g| !unicast(&g) || u32::from(g) & mask != u32::from(*address) & mask)
            {
                return false;
            }
        }
        let uart = |p: &Serial| {
            valid_line(p.baud_rate, p.data_bits, p.stop_bits)
                && matches!(p.parity.as_str(), "none" | "odd" | "even")
        };
        matches!(self.ports.rs232.mode.as_str(), "raw" | "disabled")
            && matches!(
                self.ports.rs485.mode.as_str(),
                "modbus_gateway" | "raw" | "disabled"
            )
            && self.ports.rs232.valid_permissions()
            && self.ports.rs485.valid_permissions()
            && uart(&self.ports.rs232)
            && uart(&self.ports.rs485)
            && (self.ports.rs485.mode != "modbus_gateway" || self.ports.rs485.data_bits == 8)
    }

    fn connection_port_valid(&self, connection: &Connection) -> bool {
        let port = match connection.port {
            Port::Rs232 => &self.ports.rs232,
            Port::Rs485 => &self.ports.rs485,
        };
        match connection.protocol {
            Protocol::Raw => port.mode == "raw",
            Protocol::RawMonitor => {
                port.mode == "raw"
                    && self.connections.iter().any(|source| {
                        source.enabled
                            && source.port == connection.port
                            && source.protocol == Protocol::Raw
                    })
            }
            Protocol::ModbusTcp => port.mode == "modbus_gateway",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Trial {
    pub id: String,
    pub base: u32,
    pub config: Config,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub revision: u32,
    pub active: Config,
    pub pending: Option<Trial>,
    pub last: Option<Outcome>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Outcome {
    pub id: String,
    pub state: String,
    pub base: u32,
    pub config: Config,
}
impl Snapshot {
    pub fn new(config: Config) -> Self {
        Self {
            revision: 0,
            active: config,
            pending: None,
            last: None,
        }
    }
    pub fn effective(&self) -> &Config {
        self.pending
            .as_ref()
            .map(|p| &p.config)
            .unwrap_or(&self.active)
    }
    pub fn start(&mut self, base: u32, id: &str, config: Config) -> Result<&str, &'static str> {
        if let Some(p) = &self.pending {
            return if p.id == id && p.base == base && p.config == config {
                Ok("awaiting_confirmation")
            } else if p.id == id {
                Err("conflict")
            } else {
                Err("busy")
            };
        }
        if let Some(o) = &self.last {
            if o.id == id {
                return if o.config == config && o.base == base {
                    Ok(&o.state)
                } else {
                    Err("conflict")
                };
            }
        }
        if base != self.revision {
            return Err("stale_revision");
        }
        if !config.valid() || self.revision == u32::MAX {
            return Err("invalid_config");
        }
        self.pending = Some(Trial {
            id: id.into(),
            base,
            config,
        });
        Ok("awaiting_confirmation")
    }
    pub fn trial_revision(&self, id: &str) -> Option<u32> {
        self.pending
            .as_ref()
            .filter(|trial| trial.id == id)
            .map(|trial| trial.base)
            .or_else(|| {
                self.last
                    .as_ref()
                    .filter(|outcome| outcome.id == id)
                    .map(|outcome| outcome.base)
            })
            .and_then(|base| base.checked_add(1))
    }
    pub fn finish(&mut self, id: &str, state: &str) -> Result<(), &'static str> {
        if !matches!(state, "succeeded" | "cancelled" | "rolled_back") {
            return Err("invalid_state");
        }
        if let Some(o) = &self.last {
            if o.id == id && o.state == state {
                return Ok(());
            }
        }
        if self.pending.as_ref().is_none_or(|p| p.id != id) {
            return Err("no_such_trial");
        }
        let p = self.pending.take().unwrap();
        if state == "succeeded" {
            self.active = p.config.clone();
            self.revision += 1;
        }
        self.last = Some(Outcome {
            id: p.id,
            state: state.into(),
            base: p.base,
            config: p.config,
        });
        Ok(())
    }
    pub fn recover(&mut self) {
        if let Some(p) = self.pending.as_ref() {
            let id = p.id.clone();
            let _ = self.finish(&id, "rolled_back");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sht30_interval_accepts_disable_and_rejects_excessive_periods() {
        let mut config = Config::bench("relay.test", 8443);
        assert_eq!(config.sht30_interval_seconds, None);
        assert!(serde_json::to_value(&config)
            .unwrap()
            .get("sht30_interval_seconds")
            .is_none());
        for interval in [0, 1, MAX_SHT30_INTERVAL_SECONDS] {
            config.sht30_interval_seconds = Some(interval);
            assert!(config.valid());
        }
        config.sht30_interval_seconds = Some(MAX_SHT30_INTERVAL_SECONDS + 1);
        assert!(!config.valid());
    }

    #[test]
    fn trial_revision_is_stable_after_cancellation() {
        let config = Config::bench("relay.test", 8443);
        let mut snapshot = Snapshot::new(config.clone());
        snapshot.start(0, "trial", config).unwrap();
        assert_eq!(snapshot.trial_revision("trial"), Some(1));
        snapshot.finish("trial", "cancelled").unwrap();
        assert_eq!(snapshot.revision, 0);
        assert_eq!(snapshot.trial_revision("trial"), Some(1));
        assert_eq!(snapshot.trial_revision("unknown"), None);
    }

    #[test]
    fn power_loss_and_replay() {
        let config = Config::bench("relay.test", 443);
        let mut candidate = config.clone();
        candidate.ports.rs232.baud_rate = 19200;
        let mut s = Snapshot::new(config.clone());
        s.start(0, "job", candidate.clone()).unwrap();
        assert_eq!(s.start(0, "job", config.clone()), Err("conflict"));
        assert_eq!(
            s.start(0, "job", candidate.clone()),
            Ok("awaiting_confirmation")
        );
        let mut recovered: Snapshot =
            serde_json::from_slice(&serde_json::to_vec(&s).unwrap()).unwrap();
        recovered.recover();
        assert_eq!(recovered.active, config);
        assert_eq!(
            recovered.start(0, "job", candidate.clone()),
            Ok("rolled_back")
        );
        s.finish("job", "succeeded").unwrap();
        s.finish("job", "succeeded").unwrap();
        assert_eq!(s.revision, 1);
        assert_eq!(s.active, candidate);
    }
    #[test]
    fn vpn_routes_are_private_and_cannot_be_downgraded_or_replaced() {
        let mut config = Config::bench("10.21.0.2", 8443);
        let routes = Some("10.21.0.2,10.21.0.3");
        assert!(config.relay.matches_factory_route(None));
        assert!(!config.relay.matches_factory_route(routes));

        config.relay.policy = "vpn_required".into();
        config
            .relay
            .endpoints
            .push("wss://10.21.0.3/device/v1/connect".into());
        assert!(config.valid());
        assert!(config.relay.matches_factory_route(routes));
        assert!(!config.relay.matches_factory_route(None));

        config.relay.endpoints[1] = "wss://10.21.0.30/device/v1/connect".into();
        assert!(config.valid());
        assert!(!config.relay.matches_factory_route(routes));
        for address in ["relay.example", "127.0.0.1", "100.64.0.5", "1.1.1.1"] {
            config.relay.endpoints[1] = format!("wss://{address}/device/v1/connect");
            assert!(!config.valid());
            assert!(!config.relay.matches_factory_route(routes));
        }
    }

    #[test]
    fn validate_before_apply() {
        assert!(endpoint("ws://insecure.test/device/v1/connect").is_none());
        assert!(endpoint("wss://user@relay:443/device/v1/connect").is_none());
        let mut c = Config::bench("relay.test", 443);
        assert!(c.valid());
        c.ports.rs485.data_bits = 7;
        assert!(!c.valid());
    }
}
