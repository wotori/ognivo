//! Confirmed and candidate configurations share one atomic storage record.
use alloc::{format, string::String, vec::Vec};
use core::net::Ipv4Addr;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: u8,
    pub network: Network,
    pub relay: Relay,
    pub ports: Ports,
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
pub fn endpoint(uri: &str) -> Option<(&str, u16)> {
    let authority = uri
        .strip_prefix("wss://")?
        .strip_suffix("/device/v1/connect")?;
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (authority, 443),
    };
    let name = host.len() <= 127
        && host.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    (port > 0 && name).then_some((host, port))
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
            },
            ports: Ports {
                rs485: Serial {
                    mode: "modbus_gateway".into(),
                    ..rs232.clone()
                },
                rs232,
            },
        }
    }
    pub fn valid(&self) -> bool {
        if self.schema_version != 1
            || !matches!(self.relay.policy.as_str(), "mtls" | "vpn_required")
            || !(1..=2).contains(&self.relay.endpoints.len())
            || self.relay.endpoints.iter().any(|e| endpoint(e).is_none())
            || self.relay.endpoints.len() == 2 && self.relay.endpoints[0] == self.relay.endpoints[1]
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
            (300..=115200).contains(&p.baud_rate)
                && matches!(p.data_bits, 7 | 8)
                && matches!(p.parity.as_str(), "none" | "odd" | "even")
                && matches!(p.stop_bits, 1 | 2)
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
            && (self.ports.rs485.mode == "disabled" || self.ports.rs485.data_bits == 8)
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
    fn validate_before_apply() {
        assert!(endpoint("ws://insecure.test/device/v1/connect").is_none());
        assert!(endpoint("wss://user@relay:443/device/v1/connect").is_none());
        let mut c = Config::bench("relay.test", 443);
        assert!(c.valid());
        c.ports.rs485.data_bits = 7;
        assert!(!c.valid());
    }
}
