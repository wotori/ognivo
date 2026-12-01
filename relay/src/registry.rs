use crate::Error;
use ring::digest::{self, SHA256};
use serde::{Deserialize, Deserializer};
use std::{
    collections::HashMap,
    fs::File,
    io::BufReader,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};
use uuid::Uuid;
use x509_parser::prelude::*;

pub type Fingerprint = [u8; 32];

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Ingress {
    Direct,
    RouterVpn,
}

impl Ingress {
    pub fn from_env(value: Option<&str>, listen: &str) -> Result<Self, Error> {
        match value {
            None | Some("0") => Ok(Self::Direct),
            Some("1") => match listen.parse::<SocketAddr>()?.ip() {
                IpAddr::V4(ip) if ip.is_private() => Ok(Self::RouterVpn),
                _ => Err("VPN ingress must bind a dedicated RFC 1918 IPv4 address".into()),
            },
            _ => Err("OGNIVO_VPN_INGRESS must be 0 or 1".into()),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub device_id: Uuid,
    pub serial: String,
    #[serde(default = "bench_org")]
    pub organization: String,
    #[serde(default, deserialize_with = "read_pins")]
    client_certificate_sha256: Option<Vec<Fingerprint>>,
    #[serde(default)]
    vpn_sources: Vec<Ipv4Addr>,
}

fn bench_org() -> String {
    "bench".into()
}

fn read_pins<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Vec<Fingerprint>>, D::Error> {
    use serde::de::Error;

    let values = Vec::<String>::deserialize(input)?;
    if values.len() > 4 {
        return Err(D::Error::custom(
            "at most four client certificate fingerprints",
        ));
    }
    let mut pins = Vec::with_capacity(values.len());
    for value in values {
        if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(D::Error::custom("invalid SHA-256 fingerprint"));
        }
        let mut pin = [0; 32];
        for (index, byte) in pin.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
                .expect("validated ASCII hexadecimal");
        }
        if pins.contains(&pin) {
            return Err(D::Error::custom("duplicate client certificate fingerprint"));
        }
        pins.push(pin);
    }
    Ok(Some(pins))
}

pub struct Registry(HashMap<Uuid, Registration>);

impl Registry {
    pub fn load(path: &str, require_pins: bool) -> Result<Self, Error> {
        Self::parse(BufReader::new(File::open(path)?), require_pins)
    }

    fn parse(reader: impl std::io::Read, require_pins: bool) -> Result<Self, Error> {
        let units: Vec<Registration> = serde_json::from_reader(reader)?;
        let mut entries = HashMap::with_capacity(units.len());
        for unit in units {
            if require_pins && unit.client_certificate_sha256.is_none() {
                return Err("registry requires explicit client certificate fingerprints".into());
            }
            if unit.vpn_sources.len() > 8
                || unit.vpn_sources.iter().enumerate().any(|(index, address)| {
                    !address.is_private() || unit.vpn_sources[..index].contains(address)
                })
            {
                return Err(
                    "VPN sources must be up to eight distinct RFC 1918 IPv4 addresses".into(),
                );
            }
            if unit.vpn_only() && unit.client_certificate_sha256.is_none() {
                return Err("VPN devices require explicit client certificate fingerprints".into());
            }
            if entries.insert(unit.device_id, unit).is_some() {
                return Err("duplicate device".into());
            }
        }
        Ok(Self(entries))
    }

    pub fn entries(&self) -> impl Iterator<Item = &Registration> {
        self.0.values()
    }

    pub fn authorize(&self, id: Uuid, fingerprint: &Fingerprint) -> Result<&str, Error> {
        let unit = self.0.get(&id).ok_or("unknown device")?;
        if unit
            .client_certificate_sha256
            .as_ref()
            .is_some_and(|pins| !pins.contains(fingerprint))
        {
            return Err("client certificate is not registered".into());
        }
        Ok(&unit.serial)
    }

    pub fn authorize_ingress(
        &self,
        id: Uuid,
        fingerprint: &Fingerprint,
        ingress: Ingress,
        peer: IpAddr,
    ) -> Result<&str, Error> {
        let serial = self.authorize(id, fingerprint)?;
        if !self.allows_source(id, ingress, peer) {
            return Err("device is not permitted on this relay ingress".into());
        }
        Ok(serial)
    }

    pub fn allows_source(&self, id: Uuid, ingress: Ingress, peer: IpAddr) -> bool {
        let Some(unit) = self.0.get(&id) else {
            return false;
        };
        match (ingress, peer) {
            (Ingress::Direct, _) => !unit.vpn_only(),
            (Ingress::RouterVpn, IpAddr::V4(address)) => unit.vpn_sources.contains(&address),
            (Ingress::RouterVpn, IpAddr::V6(_)) => false,
        }
    }

    pub fn vpn_only(&self, id: Uuid) -> Option<bool> {
        self.0.get(&id).map(Registration::vpn_only)
    }

    pub fn has_pin(&self, id: Uuid, fingerprint: &Fingerprint) -> bool {
        self.0
            .get(&id)
            .and_then(|unit| unit.client_certificate_sha256.as_ref())
            .is_some_and(|pins| pins.contains(fingerprint))
    }

    #[cfg(unix)]
    pub fn replace_credentials(&mut self, updated: Self) -> Result<(), Error> {
        if self.0.len() != updated.0.len() {
            return Err("inventory changes require a relay restart".into());
        }
        for current in self.entries() {
            let candidate = updated
                .0
                .get(&current.device_id)
                .ok_or("inventory changes require a relay restart")?;
            if candidate.serial != current.serial
                || candidate.organization != current.organization
                || candidate.vpn_only() != current.vpn_only()
            {
                return Err("inventory changes require a relay restart".into());
            }
            if current.client_certificate_sha256.is_some()
                && candidate.client_certificate_sha256.is_none()
            {
                return Err("cannot remove explicit certificate policy on reload".into());
            }
        }
        *self = updated;
        Ok(())
    }
}

impl Registration {
    pub fn vpn_only(&self) -> bool {
        !self.vpn_sources.is_empty()
    }
}

pub fn peer(der: &[u8]) -> Result<(Uuid, Fingerprint), Error> {
    let (_, cert) = X509Certificate::from_der(der)?;
    let san = cert
        .subject_alternative_name()?
        .ok_or("missing device SAN")?;
    let mut ids = san
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => uri.strip_prefix("urn:uuid:"),
            _ => None,
        });
    let id = ids.next().ok_or("missing device UUID")?.parse()?;
    if ids.next().is_some() {
        return Err("ambiguous device identity".into());
    }
    let fingerprint = digest::digest(&SHA256, der).as_ref().try_into()?;
    Ok((id, fingerprint))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn entry(fields: Value) -> Vec<u8> {
        let mut device = json!({"device_id": Uuid::nil(), "serial": "G1-TEST"});
        device
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        serde_json::to_vec(&[device]).unwrap()
    }

    #[test]
    fn vpn_access_depends_on_ingress_address_and_certificate_pin() {
        let raw = entry(json!({
            "vpn_sources": ["10.42.0.11", "192.168.40.15"],
            "client_certificate_sha256": ["00".repeat(32)],
        }));
        let registry = Registry::parse(raw.as_slice(), false).unwrap();
        let device = Uuid::nil();
        let address = "10.42.0.11".parse().unwrap();
        assert!(registry
            .authorize_ingress(device, &[0; 32], Ingress::RouterVpn, address)
            .is_ok());
        assert!(registry
            .authorize_ingress(device, &[0; 32], Ingress::Direct, address)
            .is_err());
        assert!(registry
            .authorize_ingress(device, &[1; 32], Ingress::RouterVpn, address)
            .is_err());
        assert!(registry
            .authorize_ingress(
                device,
                &[0; 32],
                Ingress::RouterVpn,
                "10.42.0.12".parse().unwrap()
            )
            .is_err());
        let bad = entry(json!({"vpn_sources": ["10.42.0.11"]}));
        assert!(Registry::parse(bad.as_slice(), false).is_err());
        let bad = entry(json!({"vpn_sources": ["127.0.0.1"], "client_certificate_sha256": []}));
        assert!(Registry::parse(bad.as_slice(), false).is_err());
        assert!(Ingress::from_env(Some("1"), "0.0.0.0:8443").is_err());
        assert!(Ingress::from_env(Some("1"), "[::]:8443").is_err());
        assert!(Ingress::from_env(Some("1"), "10.42.0.1:8443").is_ok());
    }

    #[test]
    fn explicit_empty_list_revokes_and_null_never_falls_back_to_ca_only() {
        let legacy = entry(json!({}));
        let old = Registry::parse(legacy.as_slice(), false).unwrap();
        assert!(old.authorize(Uuid::nil(), &[0; 32]).is_ok());
        assert!(Registry::parse(legacy.as_slice(), true).is_err());

        let empty = entry(json!({"client_certificate_sha256": []}));
        let denied = Registry::parse(empty.as_slice(), true).unwrap();
        assert!(denied.authorize(Uuid::nil(), &[0; 32]).is_err());
        for invalid in [
            json!(null),
            json!(["invalid"]),
            json!(["ab".repeat(32), "AB".repeat(32)]),
        ] {
            let raw = entry(json!({"client_certificate_sha256": invalid}));
            assert!(Registry::parse(raw.as_slice(), false).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn live_reload_preserves_inventory_and_rejects_a_weaker_policy() {
        let current = entry(json!({"client_certificate_sha256": ["ab".repeat(32)]}));
        let mut registry = Registry::parse(current.as_slice(), false).unwrap();
        for invalid in [
            json!({}),
            json!({"organization": "other", "client_certificate_sha256": []}),
        ] {
            let candidate = entry(invalid);
            let candidate = Registry::parse(candidate.as_slice(), false).unwrap();
            assert!(registry.replace_credentials(candidate).is_err());
            assert!(registry.authorize(Uuid::nil(), &[0xab; 32]).is_ok());
        }
        let revoke = entry(json!({"client_certificate_sha256": []}));
        registry
            .replace_credentials(Registry::parse(revoke.as_slice(), true).unwrap())
            .unwrap();
        assert!(registry.authorize(Uuid::nil(), &[0xab; 32]).is_err());
    }
}
