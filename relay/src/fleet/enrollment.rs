//! Enrollment binds an expiring claim to the key in a verified PKCS#10 request.
use super::{now, private_json, utc, Denied, Reply, Shared};
use crate::{registry, ClientTrust, Registry};
use axum::{
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post, put},
    Json, Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use ring::{
    digest::{self, SHA256},
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fmt::Write;
use std::net::SocketAddr;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio_rustls::rustls::pki_types::{CertificateDer, UnixTime};
use uuid::Uuid;
use x509_parser::{
    certification_request::X509CertificationRequest,
    oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_SIG_ECDSA_WITH_SHA256},
    pem::parse_x509_pem,
    prelude::{FromDer, GeneralName, X509Certificate, X509Version},
};

// The device stores both PEMs in a 6144-byte buffer with a separator and NUL.
const MAX_BUNDLE_PEM_BYTES: usize = 6142;

pub(super) struct Enrollment {
    pub registry: Registry,
    pub verifier: ClientTrust,
}

pub(super) fn operator_routes() -> Router<Shared> {
    Router::new()
        .route("/api/v1/devices/{id}/enrollments", get(list).post(create))
        .route(
            "/api/v1/devices/{id}/enrollments/{claim}",
            get(detail).delete(revoke),
        )
        .route(
            "/api/v1/devices/{id}/enrollments/{claim}/certificate",
            put(issue),
        )
}

pub(super) fn device_routes() -> Router<Shared> {
    Router::new().route("/device/v1/enroll", post(submit))
}

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS enrollment_claims(
            id TEXT PRIMARY KEY, device TEXT NOT NULL, organization TEXT NOT NULL,
            token_digest BLOB NOT NULL UNIQUE, expires INTEGER NOT NULL,
            created_by TEXT NOT NULL, created_at TEXT NOT NULL,
            spki_digest BLOB, csr_pem TEXT,
            certificate_pem TEXT, issuer_chain_pem TEXT, issued_by TEXT, issued_at TEXT,
            revoked_by TEXT, revoked_at TEXT);
         CREATE INDEX IF NOT EXISTS enrollment_device ON enrollment_claims(organization,device);",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    expires_at: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    device_id: Uuid,
    claim_token: String,
    csr_pem: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Issued {
    pub client_certificate_pem: String,
    pub issuer_chain_pem: String,
}

struct Claim {
    id: String,
    expires: i64,
    created_by: String,
    created_at: String,
    spki_digest: Option<Vec<u8>>,
    csr_pem: Option<String>,
    issued: Option<Issued>,
    issued_by: Option<String>,
    issued_at: Option<String>,
    revoked_by: Option<String>,
    revoked_at: Option<String>,
}

const FIELDS: &str = "id,expires,created_by,created_at,spki_digest,csr_pem,certificate_pem,issuer_chain_pem,issued_by,issued_at,revoked_by,revoked_at";
const INVALID_CLAIM: Denied = Denied(403, "invalid_enrollment_claim");

impl Claim {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            expires: row.get(1)?,
            created_by: row.get(2)?,
            created_at: row.get(3)?,
            spki_digest: row.get(4)?,
            csr_pem: row.get(5)?,
            issued: row
                .get::<_, Option<String>>(6)?
                .zip(row.get::<_, Option<String>>(7)?)
                .map(|(client_certificate_pem, issuer_chain_pem)| Issued {
                    client_certificate_pem,
                    issuer_chain_pem,
                }),
            issued_by: row.get(8)?,
            issued_at: row.get(9)?,
            revoked_by: row.get(10)?,
            revoked_at: row.get(11)?,
        })
    }

    fn view(&self, include_csr: bool, time: i64) -> serde_json::Value {
        let state = if self.revoked_at.is_some() {
            "revoked"
        } else if self.expires <= time {
            "expired"
        } else if self.issued.is_some() {
            "issued"
        } else if self.spki_digest.is_some() {
            "pending"
        } else {
            "unclaimed"
        };
        let mut view = json!({"enrollment_id": self.id,"state":state,"expires_at": expires_text(self.expires),
            "created_at": self.created_at,"created_by": self.created_by,"issued_at": self.issued_at,
            "issued_by":self.issued_by,"revoked_at":self.revoked_at,"revoked_by":self.revoked_by});
        if include_csr {
            view["csr_pem"] = json!(self.csr_pem);
        }
        view
    }

    fn active(&self, time: i64) -> bool {
        self.revoked_at.is_none() && time < self.expires
    }
}

pub(super) fn expires_text(epoch: i64) -> String {
    OffsetDateTime::from_unix_timestamp(epoch)
        .expect("validated claim expiry")
        .format(&Rfc3339)
        .expect("valid UTC date")
}

fn operator_claim(db: &Connection, org: &str, device: Uuid, claim: Uuid) -> Result<Claim, Denied> {
    let sql = format!(
        "SELECT {FIELDS} FROM enrollment_claims WHERE organization=? AND device=? AND id=?"
    );
    db.query_row(
        &sql,
        params![org, device.to_string(), claim.to_string()],
        Claim::from_row,
    )
    .optional()?
    .ok_or(Denied(404, "unknown_enrollment"))
}

pub(super) fn digest(bytes: &[u8]) -> [u8; 32] {
    digest::digest(&SHA256, bytes)
        .as_ref()
        .try_into()
        .expect("fixed SHA-256 size")
}

fn pem_block(label: &str, der: &[u8]) -> String {
    let mut pem = format!("-----BEGIN {label}-----\n");
    let encoded = STANDARD.encode(der);
    for line in encoded.as_bytes().chunks(64) {
        let _ = writeln!(
            pem,
            "{}",
            core::str::from_utf8(line).expect("base64 is ASCII")
        );
    }
    let _ = writeln!(pem, "-----END {label}-----");
    pem
}

pub(super) fn csr(text: &str) -> Result<([u8; 32], String), Denied> {
    let invalid = || Denied(422, "invalid_enrollment_csr");
    let input = text.trim().as_bytes();
    if input.len() > 4096 || !input.starts_with(b"-----BEGIN CERTIFICATE REQUEST-----") {
        return Err(invalid());
    }
    let (rest, pem) = parse_x509_pem(input).map_err(|_| invalid())?;
    let (trailing, request) =
        X509CertificationRequest::from_der(&pem.contents).map_err(|_| invalid())?;
    let info = &request.certification_request_info;
    let key = &info.subject_pki;
    if pem.label != "CERTIFICATE REQUEST"
        || !rest.iter().all(u8::is_ascii_whitespace)
        || !trailing.is_empty()
        || info.version != X509Version::V1
        || key.algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY
        || key
            .algorithm
            .parameters
            .as_ref()
            .and_then(|parameters| parameters.as_oid().ok())
            .as_ref()
            != Some(&OID_EC_P256)
        || request.signature_algorithm.algorithm != OID_SIG_ECDSA_WITH_SHA256
        || request.verify_signature().is_err()
    {
        return Err(invalid());
    }
    Ok((
        digest(key.raw),
        pem_block("CERTIFICATE REQUEST", &pem.contents),
    ))
}

fn parse_chain(pem: &str, limit: usize) -> Result<Vec<CertificateDer<'static>>, Denied> {
    let invalid = || Denied(422, "invalid_enrollment_certificate");
    let mut input = pem.trim().as_bytes();
    let mut chain = Vec::new();
    while !input.is_empty() {
        if chain.len() == limit || !input.starts_with(b"-----BEGIN CERTIFICATE-----") {
            return Err(invalid());
        }
        let (rest, item) = parse_x509_pem(input).map_err(|_| invalid())?;
        if item.label != "CERTIFICATE" {
            return Err(invalid());
        }
        chain.push(CertificateDer::from(item.contents));
        input = rest.trim_ascii_start();
    }
    Ok(chain)
}

pub(super) fn check_bundle(
    enrollment: &Enrollment,
    bundle: &Issued,
    device: Uuid,
    key: &[u8],
) -> Result<(Issued, registry::Fingerprint), Denied> {
    let invalid = || Denied(422, "invalid_enrollment_certificate");
    let mut leafs = parse_chain(&bundle.client_certificate_pem, 1)?;
    let leaf = leafs.pop().ok_or_else(invalid)?;
    let chain = parse_chain(&bundle.issuer_chain_pem, 4)?;
    for issuer in &chain {
        let (rest, certificate) =
            X509Certificate::from_der(issuer.as_ref()).map_err(|_| invalid())?;
        if !rest.is_empty() || !certificate.is_ca() {
            return Err(invalid());
        }
    }
    let (rest, certificate) = X509Certificate::from_der(leaf.as_ref()).map_err(|_| invalid())?;
    let identity = format!("urn:uuid:{device}");
    let san = certificate
        .subject_alternative_name()
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?;
    let usage = certificate
        .extended_key_usage()
        .map_err(|_| invalid())?
        .ok_or_else(invalid)?
        .value;
    if !rest.is_empty()
        || san.value.general_names.as_slice() != [GeneralName::URI(identity.as_str())]
        || !usage.client_auth
        || usage.server_auth
        || usage.any
        || certificate.is_ca()
    {
        return Err(invalid());
    }
    if digest(certificate.public_key().raw) != key {
        return Err(Denied(422, "enrollment_certificate_key_mismatch"));
    }
    enrollment
        .verifier
        .verify_client_cert(&leaf, &chain, UnixTime::now())
        .map_err(|_| invalid())?;
    let client_certificate_pem = pem_block("CERTIFICATE", leaf.as_ref());
    let issuer_chain_pem: String = chain
        .iter()
        .map(|cert| pem_block("CERTIFICATE", cert.as_ref()))
        .collect();
    if client_certificate_pem.len() + issuer_chain_pem.len() > MAX_BUNDLE_PEM_BYTES {
        return Err(Denied(422, "enrollment_bundle_too_large"));
    }
    Ok((
        Issued {
            client_certificate_pem,
            issuer_chain_pem,
        },
        digest(leaf.as_ref()),
    ))
}

async fn create(
    State(f): State<Shared>,
    Path(device): Path<Uuid>,
    headers: HeaderMap,
    Json(body): Json<Create>,
) -> Reply {
    let claims = f.authorize(&headers, device, "gateway.enroll")?;
    let time = now();
    let expires = gateway_protocol::deadline::parse(&body.expires_at)
        .filter(|expires| matches!(expires.checked_sub(time), Some(1..=3600)))
        .ok_or(Denied(422, "invalid_enrollment_expiry"))?;
    let mut token = [0; 32];
    SystemRandom::new()
        .fill(&mut token)
        .map_err(|_| Denied(503, "server_entropy"))?;
    let id = Uuid::new_v4();
    let db = f.db.lock().unwrap();
    let count = db.execute(
        "INSERT INTO enrollment_claims(id,device,organization,token_digest,expires,created_by,created_at)
         SELECT ?1,?2,?3,?4,?5,?6,?7 WHERE NOT EXISTS(SELECT 1 FROM enrollment_claims
         WHERE device=?2 AND organization=?3 AND expires>?8 AND revoked_at IS NULL AND issued_at IS NULL)",
        params![id.to_string(),device.to_string(),claims.organization,digest(&token).as_slice(),expires,claims.sub,utc(),time],
    )?;
    if count != 1 {
        return Err(Denied(409, "enrollment_in_progress"));
    }
    let mut response = private_json(
        json!({"enrollment_id":id,"claim_token":URL_SAFE_NO_PAD.encode(token),"expires_at":expires_text(expires)}),
    );
    *response.status_mut() = StatusCode::CREATED;
    Ok(response)
}

async fn list(State(f): State<Shared>, Path(device): Path<Uuid>, headers: HeaderMap) -> Reply {
    let claims = f.authorize(&headers, device, "gateway.enroll")?;
    let db = f.db.lock().unwrap();
    let mut query = db.prepare(&format!("SELECT {FIELDS} FROM enrollment_claims WHERE organization=? AND device=? ORDER BY rowid DESC LIMIT 20"))?;
    let time = now();
    let items = query
        .query_map(
            params![claims.organization, device.to_string()],
            Claim::from_row,
        )?
        .map(|claim| claim.map(|claim| claim.view(false, time)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(private_json(json!({"items":items})))
}

async fn detail(
    State(f): State<Shared>,
    Path((device, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Reply {
    let claims = f.authorize(&headers, device, "gateway.enroll")?;
    let db = f.db.lock().unwrap();
    Ok(private_json(
        operator_claim(&db, &claims.organization, device, id)?.view(true, now()),
    ))
}

async fn revoke(
    State(f): State<Shared>,
    Path((device, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Reply {
    let claims = f.authorize(&headers, device, "gateway.enroll")?;
    let db = f.db.lock().unwrap();
    if db.execute(
        "UPDATE enrollment_claims SET revoked_at=coalesce(revoked_at,?1),revoked_by=coalesce(revoked_by,?2)
         WHERE organization=?3 AND device=?4 AND id=?5",
        params![utc(),claims.sub,claims.organization,device.to_string(),id.to_string()],
    )? == 0 {
        return Err(Denied(404,"unknown_enrollment"));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn issue(
    State(f): State<Shared>,
    Path((device, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(body): Json<Issued>,
) -> Reply {
    let claims = f.authorize(&headers, device, "gateway.enroll")?;
    let enrollment = f
        .enrollment
        .as_ref()
        .ok_or(Denied(404, "enrollment_disabled"))?;
    // Credential reload also takes the registry lock before any Fleet DB access.
    let registry = enrollment.registry.lock().unwrap();
    let mut db = f.db.lock().unwrap();
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let claim = operator_claim(&tx, &claims.organization, device, id)?;
    if !claim.active(now()) {
        return Err(Denied(409, "enrollment_inactive"));
    }
    let key = claim
        .spki_digest
        .as_deref()
        .ok_or(Denied(409, "enrollment_csr_required"))?;
    let (bundle, fingerprint) = check_bundle(enrollment, &body, device, key)?;
    if !registry.has_pin(device, &fingerprint) {
        return Err(Denied(409, "enrollment_certificate_not_pinned"));
    }
    if let Some(previous) = &claim.issued {
        if previous != &bundle {
            return Err(Denied(409, "enrollment_already_issued"));
        }
        return Ok(private_json(claim.view(true, now())));
    }
    let count = tx.execute(
        "UPDATE enrollment_claims SET certificate_pem=?1,issuer_chain_pem=?2,issued_at=?3,issued_by=?4
         WHERE id=?5 AND revoked_at IS NULL AND expires>?6 AND issued_at IS NULL",
        params![bundle.client_certificate_pem,bundle.issuer_chain_pem,utc(),claims.sub,id.to_string(),now()],
    )?;
    if count != 1 {
        return Err(Denied(409, "enrollment_inactive"));
    }
    let issued = operator_claim(&tx, &claims.organization, device, id)?;
    tx.commit()?;
    Ok(private_json(issued.view(true, now())))
}

async fn submit(
    State(f): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(body): Json<Submit>,
) -> Reply {
    let enrollment = f
        .enrollment
        .as_ref()
        .ok_or(Denied(404, "enrollment_disabled"))?;
    let (org, _) = f.devices.get(&body.device_id).ok_or(INVALID_CLAIM)?;
    if body.claim_token.len() != 43 {
        return Err(INVALID_CLAIM);
    }
    let token = URL_SAFE_NO_PAD
        .decode(body.claim_token)
        .map_err(|_| INVALID_CLAIM)?;
    if token.len() != 32 {
        return Err(INVALID_CLAIM);
    }
    let registry = enrollment.registry.lock().unwrap();
    if !registry.allows_source(body.device_id, f.ingress, peer.ip()) {
        return Err(INVALID_CLAIM);
    }
    let mut db = f.db.lock().unwrap();
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let query = format!("SELECT {FIELDS} FROM enrollment_claims WHERE device=? AND organization=? AND token_digest=?");
    let claim = tx
        .query_row(
            &query,
            params![body.device_id.to_string(), org, digest(&token).as_slice()],
            Claim::from_row,
        )
        .optional()?
        .filter(|claim| claim.active(now()))
        .ok_or(INVALID_CLAIM)?;

    let (key, pem) = csr(&body.csr_pem)?;
    if !claim.active(now()) {
        return Err(INVALID_CLAIM);
    }
    if let Some(previous) = &claim.spki_digest {
        if *previous != key {
            return Err(Denied(409, "enrollment_key_conflict"));
        }
    } else if tx.execute(
        "UPDATE enrollment_claims SET spki_digest=?1,csr_pem=?2 WHERE id=?3
         AND revoked_at IS NULL AND expires>?4 AND spki_digest IS NULL",
        params![key.as_slice(), pem, claim.id, now()],
    )? != 1
    {
        return Err(INVALID_CLAIM);
    }
    if let Some(issued) = &claim.issued {
        let (bundle, fingerprint) = check_bundle(enrollment, issued, body.device_id, &key)?;
        if !registry.has_pin(body.device_id, &fingerprint) || !claim.active(now()) {
            return Err(INVALID_CLAIM);
        }
        return Ok(private_json(bundle));
    }
    tx.commit()?;
    let mut response = private_json(json!({"enrollment_id":claim.id,"state":"pending"}));
    *response.status_mut() = StatusCode::ACCEPTED;
    Ok(response)
}
