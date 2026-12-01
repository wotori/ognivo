//! A rotation binds a fresh CSR to a registered mTLS credential and the renewal
//! to a second, independently authenticated WSS connection.
use super::{
    enrollment::{check_bundle, csr, digest, expires_text, Issued},
    hex, now, ownership, private_json, utc, Denied, Reply, Shared,
};
use crate::{
    registry::{self, Fingerprint},
    Error,
};
use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{header::CACHE_CONTROL, HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, put},
    Extension, Json, Router,
};
use axum_server::accept::Accept;
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    time::Duration,
};
use tokio::{net::TcpStream, time::timeout};
use tokio_rustls::{server::TlsStream, TlsAcceptor};
use uuid::Uuid;
use x509_parser::prelude::{FromDer, X509Certificate};

const INVALID_PEER: Denied = Denied(403, "rotation_credential_denied");
const UNKNOWN_ROTATION: Denied = Denied(404, "unknown_rotation");
const INACTIVE: Denied = Denied(409, "rotation_inactive");
const NO_SESSION: Denied = Denied(409, "rotation_session_required");

#[derive(Clone)]
struct Peer {
    device: Uuid,
    address: IpAddr,
    fingerprint: Fingerprint,
    spki: [u8; 32],
}

#[derive(Clone)]
struct RenewalTls(TlsAcceptor);

impl Accept<TcpStream, Router> for RenewalTls {
    type Stream = TlsStream<TcpStream>;
    type Service = Router;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Router)>> + Send>>;

    fn accept(&self, stream: TcpStream, routes: Router) -> Self::Future {
        let tls = self.0.clone();
        Box::pin(async move {
            let address = stream.peer_addr()?.ip();
            let stream = timeout(Duration::from_secs(8), tls.accept(stream)).await??;
            let cert = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certs| certs.first())
                .ok_or_else(|| io::Error::other("client certificate required"))?;
            let (device, fingerprint) = registry::peer(cert.as_ref()).map_err(io::Error::other)?;
            let (_, parsed) = X509Certificate::from_der(cert.as_ref())
                .map_err(|_| io::Error::other("invalid client certificate"))?;
            let spki = digest(parsed.public_key().raw);
            let routes = routes.layer(Extension(Peer {
                device,
                address,
                fingerprint,
                spki,
            }));
            Ok((stream, routes))
        })
    }
}

pub(super) fn listen(address: SocketAddr, tls: TlsAcceptor, fleet: Shared) -> Result<(), Error> {
    let listener = std::net::TcpListener::bind(address)?;
    let address = listener.local_addr()?;
    let routes = Router::new()
        .route("/device/v1/certificate/renew", get(active).post(submit))
        .route(
            "/device/v1/certificate/renew/{rotation}/confirm",
            axum::routing::post(confirm),
        )
        .layer(DefaultBodyLimit::max(8192))
        .with_state(fleet);
    let server = axum_server::from_tcp(listener)?.acceptor(RenewalTls(tls));
    eprintln!("certificate renewal {address}");
    tokio::spawn(async move {
        if let Err(error) = server.serve(routes.into_make_service()).await {
            eprintln!("certificate renewal ended: {error}");
        }
    });
    Ok(())
}

pub(super) fn operator_routes() -> Router<Shared> {
    Router::new()
        .route(
            "/api/v1/devices/{id}/certificate-rotations",
            get(list).post(create),
        )
        .route(
            "/api/v1/devices/{id}/certificate-rotations/{rotation}",
            get(detail).delete(cancel),
        )
        .route(
            "/api/v1/devices/{id}/certificate-rotations/{rotation}/certificate",
            put(publish),
        )
}

pub(super) fn init(db: &mut Connection) -> rusqlite::Result<()> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS certificate_rotations(
            id TEXT PRIMARY KEY, device TEXT NOT NULL, organization TEXT NOT NULL,
            source_fingerprint BLOB NOT NULL, expires INTEGER NOT NULL,
            created_by TEXT NOT NULL, created_at TEXT NOT NULL,
            new_spki BLOB, csr_pem TEXT, next_fingerprint BLOB,
            certificate_pem TEXT, issuer_chain_pem TEXT, issued_by TEXT, issued_at TEXT,
            confirmed_at TEXT, cancelled_by TEXT, cancelled_at TEXT, confirmed_generation TEXT, promoted_at TEXT);
         CREATE INDEX IF NOT EXISTS rotations_device ON certificate_rotations(device,organization);",
    )?;
    for (column, alter) in [
        (
            "confirmed_generation",
            "ALTER TABLE certificate_rotations ADD COLUMN confirmed_generation TEXT",
        ),
        (
            "promoted_at",
            "ALTER TABLE certificate_rotations ADD COLUMN promoted_at TEXT",
        ),
    ] {
        let present: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('certificate_rotations') WHERE name=?)",
            [column],
            |row| row.get(0),
        )?;
        if !present {
            tx.execute(alter, [])?;
        }
    }
    tx.commit()
}

pub(super) fn record_promotion(
    tx: &rusqlite::Transaction<'_>,
    device: Uuid,
    org: &str,
    generation: Uuid,
) -> rusqlite::Result<()> {
    // Match the certificate authenticated by TLS, within the same heartbeat
    // transaction that checked ownership. No fingerprint is supplied by the peer.
    tx.execute(
        "UPDATE certificate_rotations SET promoted_at=?1
         WHERE device=?2 AND organization=?3 AND confirmed_at IS NOT NULL AND promoted_at IS NULL
           AND (confirmed_generation IS NULL OR confirmed_generation<>?4)
           AND next_fingerprint=(SELECT fingerprint FROM device_sessions
             WHERE device=?2 AND generation=?4 AND heartbeat=1 AND expires>?5)",
        params![
            utc(),
            device.to_string(),
            org,
            generation.to_string(),
            now()
        ],
    )?;
    Ok(())
}

pub(super) fn unconfirmed_candidate(
    db: &Connection,
    device: Uuid,
    org: &str,
    fingerprint: &crate::registry::Fingerprint,
) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT coalesce((SELECT confirmed_at IS NULL FROM certificate_rotations
            WHERE device=?1 AND organization=?2 AND next_fingerprint=?3
            ORDER BY rowid DESC LIMIT 1),0)",
        params![device.to_string(), org, fingerprint.as_slice()],
        |row| row.get(0),
    )
}

const FIELDS: &str = "id,source_fingerprint,expires,created_by,created_at,new_spki,csr_pem,next_fingerprint,certificate_pem,issuer_chain_pem,issued_by,issued_at,confirmed_at,cancelled_by,cancelled_at,promoted_at";

struct Rotation {
    id: String,
    source: Vec<u8>,
    expires: i64,
    created_by: String,
    created_at: String,
    spki: Option<Vec<u8>>,
    csr: Option<String>,
    candidate: Option<Vec<u8>>,
    issued: Option<Issued>,
    issued_by: Option<String>,
    issued_at: Option<String>,
    confirmed_at: Option<String>,
    cancelled_by: Option<String>,
    cancelled_at: Option<String>,
    promoted_at: Option<String>,
}

impl Rotation {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            source: row.get(1)?,
            expires: row.get(2)?,
            created_by: row.get(3)?,
            created_at: row.get(4)?,
            spki: row.get(5)?,
            csr: row.get(6)?,
            candidate: row.get(7)?,
            issued: row
                .get::<_, Option<String>>(8)?
                .zip(row.get::<_, Option<String>>(9)?)
                .map(|(client_certificate_pem, issuer_chain_pem)| Issued {
                    client_certificate_pem,
                    issuer_chain_pem,
                }),
            issued_by: row.get(10)?,
            issued_at: row.get(11)?,
            confirmed_at: row.get(12)?,
            cancelled_by: row.get(13)?,
            cancelled_at: row.get(14)?,
            promoted_at: row.get(15)?,
        })
    }

    fn state(&self, time: i64) -> &'static str {
        if self.confirmed_at.is_some() {
            "confirmed"
        } else if self.cancelled_at.is_some() {
            "cancelled"
        } else if self.expires <= time {
            "expired"
        } else if self.issued.is_some() {
            "ready"
        } else if self.spki.is_some() {
            "awaiting_certificate"
        } else {
            "awaiting_csr"
        }
    }

    fn view(&self, include_csr: bool, time: i64) -> Value {
        let mut result = json!({
            "rotation_id": self.id, "state": self.state(time), "expires_at": expires_text(self.expires),
            "created_by": self.created_by, "created_at": self.created_at,
            "previous_certificate_sha256": hex(&self.source),
            "candidate_certificate_sha256": self.candidate.as_deref().map(hex),
            "issued_by": self.issued_by, "issued_at": self.issued_at, "confirmed_at": self.confirmed_at,
            "cancelled_by": self.cancelled_by, "cancelled_at": self.cancelled_at,
            "promoted_at": self.promoted_at,
        });
        if include_csr {
            result["csr_pem"] = json!(self.csr);
        }
        result
    }

    fn active(&self, time: i64) -> bool {
        self.expires > time && self.confirmed_at.is_none() && self.cancelled_at.is_none()
    }

    fn short(&self, state: &str) -> Value {
        json!({"rotation_id": self.id, "state": state, "expires_at": expires_text(self.expires)})
    }
}

fn record(db: &Connection, device: Uuid, org: &str, id: Uuid) -> Result<Rotation, Denied> {
    db.query_row(
        &format!(
            "SELECT {FIELDS} FROM certificate_rotations WHERE device=? AND organization=? AND id=?"
        ),
        params![device.to_string(), org, id.to_string()],
        Rotation::read,
    )
    .optional()?
    .ok_or(UNKNOWN_ROTATION)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Create {
    expires_at: String,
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
        .filter(|expires| matches!(expires.checked_sub(time), Some(1..=86400)))
        .ok_or(Denied(422, "invalid_rotation_expiry"))?;
    let trust = f
        .enrollment
        .as_ref()
        .ok_or(Denied(404, "rotation_disabled"))?;
    let registry = trust.registry.lock().unwrap();
    let mut db = f.db.lock().unwrap();
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let fingerprint: Fingerprint = ownership::heartbeat_fingerprint(&tx, device)?
        .ok_or(NO_SESSION)?
        .try_into()
        .map_err(|_| Denied(503, "storage"))?;
    if !registry.has_pin(device, &fingerprint) {
        return Err(INVALID_PEER);
    }
    let id = Uuid::new_v4();
    let count = tx.execute(
        "INSERT INTO certificate_rotations(id,device,organization,source_fingerprint,expires,created_by,created_at)
         SELECT ?1,?2,?3,?4,?5,?6,?7 WHERE NOT EXISTS(
              SELECT 1 FROM certificate_rotations WHERE device=?2 AND organization=?3 AND expires>?8
                    AND cancelled_at IS NULL AND confirmed_at IS NULL)",
        params![id.to_string(), device.to_string(), claims.organization, fingerprint.as_slice(), expires, claims.sub, utc(), time],
    )?;
    if count == 0 {
        return Err(Denied(409, "rotation_in_progress"));
    }
    let mut response =
        private_json(record(&tx, device, &claims.organization, id)?.view(false, time));
    tx.commit()?;
    *response.status_mut() = StatusCode::CREATED;
    Ok(response)
}

async fn list(State(f): State<Shared>, Path(device): Path<Uuid>, headers: HeaderMap) -> Reply {
    let claims = f.authorize(&headers, device, "gateway.enroll")?;
    let db = f.db.lock().unwrap();
    let mut query = db.prepare(&format!(
        "SELECT {FIELDS} FROM certificate_rotations WHERE device=? AND organization=? ORDER BY rowid DESC LIMIT 20"
    ))?;
    let time = now();
    let items = query
        .query_map(
            params![device.to_string(), claims.organization],
            Rotation::read,
        )?
        .map(|row| row.map(|rotation| rotation.view(false, time)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(private_json(json!({"items": items})))
}

async fn detail(
    State(f): State<Shared>,
    Path((device, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Reply {
    let claims = f.authorize(&headers, device, "gateway.enroll")?;
    Ok(private_json(
        record(&f.db.lock().unwrap(), device, &claims.organization, id)?.view(true, now()),
    ))
}

async fn cancel(
    State(f): State<Shared>,
    Path((device, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Reply {
    let claims = f.authorize(&headers, device, "gateway.enroll")?;
    let mut db = f.db.lock().unwrap();
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if record(&tx, device, &claims.organization, id)?
        .confirmed_at
        .is_some()
    {
        return Err(Denied(409, "rotation_already_confirmed"));
    }
    tx.execute(
        "UPDATE certificate_rotations SET cancelled_at=coalesce(cancelled_at,?1),
             cancelled_by=coalesce(cancelled_by,?2) WHERE id=?3",
        params![utc(), claims.sub, id.to_string()],
    )?;
    tx.commit()?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn publish(
    State(f): State<Shared>,
    Path((device, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(body): Json<Issued>,
) -> Reply {
    let claims = f.authorize(&headers, device, "gateway.enroll")?;
    let trust = f
        .enrollment
        .as_ref()
        .ok_or(Denied(404, "rotation_disabled"))?;
    let registry = trust.registry.lock().unwrap();
    let mut db = f.db.lock().unwrap();
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let rotation = record(&tx, device, &claims.organization, id)?;
    if !rotation.active(now()) {
        return Err(INACTIVE);
    }
    let source: &Fingerprint = rotation
        .source
        .as_slice()
        .try_into()
        .map_err(|_| Denied(503, "storage"))?;
    let key = rotation
        .spki
        .as_deref()
        .ok_or(Denied(409, "rotation_csr_required"))?;
    let (bundle, fingerprint) = check_bundle(trust, &body, device, key)?;
    if !registry.has_pin(device, source) || !registry.has_pin(device, &fingerprint) {
        return Err(Denied(409, "rotation_overlap_required"));
    }
    if let Some(previous) = &rotation.issued {
        if previous != &bundle {
            return Err(Denied(409, "rotation_already_issued"));
        }
        return Ok(private_json(rotation.view(true, now())));
    }
    if tx.execute(
        "UPDATE certificate_rotations SET next_fingerprint=?1,certificate_pem=?2,issuer_chain_pem=?3,
            issued_at=?4,issued_by=?5 WHERE id=?6 AND expires>?7",
        params![fingerprint.as_slice(), bundle.client_certificate_pem, bundle.issuer_chain_pem,
                utc(), claims.sub, id.to_string(), now()],
    )? == 0 {
        return Err(INACTIVE);
    }
    let updated = record(&tx, device, &claims.organization, id)?;
    tx.commit()?;
    Ok(private_json(updated.view(true, now())))
}

async fn active(State(f): State<Shared>, Extension(peer): Extension<Peer>) -> Reply {
    let trust = f
        .enrollment
        .as_ref()
        .ok_or(Denied(404, "rotation_disabled"))?;
    let registry = trust.registry.lock().unwrap();
    if !registry.has_pin(peer.device, &peer.fingerprint)
        || !registry.allows_source(peer.device, f.ingress, peer.address)
    {
        return Err(INVALID_PEER);
    }
    let (org, _) = f.devices.get(&peer.device).ok_or(INVALID_PEER)?;
    let db = f.db.lock().unwrap();
    let time = now();
    let found = db.query_row(
        &format!("SELECT {FIELDS} FROM certificate_rotations WHERE device=?1 AND organization=?2 AND source_fingerprint=?3
                  AND expires>?4 AND cancelled_at IS NULL AND confirmed_at IS NULL ORDER BY rowid DESC LIMIT 1"),
        params![peer.device.to_string(), org, peer.fingerprint.as_slice(), time],
        Rotation::read,
    ).optional()?;
    Ok(found.map_or_else(
        || {
            (
                StatusCode::NO_CONTENT,
                [(CACHE_CONTROL, "private, no-store")],
            )
                .into_response()
        },
        |item| private_json(item.short(item.state(time))),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    rotation_id: Uuid,
    csr_pem: String,
}

async fn submit(
    State(f): State<Shared>,
    Extension(peer): Extension<Peer>,
    Json(body): Json<Submit>,
) -> Reply {
    let trust = f
        .enrollment
        .as_ref()
        .ok_or(Denied(404, "rotation_disabled"))?;
    let registry = trust.registry.lock().unwrap();
    if !registry.has_pin(peer.device, &peer.fingerprint)
        || !registry.allows_source(peer.device, f.ingress, peer.address)
    {
        return Err(INVALID_PEER);
    }
    let (org, _) = f.devices.get(&peer.device).ok_or(INVALID_PEER)?;
    let mut db = f.db.lock().unwrap();
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let rotation = record(&tx, peer.device, org, body.rotation_id)?;
    if rotation.source != peer.fingerprint {
        return Err(INVALID_PEER);
    }
    if !rotation.active(now()) {
        return Err(INACTIVE);
    }
    let (key, pem) = csr(&body.csr_pem)?;
    if key == peer.spki {
        return Err(Denied(422, "rotation_new_key_required"));
    }
    if rotation
        .spki
        .as_deref()
        .is_some_and(|previous| previous != key)
    {
        return Err(Denied(409, "rotation_key_conflict"));
    }
    if let (Some(bundle), Some(candidate)) = (&rotation.issued, &rotation.candidate) {
        let candidate: &Fingerprint = candidate
            .as_slice()
            .try_into()
            .map_err(|_| Denied(503, "storage"))?;
        if !registry.has_pin(peer.device, candidate) {
            return Err(Denied(409, "rotation_overlap_required"));
        }
        let mut response = rotation.short("ready");
        response["client_certificate_pem"] = json!(bundle.client_certificate_pem);
        response["issuer_chain_pem"] = json!(bundle.issuer_chain_pem);
        return Ok(private_json(response));
    }
    if tx.execute(
        "UPDATE certificate_rotations SET new_spki=coalesce(new_spki,?1), csr_pem=coalesce(csr_pem,?2)
             WHERE id=?3 AND expires>?4",
        params![key.as_slice(), pem, rotation.id, now()],
    )? == 0 {
        return Err(INACTIVE);
    }
    tx.commit()?;
    let mut response = private_json(rotation.short("awaiting_certificate"));
    *response.status_mut() = StatusCode::ACCEPTED;
    Ok(response)
}

async fn confirm(
    State(f): State<Shared>,
    Extension(peer): Extension<Peer>,
    Path(id): Path<Uuid>,
) -> Reply {
    let trust = f
        .enrollment
        .as_ref()
        .ok_or(Denied(404, "rotation_disabled"))?;
    let registry = trust.registry.lock().unwrap();
    if !registry.has_pin(peer.device, &peer.fingerprint)
        || !registry.allows_source(peer.device, f.ingress, peer.address)
    {
        return Err(INVALID_PEER);
    }
    let (org, _) = f.devices.get(&peer.device).ok_or(INVALID_PEER)?;
    let mut db = f.db.lock().unwrap();
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let rotation = record(&tx, peer.device, org, id)?;
    if rotation.candidate.as_deref() != Some(peer.fingerprint.as_slice()) {
        return Err(INVALID_PEER);
    }
    // If the final HTTP response was lost, a recorded confirmation can be
    // recovered after reconnecting, even after expiry or a relay restart.
    if rotation.confirmed_at.is_some() {
        return Ok(private_json(rotation.short("confirmed")));
    }
    if !rotation.active(now()) {
        return Err(INACTIVE);
    }
    if ownership::heartbeat_fingerprint(&tx, peer.device)?.as_deref()
        != Some(peer.fingerprint.as_slice())
    {
        return Err(NO_SESSION);
    }
    if tx.execute(
        "UPDATE certificate_rotations SET confirmed_at=?1, confirmed_generation=(
            SELECT generation FROM device_sessions WHERE device=?4
         ) WHERE id=?2 AND expires>?3",
        params![utc(), id.to_string(), now(), peer.device.to_string()],
    )? == 0
    {
        return Err(INACTIVE);
    }
    tx.commit()?;
    Ok(private_json(rotation.short("confirmed")))
}
