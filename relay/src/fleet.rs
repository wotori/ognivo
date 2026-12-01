use crate::{ClientTrust, Error, Registry};
use axum::{
    body::{Body, Bytes},
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use axum_server::tls_rustls::RustlsConfig;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use gateway_core::config::{Config, MAX_CONFIG_JSON_BYTES};
use gateway_core::connection::PREVIOUS_SERIAL_HEX_KEY;
use gateway_protocol::manifest;
use gateway_protocol::wss::{
    self,
    report::{
        ConfigReport, ConfigTrialOutcomeState, ConfigTrialState, DeviceStatus, JobReport, JobState,
        Link,
    },
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs, io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use uuid::Uuid;

mod enrollment;
mod meteor;
mod ownership;
mod rollout;
mod rotation;

#[derive(Clone)]
struct Artifact {
    manifest: String,
    image: axum::body::Bytes,
    sha256: String,
    metadata: Option<ReleaseMetadata>,
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut result, "{byte:02x}");
    }
    result
}

#[derive(Clone, Deserialize, Serialize)]
struct ReleaseMetadata {
    release_id: String,
    model: String,
    hw_revisions: Vec<String>,
    version: String,
    channel: String,
    image_size: u32,
    sha256: String,
    secure_version: u32,
}

impl ReleaseMetadata {
    fn verified(
        id: &str,
        jws: &str,
        size: usize,
        digest: &[u8],
        keys: &[DecodingKey],
    ) -> Option<Self> {
        let signed = manifest::verify(jws, Some(id), |message, signature| {
            let signature = URL_SAFE_NO_PAD.encode(signature);
            keys.iter().any(|key| {
                jsonwebtoken::crypto::verify(&signature, message, key, Algorithm::ES256)
                    .unwrap_or(false)
            })
        })?;
        if signed.size as usize != size || digest != signed.sha {
            return None;
        }

        Self::claims(jws)
    }

    fn claims(jws: &str) -> Option<Self> {
        let (_, claims_and_signature) = jws.split_once('.')?;
        let (claims, _) = claims_and_signature.split_once('.')?;
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).ok()?).ok()
    }
}

fn require_release_digest(artifact: &Artifact, expected: &str) -> Result<(), Denied> {
    if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Denied(422, "invalid_release_digest"));
    }
    let release = artifact
        .metadata
        .as_ref()
        .ok_or(Denied(422, "unverified_release"))?;
    if !expected.eq_ignore_ascii_case(&release.sha256) {
        return Err(Denied(409, "release_digest_mismatch"));
    }
    Ok(())
}

#[derive(Deserialize)]
struct ArtifactPath {
    manifest: String,
    image: String,
}
#[derive(Deserialize)]
pub struct Options {
    listen: SocketAddr,
    database: String,
    relay_node: Option<String>,
    #[serde(default)]
    meteor_lines: Vec<meteor::Binding>,
    issuer: String,
    audience: String,
    issuer_public_pem: String,
    release_public_pem: Option<String>,
    release_next_public_pem: Option<String>,
    console: Option<crate::console::Options>,
    #[serde(default)]
    enrollment_enabled: bool,
    certificate_renew_listen: Option<SocketAddr>,
    #[serde(default)]
    releases: HashMap<String, ArtifactPath>,
}
#[derive(Deserialize)]
pub(crate) struct Claims {
    pub(crate) exp: i64,
    sub: String,
    organization: String,
    scope: String,
}
impl Claims {
    fn has_scope(&self, scope: &str) -> bool {
        self.scope
            .split_whitespace()
            .any(|allowed| allowed == scope)
    }
}

pub(crate) struct Denied(pub u16, pub &'static str);
impl IntoResponse for Denied {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0).unwrap();
        (
            status,
            [("content-type", "application/problem+json")],
            Json(json!({"title":self.1,"status":self.0,"code":self.1})),
        )
            .into_response()
    }
}
impl From<rusqlite::Error> for Denied {
    fn from(_: rusqlite::Error) -> Self {
        Self(503, "storage")
    }
}
type Reply = Result<Response, Denied>;
pub struct Fleet {
    artifacts: HashMap<String, Artifact>,
    require_signed_releases: bool,
    https_port: u16,
    pub(crate) sessions: crate::Sessions,
    pub(crate) ingress: crate::registry::Ingress,
    registry: Registry,
    db: Mutex<Connection>,
    node: String,
    meteor_lines: meteor::Lines,
    key: DecodingKey,
    validation: Validation,
    devices: HashMap<Uuid, (String, String)>,
    enrollment: Option<enrollment::Enrollment>,
}
type Shared = Arc<Fleet>;

pub(crate) struct DownloadGrant {
    job: String,
    release: String,
    token: Uuid,
}

pub(crate) struct Dispatch {
    pub message: Value,
    pub download: Option<DownloadGrant>,
}
fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}
fn utc() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .expect("UTC formatted")
}
fn empty_port() -> Value {
    json!({"state":"disabled","rx_bytes":0,"tx_bytes":0,"timeouts":0,"crc_errors":0,"overruns":0})
}
fn header<'a>(h: &'a HeaderMap, key: &str) -> Option<&'a str> {
    h.get(key)?.to_str().ok()
}
fn parse(value: &str) -> Result<Value, Denied> {
    serde_json::from_str(value).map_err(|_| Denied(503, "storage"))
}

fn normalize_preambles(value: &mut Value) -> Result<(), serde_json::Error> {
    if !value["connections"].as_array().is_some_and(|profiles| {
        profiles
            .iter()
            .any(|profile| profile.get(PREVIOUS_SERIAL_HEX_KEY).is_some())
    }) {
        return Ok(());
    }
    let config: Config = serde_json::from_value(value.clone())?;
    if let Some(profiles) = value["connections"].as_array_mut() {
        for (profile, parsed) in profiles.iter_mut().zip(config.connections) {
            if let Some(fields) = profile.as_object_mut() {
                let migrated = fields.remove(PREVIOUS_SERIAL_HEX_KEY).is_some();
                if let Some(hex) = parsed.identification_hex.filter(|_| migrated) {
                    fields.insert("identification_hex".into(), Value::String(hex));
                }
            }
        }
    }
    Ok(())
}

impl Fleet {
    fn authenticated(&self, h: &HeaderMap) -> Result<Claims, Denied> {
        let token = header(h, "authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(Denied(401, "access_token_required"))?;
        let c = jsonwebtoken::decode::<Claims>(token, &self.key, &self.validation)
            .map_err(|_| Denied(401, "invalid_token"))?
            .claims;
        if c.sub.is_empty() || c.organization.is_empty() {
            return Err(Denied(403, "insufficient_scope"));
        }
        Ok(c)
    }
    fn claims(&self, h: &HeaderMap, scope: &str) -> Result<Claims, Denied> {
        let claims = self.authenticated(h)?;
        if !claims.has_scope(scope) {
            return Err(Denied(403, "insufficient_scope"));
        }
        Ok(claims)
    }

    pub(crate) fn browser_operator(
        &self,
        bearer: &axum::http::HeaderValue,
    ) -> Option<crate::web_session::FleetOperator> {
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::AUTHORIZATION, bearer.clone());
        let claims = self.claims(&headers, "gateway.read").ok()?;
        Some(crate::web_session::FleetOperator {
            subject: claims.sub,
            organization: claims.organization,
            scopes: claims
                .scope
                .split_ascii_whitespace()
                .map(str::to_owned)
                .collect(),
            expires_at: claims.exp,
        })
    }

    pub(crate) fn authorize(&self, h: &HeaderMap, id: Uuid, scope: &str) -> Result<Claims, Denied> {
        let c = self.claims(h, scope)?;
        if self
            .devices
            .get(&id)
            .is_none_or(|(org, _)| org != &c.organization)
        {
            return Err(Denied(404, "unknown_device"));
        }
        Ok(c)
    }
    fn status(&self, id: Uuid) -> Result<Value, Denied> {
        let raw: String = self.db.lock().unwrap().query_row(
            "SELECT CASE
                WHEN session.generation IS NULL THEN json_remove(
                    json_set(status,'$.link','offline','$.uplink','none'),'$.management_session_id')
                WHEN json_extract(status,'$.management_session_id')<>session.generation THEN json_remove(
                    json_set(status,'$.link','connecting','$.uplink','none'),'$.management_session_id')
                ELSE status END FROM devices LEFT JOIN device_sessions AS session
                ON session.device=devices.id AND session.expires>? WHERE devices.id=?",
            params![now(), id.to_string()],
            |r| r.get(0),
        )?;
        parse(&raw)
    }
    pub(crate) fn claim(
        &self,
        id: Uuid,
        generation: Uuid,
        fingerprint: &crate::registry::Fingerprint,
    ) -> Result<bool, Error> {
        let (org, _) = self.devices.get(&id).ok_or("unknown fleet device")?;
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let trial = rotation::unconfirmed_candidate(&tx, id, org, fingerprint)?;
        ownership::claim(&tx, id, generation, &self.node, fingerprint)?;
        tx.commit()?;
        Ok(trial)
    }

    pub(crate) fn touch_rotation_trial(&self, id: Uuid, generation: Uuid) -> Result<(), Error> {
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        ownership::touch(&tx, id, generation)?;
        tx.execute(
            "UPDATE devices SET status=json_set(status,'$.link','maintenance') WHERE id=?",
            [id.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn touch(
        &self,
        id: Uuid,
        generation: Uuid,
        active_credential: bool,
    ) -> Result<(), Error> {
        let mut db = self.db.lock().unwrap();
        if !active_credential {
            return ownership::touch(&db, id, generation);
        }
        let (org, _) = self.devices.get(&id).ok_or("unknown fleet device")?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        ownership::touch(&tx, id, generation)?;
        rotation::record_promotion(&tx, id, org, generation)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn owns(&self, id: Uuid, generation: Uuid) -> rusqlite::Result<bool> {
        ownership::current(&self.db.lock().unwrap(), id, generation)
    }

    pub(crate) fn require_owner(&self, id: Uuid, generation: Uuid) -> Result<(), Error> {
        ownership::require(&self.db.lock().unwrap(), id, generation)
    }

    pub fn observe(
        &self,
        id: Uuid,
        generation: Uuid,
        mut status: DeviceStatus,
        snapshot: Option<ConfigReport<Value>>,
    ) -> Result<(), Error> {
        status.link = Link::Online;
        status.observed_at = Some(utc());
        let report = snapshot.and_then(|mut report| {
            let config: Config = serde_json::from_value(report.active_config.clone()).ok()?;
            if !config.valid() {
                return None;
            }
            normalize_preambles(&mut report.active_config).ok()?;
            Some(report)
        });
        let snapshot_json = report.as_ref().map(serde_json::to_string).transpose()?;
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        ownership::require(&tx, id, generation)?;
        tx.execute(
            "UPDATE devices SET status=json_set(?1,'$.management_session_id',?2),
                report=coalesce(?3,report),desired=coalesce(desired,?4) WHERE id=?5",
            params![
                serde_json::to_string(&status)?,
                generation.to_string(),
                snapshot_json,
                report.as_ref().map(|s| s.active_config.to_string()),
                id.to_string()
            ],
        )?;
        if let Some(report) = report.as_ref() {
            reconcile_config_trial(&tx, id, report)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn store_batch(
        &self,
        id: Uuid,
        generation: Uuid,
        body: &Value,
    ) -> Result<Vec<Uuid>, Error> {
        let records = body["records"].as_array().ok_or("missing batch")?;
        if !(1..=wss::MAX_TELEMETRY_RECORDS).contains(&records.len()) {
            return Err("invalid batch size".into());
        }
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        ownership::require(&tx, id, generation)?;
        let mut ids = Vec::new();
        for record in records {
            let key: Uuid = serde_json::from_value(record["record_id"].clone())?;
            let _: Uuid = serde_json::from_value(record["boot_id"].clone())?;
            if record["profile_id"] != "sht30"
                || record["unit_id"] != 1
                || !record["monotonic_ms"].is_u64()
                || !matches!(record["quality"].as_str(), Some("good" | "read_error"))
            {
                return Err("invalid measurement".into());
            }
            let bytes = record.to_string();
            let rows = tx.execute(
                "INSERT OR IGNORE INTO measurements(device,record,payload) VALUES(?,?,?)",
                params![id.to_string(), key.to_string(), &bytes],
            )?;
            if rows == 0 {
                let saved: String = tx.query_row(
                    "SELECT payload FROM measurements WHERE device=? AND record=?",
                    params![id.to_string(), key.to_string()],
                    |r| r.get(0),
                )?;
                if bytes != saved && !same_measurement(&saved, record)? {
                    return Err("measurement ID conflict".into());
                }
            }
            ids.push(key);
        }
        tx.commit()?;
        Ok(ids)
    }
    pub fn reconcile_ota(
        &self,
        id: Uuid,
        generation: Uuid,
        mut report: JobReport,
        require_digest: bool,
    ) -> Result<(), Error> {
        let key = Uuid::parse_str(&report.job_id)?;
        if !matches!(
            report.state,
            JobState::AwaitingImage
                | JobState::Receiving
                | JobState::Staged
                | JobState::Rebooting
                | JobState::Succeeded
                | JobState::Failed
                | JobState::RolledBack
        ) {
            return Err("invalid update state".into());
        }
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        ownership::require(&tx, id, generation)?;
        validate_ota_success(&tx, id, key, &mut report, require_digest)?;
        let result = serde_json::to_value(report)?;
        tx.execute(
            "UPDATE jobs SET state=?,result=? WHERE device=? AND id=? AND kind='firmware_update'
             AND state IN ('applying','unknown_outcome','awaiting_image','receiving','staged','rebooting')",
            params![result["state"].as_str(), result.to_string(), id.to_string(), key.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn offline(&self, id: Uuid, generation: Uuid) -> Result<(), Error> {
        ownership::release(&mut self.db.lock().unwrap(), id, generation)?;
        Ok(())
    }

    pub fn resume_unanswered(
        &self,
        id: Uuid,
        generation: Uuid,
        ota_rebind: bool,
    ) -> Result<(), Error> {
        let (organization, _) = self.devices.get(&id).ok_or("unknown fleet device")?;
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        ownership::require(&tx, id, generation)?;
        tx.execute(
            "UPDATE jobs SET state='queued' WHERE device=? AND durable_dispatch=1
             AND result IS NULL AND expires>? AND state IN ('applying','unknown_outcome')
             AND (? OR coalesce(json_extract(request,'$.download_session_bound'),0)=0)
             AND NOT EXISTS (SELECT 1 FROM rollout_members m
                JOIN rollouts r ON r.organization=m.organization AND r.id=m.rollout
                WHERE m.device=jobs.device AND m.job=jobs.id AND (r.cancelled=1 OR m.organization<>?))",
            params![id.to_string(), now(), ota_rebind, organization],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn next(
        &self,
        id: Uuid,
        generation: Uuid,
        durable: bool,
        ota_rebind: bool,
        connection_wake: bool,
    ) -> Result<Option<Dispatch>, Error> {
        let (organization, _) = self.devices.get(&id).ok_or("unknown fleet device")?;
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        ownership::require(&tx, id, generation)?;
        tx.execute(
            "UPDATE jobs SET state='expired' WHERE device=? AND state='queued' AND expires<=?",
            params![id.to_string(), now()],
        )?;
        let row = {
            let mut select = tx.prepare(
                "SELECT id,wire,request,durable_dispatch FROM jobs
             WHERE device=? AND state='queued' AND (durable_dispatch=0 OR ?)
             AND (? OR coalesce(json_extract(request,'$.download_session_bound'),0)=0)
             AND (? OR wire<>'connection.wake')
             AND coalesce(unixepoch(json_extract(request,'$.not_before')),0)<=unixepoch()
             ORDER BY rowid",
            )?;
            let candidates = select.query_map(
                params![id.to_string(), durable, ota_rebind, connection_wake],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, bool>(3)?,
                    ))
                },
            )?;
            let mut ready = None;
            for candidate in candidates {
                let (key, wire, raw, previously_dispatched) = candidate?;
                if wire != "ota.start"
                    || rollout::may_dispatch(self, &tx, organization, id, &key)
                        .map_err(|_| "could not check firmware rollout state")?
                {
                    ready = Some((key, wire, raw, previously_dispatched));
                    break;
                }
            }
            ready
        };
        let Some((key, wire, raw, previously_dispatched)) = row else {
            tx.commit()?;
            return Ok(None);
        };
        let mut body: Value = serde_json::from_str(&raw)?;
        let mut saved = None;
        let mut download = None;
        if wire == "ota.start" {
            let bound = body["download_session_bound"].as_bool() == Some(true)
                || (!previously_dispatched && ota_rebind);
            if bound || !previously_dispatched {
                let release = body["release_id"]
                    .as_str()
                    .ok_or("missing queued release")?
                    .to_owned();
                let token = Uuid::new_v4();
                if bound {
                    let fields = body.as_object_mut().ok_or("invalid queued update")?;
                    fields.remove("download_token");
                    fields.remove("https_port");
                    body["download_session_bound"] = json!(true);
                    saved = Some(body.to_string());
                }
                body["download_token"] = json!(token);
                body["https_port"] = json!(self.https_port);
                if !bound {
                    // Older firmware fingerprints the full body. A replay
                    // retains its original transport fields and grants no access.
                    saved = Some(body.to_string());
                }
                download = Some(DownloadGrant {
                    job: key.clone(),
                    release,
                    token,
                });
            }
        }
        body["job_id"] = json!(key);
        tx.execute(
            "UPDATE jobs SET state='applying',durable_dispatch=?,request=coalesce(?,request) WHERE device=? AND id=?",
            params![durable, saved, id.to_string(), key],
        )?;
        tx.commit()?;
        Ok(Some(Dispatch {
            message: json!({"v":1,"type":wire,"id":key,"body":body}),
            download,
        }))
    }
    pub fn result(
        &self,
        id: Uuid,
        generation: Uuid,
        mut report: JobReport,
        config_trial_report: bool,
        require_digest: bool,
    ) -> Result<(), Error> {
        let key = Uuid::parse_str(&report.job_id)?;
        // A capable device reports application and completion in an authenticated
        // configuration snapshot once the effective configuration reaches the board.
        let receipt = config_trial_report && report.state == JobState::AwaitingConfirmation;
        let snapshot_only = config_trial_report
            && matches!(
                report.state,
                JobState::Succeeded | JobState::Cancelled | JobState::RolledBack
            );
        let mut db = self.db.lock().unwrap();
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        ownership::require(&tx, id, generation)?;
        validate_ota_success(&tx, id, key, &mut report, require_digest)?;
        let saved = serde_json::to_value(report)?;
        tx.execute(
            "UPDATE jobs SET
               state=CASE WHEN ?1 AND wire='config.apply' THEN state ELSE ?2 END,
               result=CASE WHEN ?1 AND wire='config.apply' THEN '{}' ELSE ?3 END
             WHERE device=?4 AND id=?5
             AND state IN ('applying','unknown_outcome','awaiting_image','receiving','staged','rebooting')
             AND NOT (?6 AND wire='config.apply')",
            params![receipt, saved["state"].as_str(), saved.to_string(), id.to_string(), key.to_string(), snapshot_only],
        )?;
        tx.commit()?;
        Ok(())
    }
}

fn validate_ota_success(
    tx: &Transaction<'_>,
    device: Uuid,
    job: Uuid,
    report: &mut JobReport,
    require_digest: bool,
) -> Result<(), Error> {
    if report.state != JobState::Succeeded || (!require_digest && report.applied_sha256.is_none()) {
        return Ok(());
    }
    // Match the manifest saved with this job, even if the catalogue now has
    // another artifact under the same release ID.
    let pinned: Option<Option<String>> = tx.query_row(
        "SELECT json_extract(request,'$.manifest_jws') FROM jobs
         WHERE device=? AND id=? AND wire='ota.start'
         AND state IN ('applying','unknown_outcome','awaiting_image','receiving','staged','rebooting')",
        params![device.to_string(), job.to_string()],
        |row| row.get(0),
    ).optional()?;
    let Some(pinned) = pinned else {
        return Ok(());
    };
    let expected = pinned
        .as_deref()
        .and_then(ReleaseMetadata::claims)
        .filter(|release| {
            release.sha256.len() == 64
                && release.sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
        });

    let failure = match (report.applied_sha256.as_deref(), expected) {
        (None, _) => "image_digest_missing",
        (Some(_), None) => "image_manifest_unavailable",
        (Some(actual), Some(expected)) if !actual.eq_ignore_ascii_case(&expected.sha256) => {
            "image_digest_mismatch"
        }
        (Some(_), Some(expected))
            if report.applied_version.as_deref() != Some(expected.version.as_str())
                || !matches!(report.active_slot.as_deref(), Some("ota_0" | "ota_1")) =>
        {
            "image_metadata_mismatch"
        }
        _ => return Ok(()),
    };
    report.state = JobState::Failed;
    report.reason = Some(failure.into());
    Ok(())
}

fn reconcile_config_trial(
    tx: &Transaction<'_>,
    device: Uuid,
    report: &ConfigReport<Value>,
) -> Result<(), Error> {
    if let Some(trial) = &report.trial {
        if matches!(trial.state, ConfigTrialState::AwaitingConfirmation)
            && trial.remaining_seconds > 0
            && report.active_revision.checked_add(1) == Some(trial.config_revision)
            && report
                .trial_job_id
                .as_deref()
                .is_none_or(|id| id.eq_ignore_ascii_case(&trial.job_id))
        {
            save_config_trial(
                tx,
                device,
                &trial.job_id,
                trial.config_revision,
                JobState::AwaitingConfirmation,
            )?;
        }
    }

    let Some(outcome) = &report.last_trial else {
        return Ok(());
    };
    if report
        .trial_job_id
        .as_deref()
        .is_some_and(|id| id.eq_ignore_ascii_case(&outcome.job_id))
        || report
            .trial
            .as_ref()
            .is_some_and(|trial| trial.job_id.eq_ignore_ascii_case(&outcome.job_id))
    {
        return Ok(());
    }
    let state = match outcome.state {
        ConfigTrialOutcomeState::Succeeded if report.active_revision == outcome.config_revision => {
            JobState::Succeeded
        }
        ConfigTrialOutcomeState::Cancelled
            if report.active_revision.checked_add(1) == Some(outcome.config_revision) =>
        {
            JobState::Cancelled
        }
        ConfigTrialOutcomeState::RolledBack
            if report.active_revision.checked_add(1) == Some(outcome.config_revision) =>
        {
            JobState::RolledBack
        }
        _ => return Ok(()),
    };
    save_config_trial(tx, device, &outcome.job_id, outcome.config_revision, state)
}

fn save_config_trial(
    tx: &Transaction<'_>,
    device: Uuid,
    job: &str,
    revision: u32,
    state: JobState,
) -> Result<(), Error> {
    if !wss::uuid(job) {
        return Ok(());
    }
    let job = Uuid::parse_str(job)?;
    let Some(base) = revision.checked_sub(1).filter(|_| !job.is_nil()) else {
        return Ok(());
    };
    let mut report = JobReport::new(job.to_string(), state);
    report.config_revision = Some(revision);
    let result = serde_json::to_value(report)?;
    tx.execute(
        "UPDATE jobs SET state=?1,result=?2
         WHERE device=?3 AND id=?4 AND wire='config.apply'
         AND state IN ('applying','unknown_outcome','awaiting_confirmation')
         AND json_extract(request,'$.base_revision')=?5",
        params![
            result["state"].as_str(),
            result.to_string(),
            device.to_string(),
            job.to_string(),
            base
        ],
    )?;
    Ok(())
}

#[derive(Deserialize)]
struct Page {
    limit: Option<usize>,
    cursor: Option<Uuid>,
}
impl Page {
    fn limit(&self) -> Result<usize, Denied> {
        let limit = self.limit.unwrap_or(50);
        if !(1..=100).contains(&limit) {
            return Err(Denied(400, "invalid_page"));
        }
        Ok(limit)
    }
}
fn same_measurement(saved: &str, record: &Value) -> Result<bool, serde_json::Error> {
    let mut before: Value = serde_json::from_str(saved)?;
    let mut after = record.clone();
    if let (Some(before), Some(after)) = (before.as_object_mut(), after.as_object_mut()) {
        // ESP-IDF cJSON printed integral readings as integers. A Rust sender
        // can retransmit the same queued sample as 50.0 after an upgrade.
        for key in ["temperature_c", "humidity_percent"] {
            let previous = before.get(key).and_then(Value::as_f64);
            if previous.is_some() && previous == after.get(key).and_then(Value::as_f64) {
                before.remove(key);
                after.remove(key);
            }
        }
    }
    Ok(before == after)
}

async fn list(State(f): State<Shared>, h: HeaderMap, Query(p): Query<Page>) -> Reply {
    let c = f.claims(&h, "gateway.read")?;
    let limit = p.limit()?;
    let mut ids = f
        .devices
        .iter()
        .filter(|(id, (org, _))| {
            org == &c.organization && p.cursor.is_none_or(|after| **id > after)
        })
        .map(|(id, _)| *id)
        .collect::<Vec<_>>();
    ids.sort();
    let more = ids.len() > limit;
    ids.truncate(limit);
    let items = ids
        .iter()
        .map(|id| f.status(*id))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(private_json(
        json!({"items":items,"next_cursor":if more{ids.last().copied()}else{None}}),
    ))
}
async fn device(State(f): State<Shared>, Path(id): Path<Uuid>, h: HeaderMap) -> Reply {
    f.authorize(&h, id, "gateway.read")?;
    Ok(private_json(f.status(id)?))
}
async fn config(State(f): State<Shared>, Path(id): Path<Uuid>, h: HeaderMap) -> Reply {
    f.authorize(&h, id, "gateway.read")?;
    let (rev, desired, reported): (u32, Option<String>, Option<String>) =
        f.db.lock().unwrap().query_row(
            "SELECT revision,desired,report FROM devices WHERE id=?",
            [id.to_string()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
    let desired = desired.ok_or(Denied(409, "device_has_not_reported_config"))?;
    let mut desired = parse(&desired)?;
    normalize_preambles(&mut desired).map_err(|_| Denied(503, "storage"))?;
    let mut reported = reported.as_deref().map(parse).transpose()?;
    if let Some(active) = reported
        .as_mut()
        .and_then(|report| report.get_mut("active_config"))
    {
        normalize_preambles(active).map_err(|_| Denied(503, "storage"))?;
    }
    Ok((
        [("etag", format!("\"{rev}\""))],
        Json(json!({"desired_revision":rev,"desired_config":desired,"reported":reported})),
    )
        .into_response())
}
fn enqueue(
    f: &Fleet,
    id: Uuid,
    h: &HeaderMap,
    body: Value,
    wire: &str,
    kind: &str,
    actor: &str,
) -> Reply {
    let key = header(h, "idempotency-key")
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(Denied(400, "invalid_idempotency_key"))?
        .to_string();
    let ttl = body["expires_at"]
        .as_str()
        .and_then(gateway_protocol::deadline::parse)
        .ok_or(Denied(422, "invalid_deadline"))?;
    let base = if wire == "config.apply" {
        Some(
            header(h, "if-match")
                .ok_or(Denied(428, "precondition_required"))?
                .to_owned(),
        )
    } else {
        None
    };
    let original = json!([wire, base, body]).to_string();
    let mut db = f.db.lock().unwrap();
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let prior: Option<(String, String)> = tx
        .query_row(
            "SELECT original,state FROM jobs WHERE device=? AND id=?",
            params![id.to_string(), key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((old, state)) = prior {
        if old != original {
            return Err(Denied(409, "idempotency_conflict"));
        }
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({"job_id":key,"kind":kind,"state":state})),
        )
            .into_response());
    }
    let received_at = now();
    if !gateway_protocol::deadline::is_live(ttl, received_at) {
        return Err(Denied(422, "invalid_deadline"));
    }
    let mut cmd = body.clone();
    let mut artifact_sha256 = None;
    if wire == "ota.start" {
        let artifact = f
            .artifacts
            .get(body["release_id"].as_str().unwrap_or(""))
            .ok_or(Denied(422, "unknown_release"))?;
        if f.require_signed_releases && artifact.metadata.is_none() {
            return Err(Denied(422, "unverified_release"));
        }
        if let Some(expected) = body.get("expected_sha256") {
            require_release_digest(
                artifact,
                expected
                    .as_str()
                    .ok_or(Denied(422, "invalid_release_digest"))?,
            )?;
        }
        ensure_update_available(&tx, id, received_at)?;
        cmd = ota_request(&body, artifact);
        artifact_sha256 = Some(artifact.sha256.as_str());
    }
    if let Some(tag) = base {
        normalize_preambles(&mut cmd["config"]).map_err(|_| Denied(422, "invalid_config"))?;
        let rev: u32 = tx.query_row(
            "SELECT revision FROM devices WHERE id=?",
            [id.to_string()],
            |r| r.get(0),
        )?;
        if tag != format!("\"{rev}\"") {
            return Err(Denied(412, "stale_revision"));
        }
        let next = rev
            .checked_add(1)
            .ok_or(Denied(409, "revision_exhausted"))?;
        tx.execute(
            "UPDATE devices SET revision=?,desired=? WHERE id=?",
            params![next, cmd["config"].to_string(), id.to_string()],
        )?;
        cmd["desired_revision"] = json!(next);
    }
    tx.execute("INSERT INTO jobs(device,id,wire,kind,actor,original,request,state,expires,artifact_sha256) VALUES(?,?,?,?,?,?,?,'queued',?,?)",
        params![id.to_string(),key,wire,kind,actor,original,cmd.to_string(),ttl,artifact_sha256])?;
    tx.commit()?;
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({"job_id":key,"kind":kind,"state":"queued"})),
    )
        .into_response())
}

fn ensure_update_available(tx: &Transaction<'_>, id: Uuid, received_at: i64) -> Result<(), Denied> {
    let unresolved: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM jobs WHERE device=?1 AND wire='ota.start'
         AND (state IN ('applying','awaiting_image','receiving','staged','rebooting','unknown_outcome')
              OR (state='queued' AND expires>?2)))",
        params![id.to_string(), received_at],
        |row| row.get(0),
    )?;
    if unresolved {
        return Err(Denied(409, "update_in_progress"));
    }
    Ok(())
}

fn ota_request(body: &Value, artifact: &Artifact) -> Value {
    let mut request = json!({"release_id": body["release_id"], "expires_at": body["expires_at"],
                            "manifest_jws": artifact.manifest});
    if let Some(not_before) = body.get("not_before") {
        request["not_before"] = not_before.clone();
    }
    request
}
async fn schedule(
    State(f): State<Shared>,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Reply {
    let c = f.authorize(&h, id, "gateway.update")?;
    if let Some(val) = body.get("not_before") {
        let first = val
            .as_str()
            .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
            .ok_or(Denied(422, "invalid_window"))?;
        let last = body["expires_at"]
            .as_str()
            .and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
            .ok_or(Denied(422, "invalid_window"))?;
        if first >= last {
            return Err(Denied(422, "invalid_window"));
        }
    }
    enqueue(&f, id, &h, body, "ota.start", "firmware_update", &c.sub)
}
async fn list_releases(State(f): State<Shared>, Path(id): Path<Uuid>, h: HeaderMap) -> Reply {
    f.authorize(&h, id, "gateway.update")?;
    let status = f.status(id)?;
    let Some(revision) = status["hw_revision"]
        .as_str()
        .filter(|revision| !revision.is_empty() && *revision != "unknown")
    else {
        return Ok(private_json(json!({"items":[]})));
    };
    let mut items = f
        .artifacts
        .values()
        .filter_map(|artifact| artifact.metadata.as_ref())
        .filter(|release| {
            release
                .hw_revisions
                .iter()
                .any(|supported| supported == revision)
        })
        .collect::<Vec<_>>();
    items.sort_unstable_by(|a, b| a.release_id.cmp(&b.release_id));
    Ok(private_json(json!({"items":items})))
}

async fn download(
    State(f): State<Shared>,
    Path(release): Path<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    h: HeaderMap,
) -> Reply {
    let token = header(&h, "authorization")
        .and_then(|s| s.strip_prefix("Bearer "))
        .and_then(|s| Uuid::parse_str(s).ok())
        .ok_or(Denied(401, "release_token_required"))?;
    let (stopped, expires, pinned_manifest, pinned_digest, device, generation) = {
        let owners = f.sessions.lock().unwrap();
        let (device, session, grant) = owners
            .iter()
            .find_map(|(id, session)| {
                let grant = session.download.as_ref()?;
                (grant.token == token && grant.release == release).then_some((id, session, grant))
            })
            .ok_or(Denied(403, "release_denied"))?;
        if session.ingress == crate::registry::Ingress::RouterVpn && session.peer != peer.ip() {
            return Err(Denied(403, "release_denied"));
        }
        let db = f.db.lock().unwrap();
        if !ownership::current(&db, *device, session.generation)? {
            return Err(Denied(403, "release_denied"));
        }
        let (expires, pinned_manifest, pinned_digest): (i64, Option<String>, Option<String>) = db.query_row(
            "SELECT expires,json_extract(request,'$.manifest_jws'),artifact_sha256 FROM jobs
             WHERE device=? AND id=? AND wire='ota.start'
             AND expires>? AND state IN ('applying','awaiting_image','receiving','unknown_outcome')",
            params![device.to_string(), grant.job, now()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).optional()?.ok_or(Denied(403, "release_denied"))?;
        (
            session.stop.subscribe(),
            expires,
            pinned_manifest,
            pinned_digest,
            *device,
            session.generation,
        )
    };
    let art = f
        .artifacts
        .get(&release)
        .ok_or(Denied(404, "unknown_release"))?;
    if pinned_manifest.as_deref() != Some(art.manifest.as_str()) {
        return Err(Denied(409, "release_artifact_changed"));
    }
    // Older jobs may only have the signed manifest. Use its digest when available.
    let digest = pinned_digest
        .or_else(|| ReleaseMetadata::claims(&art.manifest).map(|release| release.sha256));
    if digest.is_some_and(|sha256| !sha256.eq_ignore_ascii_case(&art.sha256)) {
        return Err(Denied(409, "release_artifact_changed"));
    }
    if f.require_signed_releases && art.metadata.is_none() {
        return Err(Denied(422, "unverified_release"));
    }
    Ok((
        [
            ("content-type", "application/octet-stream".to_owned()),
            ("cache-control", "private, no-store".to_owned()),
            ("content-length", art.image.len().to_string()),
        ],
        Body::from_stream(release_chunks(
            art.image.clone(),
            stopped,
            expires,
            move || f.owns(device, generation).unwrap_or(false),
        )),
    )
        .into_response())
}

fn release_chunks(
    image: Bytes,
    stopped: tokio::sync::watch::Receiver<bool>,
    expires: i64,
    authorized: impl Fn() -> bool + Send + 'static,
) -> impl futures_util::Stream<Item = io::Result<Bytes>> {
    // Keep ESP-IDF's fixed content length. If the controlling session ends,
    // stop generating chunks and let the device reject the incomplete image.
    futures_util::stream::unfold((image, 0, stopped), move |(image, start, stopped)| {
        let current = authorized();
        async move {
            let len = image.len();
            if start == len {
                return None;
            }
            if !current || *stopped.borrow() || stopped.has_changed().is_err() || now() >= expires {
                return Some((
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "OTA download authorization ended",
                    )),
                    (image, len, stopped),
                ));
            }
            let end = (start + 16 * 1024).min(len);
            Some((Ok(image.slice(start..end)), (image, end, stopped)))
        }
    })
}
async fn put_config(
    State(f): State<Shared>,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Reply {
    let c = f.authorize(&h, id, "gateway.configure")?;
    if body["config"].to_string().len() > MAX_CONFIG_JSON_BYTES {
        return Err(Denied(413, "config_too_large"));
    }
    let config = serde_json::from_value::<Config>(body["config"].clone())
        .map_err(|_| Denied(422, "invalid_config"))?;
    if body["base_revision"]
        .as_u64()
        .is_none_or(|i| i > u32::MAX.into())
        || !config.valid()
    {
        return Err(Denied(422, "invalid_config"));
    }
    if f.registry.lock().unwrap().vpn_only(id) != Some(config.relay.requires_vpn()) {
        return Err(Denied(422, "unsupported_policy"));
    }
    enqueue(&f, id, &h, body, "config.apply", "config", &c.sub)
}
async fn command(
    State(f): State<Shared>,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    Json(body): Json<Value>,
) -> Reply {
    let (scope, wire, kind) = match body["kind"].as_str() {
        Some("diagnostics.collect") => ("gateway.diagnose", "diagnostics.collect", "diagnostics"),
        Some("config.confirm") => ("gateway.configure", "config.confirm", "config"),
        Some("config.cancel") => ("gateway.configure", "config.cancel", "config"),
        Some("connection.wake") => ("gateway.configure", "connection.wake", "connection"),
        _ => return Err(Denied(422, "unsupported_command")),
    };
    let c = f.authorize(&h, id, scope)?;
    if kind == "config"
        && (body["target_job_id"]
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok())
            .is_none()
            || !body["config_revision"].is_u64())
    {
        return Err(Denied(422, "invalid_target"));
    }
    if kind == "connection" {
        let valid_profile = body["profile"]
            .as_u64()
            .and_then(|value| u8::try_from(value).ok())
            .and_then(wss::connection_index)
            .is_some();
        let valid_revision = body["config_revision"]
            .as_u64()
            .is_some_and(|value| value <= u64::from(u32::MAX));
        if !valid_profile || !valid_revision {
            return Err(Denied(422, "invalid_target"));
        }
        let expires = body["expires_at"]
            .as_str()
            .and_then(gateway_protocol::deadline::parse)
            .ok_or(Denied(422, "invalid_deadline"))?;
        if expires > now().saturating_add(gateway_core::connection::MAX_WAKE_SECONDS) {
            return Err(Denied(422, "invalid_deadline"));
        }
    }
    enqueue(&f, id, &h, body, wire, kind, &c.sub)
}
async fn lookup(
    State(f): State<Shared>,
    Path((id, key)): Path<(Uuid, Uuid)>,
    h: HeaderMap,
) -> Reply {
    let claims = f.authorize(&h, id, "gateway.read")?;
    let db = f.db.lock().unwrap();
    db.execute(
        "UPDATE jobs SET state='expired' WHERE device=? AND id=? AND state='queued' AND expires<=?
         AND NOT EXISTS(SELECT 1 FROM rollout_members m WHERE m.device=jobs.device AND m.job=jobs.id AND m.organization<>?)",
        params![id.to_string(), key.to_string(), now(), claims.organization],
    )?;
    let (kind, state, result): (String, String, Option<String>) = db
        .query_row(
            "SELECT kind,state,result FROM jobs WHERE device=? AND id=?
             AND NOT EXISTS(SELECT 1 FROM rollout_members m WHERE m.device=jobs.device AND m.job=jobs.id AND m.organization<>?)",
            params![id.to_string(), key.to_string(), claims.organization],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or(Denied(404, "unknown_job"))?;
    let response = job_view(key.to_string(), kind, state, result, &claims)?;
    Ok(private_json(response))
}

fn private_json(response: impl Serialize) -> Response {
    ([("cache-control", "private, no-store")], Json(response)).into_response()
}

fn job_view(
    id: String,
    kind: String,
    state: String,
    result: Option<String>,
    claims: &Claims,
) -> Result<serde_json::Map<String, Value>, Denied> {
    let mut response = result
        .as_deref()
        .map(serde_json::from_str::<serde_json::Map<String, Value>>)
        .transpose()
        .map_err(|_| Denied(503, "storage"))?
        .unwrap_or_default();
    if kind != "diagnostics" || !claims.has_scope("gateway.diagnose") {
        response.remove("events");
        response.remove("diagnostics");
    }
    response.insert("job_id".into(), json!(id));
    response.insert("kind".into(), json!(kind));
    response.insert("state".into(), json!(state));
    Ok(response)
}

async fn list_jobs(
    State(f): State<Shared>,
    Path(id): Path<Uuid>,
    h: HeaderMap,
    Query(page): Query<Page>,
) -> Reply {
    let claims = f.authorize(&h, id, "gateway.read")?;
    let limit = page.limit()?;
    let id = id.to_string();
    let db = f.db.lock().unwrap();
    let before: Option<i64> = match page.cursor {
        Some(cursor) => Some(
            db.query_row(
                "SELECT rowid FROM jobs WHERE device=? AND id=?
                 AND NOT EXISTS(SELECT 1 FROM rollout_members m WHERE m.device=jobs.device AND m.job=jobs.id AND m.organization<>?)",
                params![&id, cursor.to_string(), claims.organization],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(Denied(400, "invalid_cursor"))?,
        ),
        None => None,
    };
    let mut statement = db.prepare_cached(
        "SELECT id,kind,CASE WHEN state='queued' AND expires<=?2 THEN 'expired' ELSE state END,result
         FROM jobs WHERE device=?1 AND (?3 IS NULL OR rowid < ?3)
         AND NOT EXISTS(SELECT 1 FROM rollout_members m WHERE m.device=jobs.device AND m.job=jobs.id AND m.organization<>?5)
         ORDER BY rowid DESC LIMIT ?4",
    )?;
    let mut rows = statement.query(params![id, now(), before, limit + 1, claims.organization])?;
    let mut items = Vec::new();
    let mut last_id = None;
    let mut next_cursor = None;
    while let Some(row) = rows.next()? {
        if items.len() == limit {
            next_cursor = last_id;
            break;
        }
        let job_id: String = row.get(0)?;
        last_id = Some(job_id.clone());
        items.push(job_view(
            job_id,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            &claims,
        )?);
    }
    Ok(private_json(
        json!({"items":items,"next_cursor":next_cursor}),
    ))
}

pub(crate) struct TlsInputs<'a> {
    pub cert: &'a str,
    pub key: &'a str,
    pub verifier: ClientTrust,
    pub renewal: tokio_rustls::TlsAcceptor,
    pub vpn_addr: Option<IpAddr>,
}

pub async fn start(
    path: &str,
    tls: TlsInputs<'_>,
    registry: Registry,
    sessions: crate::Sessions,
) -> Result<Shared, Error> {
    let opts: Options = serde_json::from_slice(&fs::read(path)?)?;
    let ingress = if let Some(ip) = tls.vpn_addr {
        if opts.listen.ip() != ip
            || opts
                .certificate_renew_listen
                .is_some_and(|renew| renew.ip() != ip)
        {
            return Err(
                "VPN relay HTTPS and mTLS renewal must bind its private IPv4 address".into(),
            );
        }
        crate::registry::Ingress::RouterVpn
    } else {
        crate::registry::Ingress::Direct
    };
    let mut db = Connection::open(&opts.database)?;
    let node = opts.relay_node.unwrap_or_else(|| "default".into());
    if node.is_empty()
        || node.len() > 64
        || !node
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err("invalid relay_node".into());
    }
    db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
       CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,status TEXT NOT NULL,revision INTEGER NOT NULL DEFAULT 0,desired TEXT,report TEXT);
       CREATE TABLE IF NOT EXISTS measurements(device TEXT,record TEXT,payload TEXT NOT NULL,PRIMARY KEY(device,record));
       CREATE TABLE IF NOT EXISTS jobs(device TEXT NOT NULL,id TEXT NOT NULL,wire TEXT,kind TEXT,actor TEXT,original TEXT,request TEXT,state TEXT,expires INTEGER,result TEXT,durable_dispatch INTEGER NOT NULL DEFAULT 0,artifact_sha256 TEXT,PRIMARY KEY(device,id));
       CREATE INDEX IF NOT EXISTS job_history_device ON jobs(device);")?;
    ownership::setup(&mut db, &node)?;
    rollout::init(&db)?;
    if opts.enrollment_enabled {
        enrollment::init(&db)?;
    }
    // Every relay using the shared database can receive the post-rotation WSS
    // reconnect, even when only the designated node terminates renewal HTTPS.
    rotation::init(&mut db)?;
    let migration = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    for (column, alter) in [
        (
            "durable_dispatch",
            "ALTER TABLE jobs ADD COLUMN durable_dispatch INTEGER NOT NULL DEFAULT 0",
        ),
        (
            "artifact_sha256",
            "ALTER TABLE jobs ADD COLUMN artifact_sha256 TEXT",
        ),
    ] {
        let present: bool = migration.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('jobs') WHERE name=?)",
            [column],
            |row| row.get(0),
        )?;
        if !present {
            migration.execute(alter, [])?;
        }
    }
    migration.commit()?;
    let mut devices = HashMap::new();
    {
        let units = registry.lock().unwrap();
        for u in units.entries() {
            devices.insert(u.device_id, (u.organization.clone(), u.serial.clone()));
            let status = json!({"device_id":u.device_id,"serial":u.serial,"fw_version":"unknown","hw_revision":"unknown","link":"offline","observed_at":null,"time_quality":"unknown","ports":{"rs232":empty_port(),"rs485":empty_port()}});
            db.execute(
                "INSERT OR IGNORE INTO devices(id,status) VALUES(?,?)",
                params![u.device_id.to_string(), status.to_string()],
            )?;
        }
    }
    let meteor_lines = meteor::load(opts.meteor_lines, &devices)?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    validation.set_audience(&[opts.audience]);
    validation.set_issuer(std::slice::from_ref(&opts.issuer));
    validation.validate_nbf = true;
    validation.leeway = 5;
    let listener = std::net::TcpListener::bind(opts.listen)?;
    let release_keys = [opts.release_public_pem, opts.release_next_public_pem]
        .into_iter()
        .flatten()
        .map(|path| -> Result<DecodingKey, Error> {
            Ok(DecodingKey::from_ec_pem(&fs::read(path)?)?)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let require_signed_releases = !release_keys.is_empty();
    let mut artifacts = HashMap::new();
    for (id, paths) in opts.releases {
        let image = fs::read(paths.image)?;
        let jws = fs::read_to_string(paths.manifest)?;
        if !manifest::release_id_valid(&id)
            || image.is_empty()
            || image.len() > 4194304
            || jws.len() > 8192
        {
            return Err("invalid release".into());
        }
        let digest = ring::digest::digest(&ring::digest::SHA256, &image);
        let metadata =
            ReleaseMetadata::verified(&id, jws.trim(), image.len(), digest.as_ref(), &release_keys);
        if require_signed_releases && metadata.is_none() {
            eprintln!("release {id} excluded from catalogue: invalid signed manifest or image");
        }
        artifacts.insert(
            id,
            Artifact {
                image: image.into(),
                manifest: jws.trim().into(),
                sha256: hex(digest.as_ref()),
                metadata,
            },
        );
    }
    let f = Arc::new(Fleet {
        artifacts,
        require_signed_releases,
        https_port: listener.local_addr()?.port(),
        sessions,
        ingress,
        registry: registry.clone(),
        devices,
        enrollment: (opts.enrollment_enabled || opts.certificate_renew_listen.is_some()).then_some(
            enrollment::Enrollment {
                registry,
                verifier: tls.verifier,
            },
        ),
        db: Mutex::new(db),
        node,
        meteor_lines,
        validation,
        key: DecodingKey::from_rsa_pem(&fs::read(opts.issuer_public_pem)?)?,
    });
    let fleet_api = Router::new()
        .route("/api/v1/devices", get(list))
        .route("/api/v1/devices/{id}", get(device))
        .route("/api/v1/devices/{id}/config", get(config).put(put_config))
        .route("/api/v1/devices/{id}/commands", post(command))
        .route("/api/v1/devices/{id}/updates", post(schedule))
        .route("/api/v1/devices/{id}/releases", get(list_releases))
        .route("/api/v1/devices/{id}/jobs", get(list_jobs))
        .route("/api/v1/devices/{id}/jobs/{job}", get(lookup))
        .merge(rollout::routes())
        .merge(if opts.enrollment_enabled {
            enrollment::operator_routes()
        } else {
            Router::new()
        })
        .merge(if opts.certificate_renew_listen.is_some() {
            rotation::operator_routes()
        } else {
            Router::new()
        })
        .layer(DefaultBodyLimit::max(16384))
        .with_state(f.clone());
    let fleet_api = match opts.console {
        Some(options) => match crate::console::Console::start(f.clone(), opts.issuer, options) {
            Ok(console) => console.mount(fleet_api),
            Err(error) => {
                eprintln!("Fleet console unavailable: {error}");
                fleet_api
            }
        },
        None => fleet_api,
    };
    let device_api = Router::new()
        .route(
            "/api/v1/devices/{id}/ports/{port}/stream",
            get(crate::meter::stream),
        )
        .route(
            "/api/v1/devices/{id}/ports/{port}/exchange",
            post(crate::meter::exchange),
        )
        .route("/device/v1/releases/{release}/image", get(download))
        .merge(meteor::routes())
        .merge(if opts.enrollment_enabled {
            enrollment::device_routes()
        } else {
            Router::new()
        })
        .layer(DefaultBodyLimit::max(16384))
        .with_state(f.clone());
    let routes = fleet_api.merge(device_api);
    let https = RustlsConfig::from_pem_file(tls.cert, tls.key).await?;

    eprintln!("fleet {}", listener.local_addr()?);
    if let Some(address) = opts.certificate_renew_listen {
        rotation::listen(address, tls.renewal, f.clone())?;
    }
    let cleanup = f.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            tick.tick().await;
            let result = ownership::reap(&mut cleanup.db.lock().unwrap());
            if let Err(error) = result {
                eprintln!("fleet session cleanup failed: {error}");
            }
        }
    });
    let server = axum_server::from_tcp_rustls(listener, https)?;
    tokio::spawn(async move {
        if let Err(e) = server
            .serve(routes.into_make_service_with_connect_info::<SocketAddr>())
            .await
        {
            eprintln!("fleet server ended: {e}");
        }
    });
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;
    use tokio::sync::watch;

    #[test]
    fn normalizes_previous_preamble_without_rewriting_other_fields() {
        let mut config = serde_json::to_value(Config::bench("relay.test", 443)).unwrap();
        config["connections"] = json!([{
            "enabled": true, "port": "rs232", "protocol": "raw",
            "utc_hours": [],
            "transport": {"mode": "client", "addresses": [{"host": "relay.test", "port": 4201}]}
        }]);
        let mut expected = config.clone();
        config["connections"][0][PREVIOUS_SERIAL_HEX_KEY] = json!({
            "serial_number": 0x87654321_u32,
            "custom_id_hex": "AB".repeat(16),
        });
        expected["connections"][0]["identification_hex"] =
            json!(format!("21436587{}{}", "ab".repeat(16), "00".repeat(16)));

        normalize_preambles(&mut config).unwrap();
        assert_eq!(config, expected);
        normalize_preambles(&mut config).unwrap();
        assert_eq!(config, expected);
    }

    #[tokio::test]
    async fn image_stream_interrupts_on_revocation_and_disconnect() {
        for revoked in [true, false] {
            let (stop, open) = watch::channel(false);
            let stream = release_chunks(Bytes::from(vec![0; 32 * 1024]), open, i64::MAX, || true);
            tokio::pin!(stream);
            assert_eq!(stream.next().await.unwrap().unwrap().len(), 16 * 1024);
            if revoked {
                stop.send(true).unwrap();
            } else {
                drop(stop);
            }
            assert_eq!(
                stream.next().await.unwrap().unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert!(stream.next().await.is_none());
        }
    }

    #[tokio::test]
    async fn image_stream_yields_no_bytes_after_deadline() {
        let (_stop, open) = watch::channel(false);
        let stream = release_chunks(Bytes::from_static(b"image"), open, now(), || true);
        tokio::pin!(stream);
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(stream.next().await.is_none());
    }
}
