//! Operator-approved firmware waves. Child jobs use the ordinary OTA path.
use super::{
    ensure_update_available, header, now, ota_request, parse, private_json, require_release_digest,
    utc, Artifact, Denied, Fleet, Page, ReleaseMetadata, Reply, Shared,
};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use gateway_protocol::deadline;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use uuid::Uuid;

const MAX_WAVES: usize = 8;
const MAX_DEVICES: usize = 64;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/v1/rollouts", get(list).post(create))
        .route("/api/v1/rollouts/{id}", get(detail))
        .route("/api/v1/rollouts/{id}/advance", post(advance))
        .route("/api/v1/rollouts/{id}/cancel", post(cancel))
}

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS rollouts(
            organization TEXT NOT NULL, id TEXT NOT NULL, release TEXT NOT NULL,
            version TEXT NOT NULL, manifest TEXT NOT NULL, active_wave INTEGER NOT NULL,
            cancelled INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
            PRIMARY KEY(organization,id));
         CREATE TABLE IF NOT EXISTS rollout_members(
            organization TEXT NOT NULL, rollout TEXT NOT NULL, wave INTEGER NOT NULL,
            device TEXT NOT NULL, job TEXT,
            PRIMARY KEY(organization,rollout,device));
         CREATE UNIQUE INDEX IF NOT EXISTS rollout_member_job ON rollout_members(device,job) WHERE job IS NOT NULL;
         CREATE TABLE IF NOT EXISTS rollout_events(
            organization TEXT NOT NULL, rollout TEXT NOT NULL, operation TEXT NOT NULL,
            action TEXT NOT NULL, actor TEXT NOT NULL, at TEXT NOT NULL,
            wave INTEGER, request TEXT NOT NULL,
            PRIMARY KEY(organization,rollout,operation));",
    )
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Create {
    release_id: String,
    waves: Vec<Vec<Uuid>>,
    expires_at: String,
    #[serde(
        default,
        deserialize_with = "read_expected_digest",
        skip_serializing_if = "Option::is_none"
    )]
    expected_sha256: Option<String>,
}

fn read_expected_digest<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(input).map(Some)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Advance {
    wave: u8,
    expires_at: String,
}

struct Rollout {
    release: String,
    version: String,
    manifest: String,
    active_wave: u8,
    cancelled: bool,
    created_at: String,
}

#[derive(Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum RolloutState {
    Running,
    AwaitingApproval,
    Blocked,
    Completed,
    Cancelled,
}

#[derive(Serialize)]
struct View {
    rollout_id: Uuid,
    release_id: String,
    version: String,
    active_wave: u8,
    state: RolloutState,
    created_at: String,
    waves: Vec<Wave>,
    audit: Vec<Audit>,
}

#[derive(Serialize)]
struct Wave {
    wave: u8,
    devices: Vec<Member>,
}

#[derive(Serialize)]
struct Member {
    device_id: Uuid,
    serial: String,
    job_id: Option<String>,
    state: String,
    confirmed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    applied_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    applied_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_slot: Option<String>,
}

#[derive(Serialize)]
struct Audit {
    action: String,
    actor: String,
    at: String,
    wave: Option<u8>,
}

fn idempotency(headers: &HeaderMap) -> Result<Uuid, Denied> {
    header(headers, "idempotency-key")
        .and_then(|text| Uuid::parse_str(text).ok())
        .ok_or(Denied(400, "invalid_idempotency_key"))
}

fn valid_deadline(expires_at: &str, time: i64) -> Result<i64, Denied> {
    deadline::parse(expires_at)
        .filter(|expires| deadline::is_live(*expires, time))
        .ok_or(Denied(422, "invalid_deadline"))
}

fn rollout(db: &Connection, org: &str, id: Uuid) -> Result<Rollout, Denied> {
    db.query_row(
        "SELECT release,version,manifest,active_wave,cancelled,created_at FROM rollouts
         WHERE organization=? AND id=?",
        params![org, id.to_string()],
        |r| {
            Ok(Rollout {
                release: r.get(0)?,
                version: r.get(1)?,
                manifest: r.get(2)?,
                active_wave: r.get(3)?,
                cancelled: r.get(4)?,
                created_at: r.get(5)?,
            })
        },
    )
    .optional()?
    .ok_or(Denied(404, "unknown_rollout"))
}

fn inspect(
    f: &Fleet,
    db: &Connection,
    org: &str,
    id: Uuid,
    record: &Rollout,
) -> Result<View, Denied> {
    // The campaign retains the signed manifest that was verified at creation,
    // independent of subsequent changes to the release catalogue.
    let expected = ReleaseMetadata::claims(&record.manifest).ok_or(Denied(503, "storage"))?;
    let mut rows = db.prepare(
        "SELECT m.wave,m.device,m.job,j.state,j.expires,j.result FROM rollout_members m
         LEFT JOIN jobs j ON j.device=m.device AND j.id=m.job
         WHERE m.organization=? AND m.rollout=? ORDER BY m.wave,m.device",
    )?;
    let mut rows = rows.query(params![org, id.to_string()])?;
    let mut waves: Vec<Wave> = Vec::new();
    while let Some(row) = rows.next()? {
        let wave: u8 = row.get(0)?;
        let device =
            Uuid::parse_str(&row.get::<_, String>(1)?).map_err(|_| Denied(503, "storage"))?;
        let (_, serial) = f
            .devices
            .get(&device)
            .filter(|(owner, _)| owner == org)
            .ok_or(Denied(404, "unknown_rollout"))?;
        let job_id: Option<String> = row.get(2)?;
        let state: Option<String> = row.get(3)?;
        let state = match state.as_deref() {
            None if job_id.is_some() => return Err(Denied(503, "storage")),
            None if record.cancelled => "cancelled",
            None => "held",
            Some("queued") if row.get::<_, i64>(4)? <= now() => "expired",
            Some(value) => value,
        };
        let result = row
            .get::<_, Option<String>>(5)?
            .as_deref()
            .map(parse)
            .transpose()?;
        let version = result
            .as_ref()
            .and_then(|result| result["applied_version"].as_str());
        let slot = result
            .as_ref()
            .and_then(|result| result["active_slot"].as_str());
        let sha256 = result
            .as_ref()
            .and_then(|result| result["applied_sha256"].as_str());
        if waves.last().is_none_or(|last| last.wave != wave) {
            waves.push(Wave {
                wave,
                devices: Vec::new(),
            });
        }
        waves.last_mut().expect("wave exists").devices.push(Member {
            device_id: device,
            serial: serial.clone(),
            job_id,
            state: state.to_owned(),
            confirmed: state == "succeeded"
                && version == Some(record.version.as_str())
                && matches!(slot, Some("ota_0" | "ota_1"))
                && sha256.is_none_or(|sha| sha.eq_ignore_ascii_case(&expected.sha256)),
            applied_version: version.map(str::to_owned),
            applied_sha256: sha256.map(str::to_owned),
            active_slot: slot.map(str::to_owned),
        });
    }
    let active = waves
        .iter()
        .find(|wave| wave.wave == record.active_wave)
        .ok_or(Denied(503, "storage"))?;
    let state = if record.cancelled {
        RolloutState::Cancelled
    } else if active.devices.iter().all(|device| device.confirmed) {
        if usize::from(active.wave) == waves.len() {
            RolloutState::Completed
        } else {
            RolloutState::AwaitingApproval
        }
    } else if active.devices.iter().any(|device| {
        !device.confirmed
            && !matches!(
                device.state.as_str(),
                "queued" | "applying" | "awaiting_image" | "receiving" | "staged" | "rebooting"
            )
    }) {
        RolloutState::Blocked
    } else {
        RolloutState::Running
    };
    let mut events = db.prepare(
        "SELECT action,actor,at,wave FROM rollout_events WHERE organization=? AND rollout=? ORDER BY rowid",
    )?;
    let audit = events
        .query_map(params![org, id.to_string()], |row| {
            Ok(Audit {
                action: row.get(0)?,
                actor: row.get(1)?,
                at: row.get(2)?,
                wave: row.get(3)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(View {
        rollout_id: id,
        release_id: record.release.clone(),
        version: record.version.clone(),
        active_wave: record.active_wave,
        state,
        created_at: record.created_at.clone(),
        waves,
        audit,
    })
}

fn matches_event(
    db: &Connection,
    org: &str,
    id: Uuid,
    operation: Uuid,
    action: &str,
    request: &str,
) -> Result<bool, Denied> {
    let previous: Option<(String,String)> = db.query_row(
        "SELECT action,request FROM rollout_events WHERE organization=? AND rollout=? AND operation=?",
        params![org,id.to_string(),operation.to_string()], |r| Ok((r.get(0)?,r.get(1)?)),
    ).optional()?;
    match previous {
        None => Ok(false),
        Some((old_action, old_request)) if old_action == action && old_request == request => {
            Ok(true)
        }
        Some(_) => Err(Denied(409, "idempotency_conflict")),
    }
}

pub(super) fn may_dispatch(
    f: &Fleet,
    tx: &Transaction<'_>,
    org: &str,
    device: Uuid,
    job: &str,
) -> Result<bool, Denied> {
    let membership: Option<(String, String, u8)> = tx
        .query_row(
            "SELECT organization,rollout,wave FROM rollout_members WHERE device=? AND job=?",
            params![device.to_string(), job],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((owner, campaign, wave)) = membership else {
        return Ok(true);
    };
    if owner != org {
        return Ok(false);
    }
    let campaign = Uuid::parse_str(&campaign).map_err(|_| Denied(503, "storage"))?;
    let record = rollout(tx, org, campaign)?;
    if record.cancelled || record.active_wave != wave {
        return Ok(false);
    }
    // Use the same state as the campaign view, inside the immediate dispatch
    // transaction. A failure committed by another relay already holds this job.
    match inspect(f, tx, org, campaign, &record) {
        Ok(view) => Ok(view.state == RolloutState::Running),
        Err(Denied(404, _)) => Ok(false),
        Err(error) => Err(error),
    }
}

struct Operation<'a> {
    id: Uuid,
    kind: &'static str,
    request: String,
    claims: &'a super::Claims,
}

impl Operation<'_> {
    fn replay(&self, db: &Connection, id: Uuid) -> Result<bool, Denied> {
        matches_event(
            db,
            &self.claims.organization,
            id,
            self.id,
            self.kind,
            &self.request,
        )
    }

    fn audit(&self, tx: &Transaction<'_>, id: Uuid, wave: Option<u8>) -> Result<(), Denied> {
        tx.execute(
            "INSERT INTO rollout_events(organization,rollout,operation,action,actor,at,wave,request)
             VALUES(?,?,?,?,?,?,?,?)",
            params![self.claims.organization,id.to_string(),self.id.to_string(),self.kind,self.claims.sub,utc(),wave,self.request],
        )?;
        Ok(())
    }
}

fn compatible_release<'a>(
    f: &'a Fleet,
    release: &str,
) -> Result<(&'a Artifact, &'a super::ReleaseMetadata), Denied> {
    let artifact = f
        .artifacts
        .get(release)
        .ok_or(Denied(422, "unknown_release"))?;
    let metadata = artifact
        .metadata
        .as_ref()
        .filter(|meta| meta.model == gateway_protocol::MODEL)
        .ok_or(Denied(422, "unverified_release"))?;
    Ok((artifact, metadata))
}

fn compatible_device(
    f: &Fleet,
    db: &Connection,
    org: &str,
    device: Uuid,
    metadata: &super::ReleaseMetadata,
) -> Result<(), Denied> {
    if f.devices.get(&device).is_none_or(|(owner, _)| owner != org) {
        return Err(Denied(404, "unknown_device"));
    }
    let revision: Option<String> = db
        .query_row(
            "SELECT json_extract(status,'$.hw_revision') FROM devices
         WHERE id=? AND json_extract(status,'$.observed_at') IS NOT NULL",
            [device.to_string()],
            |row| row.get(0),
        )
        .optional()?
        .flatten();
    if revision.is_none_or(|revision| !metadata.hw_revisions.contains(&revision)) {
        return Err(Denied(422, "incompatible_rollout_device"));
    }
    Ok(())
}

struct Stage<'a> {
    rollout: Uuid,
    number: u8,
    release: &'a str,
    expires_at: &'a str,
    artifact: &'a Artifact,
}

impl Stage<'_> {
    fn queue(
        &self,
        tx: &Transaction<'_>,
        claims: &super::Claims,
        devices: impl IntoIterator<Item = Uuid>,
    ) -> Result<(), Denied> {
        let time = now();
        let expires = valid_deadline(self.expires_at, time)?;
        let body = json!({"release_id":self.release,"expires_at":self.expires_at});
        let original = json!(["ota.start", null, body]).to_string();
        let command = ota_request(&body, self.artifact).to_string();
        for device in devices {
            ensure_update_available(tx, device, time)?;
            let job = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO jobs(device,id,wire,kind,actor,original,request,state,expires,artifact_sha256)
                 VALUES(?,?,'ota.start','firmware_update',?,?,?,'queued',?,?)",
                params![
                    device.to_string(),
                    job,
                    claims.sub,
                    original,
                    command,
                    expires,
                    self.artifact.sha256,
                ],
            )?;
            let count = tx.execute(
                "UPDATE rollout_members SET job=? WHERE organization=? AND rollout=? AND wave=? AND device=? AND job IS NULL",
                params![job,claims.organization,self.rollout.to_string(),self.number,device.to_string()],
            )?;
            if count != 1 {
                return Err(Denied(503, "storage"));
            }
        }
        Ok(())
    }
}

async fn create(State(f): State<Shared>, headers: HeaderMap, Json(body): Json<Create>) -> Reply {
    let claims = f.claims(&headers, "gateway.update")?;
    let id = idempotency(&headers)?;
    let op = Operation {
        id,
        kind: "create",
        request: serde_json::to_string(&body).map_err(|_| Denied(422, "invalid_rollout"))?,
        claims: &claims,
    };
    let org = &claims.organization;
    let mut db = f.db.lock().unwrap();
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if op.replay(&tx, id)? {
        return Ok(accepted(inspect(
            &f,
            &tx,
            org,
            id,
            &rollout(&tx, org, id)?,
        )?));
    }
    let mut unique = HashSet::new();
    if !(2..=MAX_WAVES).contains(&body.waves.len())
        || body.waves.iter().any(Vec::is_empty)
        || body
            .waves
            .iter()
            .flatten()
            .any(|device| !unique.insert(device))
        || unique.len() > MAX_DEVICES
    {
        return Err(Denied(422, "invalid_rollout_waves"));
    }
    let (artifact, metadata) = compatible_release(&f, &body.release_id)?;
    if let Some(expected) = body.expected_sha256.as_deref() {
        require_release_digest(artifact, expected)?;
    }
    for device in unique {
        compatible_device(&f, &tx, org, *device, metadata)?;
    }
    tx.execute(
        "INSERT INTO rollouts(organization,id,release,version,manifest,active_wave,created_at) VALUES(?,?,?,?,?,1,?)",
        params![org,id.to_string(),body.release_id,metadata.version,artifact.manifest,utc()],
    )?;
    for (index, wave) in body.waves.iter().enumerate() {
        for device in wave {
            tx.execute(
                "INSERT INTO rollout_members(organization,rollout,wave,device) VALUES(?,?,?,?)",
                params![org, id.to_string(), index + 1, device.to_string()],
            )?;
        }
    }
    Stage {
        rollout: id,
        number: 1,
        release: &body.release_id,
        expires_at: &body.expires_at,
        artifact,
    }
    .queue(&tx, &claims, body.waves[0].iter().copied())?;
    op.audit(&tx, id, Some(1))?;
    let view = inspect(&f, &tx, org, id, &rollout(&tx, org, id)?)?;
    tx.commit()?;
    Ok(accepted(view))
}

async fn advance(
    State(f): State<Shared>,
    Path(id): Path<Uuid>,
    headers: HeaderMap,
    Json(body): Json<Advance>,
) -> Reply {
    let claims = f.claims(&headers, "gateway.update")?;
    let op = Operation {
        id: idempotency(&headers)?,
        kind: "advance",
        request: serde_json::to_string(&body).map_err(|_| Denied(422, "invalid_rollout"))?,
        claims: &claims,
    };
    let org = &claims.organization;
    let mut db = f.db.lock().unwrap();
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let record = rollout(&tx, org, id)?;
    let view = inspect(&f, &tx, org, id, &record)?;
    if op.replay(&tx, id)? {
        return Ok(accepted(view));
    }
    if view.state != RolloutState::AwaitingApproval
        || record.active_wave.checked_add(1) != Some(body.wave)
    {
        return Err(Denied(409, "rollout_not_ready"));
    }
    let (artifact, metadata) = compatible_release(&f, &record.release)?;
    if artifact.manifest != record.manifest {
        return Err(Denied(409, "rollout_release_changed"));
    }
    let wave = view
        .waves
        .iter()
        .find(|wave| wave.wave == body.wave)
        .ok_or(Denied(503, "storage"))?;
    for member in &wave.devices {
        compatible_device(&f, &tx, org, member.device_id, metadata)?;
    }
    Stage {
        rollout: id,
        number: body.wave,
        release: &record.release,
        expires_at: &body.expires_at,
        artifact,
    }
    .queue(
        &tx,
        &claims,
        wave.devices.iter().map(|device| device.device_id),
    )?;
    tx.execute(
        "UPDATE rollouts SET active_wave=? WHERE organization=? AND id=?",
        params![body.wave, org, id.to_string()],
    )?;
    op.audit(&tx, id, Some(body.wave))?;
    let view = inspect(&f, &tx, org, id, &rollout(&tx, org, id)?)?;
    tx.commit()?;
    Ok(accepted(view))
}

async fn cancel(State(f): State<Shared>, Path(id): Path<Uuid>, headers: HeaderMap) -> Reply {
    let claims = f.claims(&headers, "gateway.update")?;
    let op = Operation {
        id: idempotency(&headers)?,
        kind: "cancel",
        request: String::new(),
        claims: &claims,
    };
    let org = &claims.organization;
    let mut db = f.db.lock().unwrap();
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let record = rollout(&tx, org, id)?;
    let view = inspect(&f, &tx, org, id, &record)?;
    if op.replay(&tx, id)? {
        return Ok(accepted(view));
    }
    if matches!(
        view.state,
        RolloutState::Cancelled | RolloutState::Completed
    ) {
        return Err(Denied(409, "rollout_already_closed"));
    }
    tx.execute(
        "UPDATE rollouts SET cancelled=1 WHERE organization=? AND id=?",
        params![org, id.to_string()],
    )?;
    tx.execute(
        "UPDATE jobs SET state='cancelled' WHERE state='queued' AND EXISTS (
         SELECT 1 FROM rollout_members WHERE organization=? AND rollout=? AND device=jobs.device AND job=jobs.id)",
        params![org,id.to_string()],
    )?;
    op.audit(&tx, id, None)?;
    let view = inspect(&f, &tx, org, id, &rollout(&tx, org, id)?)?;
    tx.commit()?;
    Ok(accepted(view))
}

async fn detail(State(f): State<Shared>, Path(id): Path<Uuid>, headers: HeaderMap) -> Reply {
    let org = f.claims(&headers, "gateway.update")?.organization;
    let db = f.db.lock().unwrap();
    Ok(private_json(inspect(
        &f,
        &db,
        &org,
        id,
        &rollout(&db, &org, id)?,
    )?))
}

async fn list(State(f): State<Shared>, headers: HeaderMap, Query(page): Query<Page>) -> Reply {
    let org = f.claims(&headers, "gateway.update")?.organization;
    let limit = page.limit()?;
    let db = f.db.lock().unwrap();
    let before = page
        .cursor
        .map(|cursor| {
            db.query_row(
                "SELECT rowid FROM rollouts WHERE organization=? AND id=?",
                params![org, cursor.to_string()],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .ok_or(Denied(400, "invalid_cursor"))
        })
        .transpose()?;
    let mut rows = db.prepare(
        "SELECT id FROM rollouts WHERE organization=? AND (?2 IS NULL OR rowid<?2)
         ORDER BY rowid DESC LIMIT ?3",
    )?;
    let keys = rows
        .query_map(params![org, before, limit + 1], |row| {
            row.get::<_, String>(0)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut items = Vec::new();
    for key in keys.iter().take(limit) {
        let id = Uuid::parse_str(key).map_err(|_| Denied(503, "storage"))?;
        match inspect(&f, &db, &org, id, &rollout(&db, &org, id)?) {
            Ok(view) => items.push(view),
            Err(Denied(404, _)) => continue,
            Err(error) => return Err(error),
        }
    }
    let next_cursor = (keys.len() > limit).then(|| &keys[limit - 1]);
    Ok(private_json(
        json!({"items":items,"next_cursor":next_cursor}),
    ))
}

fn accepted(view: View) -> axum::response::Response {
    let mut response = private_json(view);
    *response.status_mut() = StatusCode::ACCEPTED;
    response
}
