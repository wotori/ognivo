use super::now;
use crate::{registry::Fingerprint, Error};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use uuid::Uuid;

const LEASE_SECONDS: i64 = 65;

pub(super) fn setup(db: &mut Connection, node: &str) -> rusqlite::Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS device_sessions(
            device TEXT PRIMARY KEY, generation TEXT NOT NULL, node TEXT NOT NULL, expires INTEGER NOT NULL,
            fingerprint BLOB NOT NULL, heartbeat INTEGER NOT NULL DEFAULT 0);
         CREATE INDEX IF NOT EXISTS device_sessions_expiry ON device_sessions(expires);",
    )?;
    tx.execute(
        "DELETE FROM device_sessions WHERE node=? OR expires<=?",
        params![node, now()],
    )?;
    reconcile_orphans(&tx)?;
    tx.commit()
}

fn reconcile_orphans(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "UPDATE devices SET status=json_set(status,'$.link','offline')
           WHERE json_extract(status,'$.link') IN ('online','maintenance')
           AND NOT EXISTS (SELECT 1 FROM device_sessions WHERE device=devices.id);
         UPDATE jobs SET state='unknown_outcome' WHERE state='applying'
           AND NOT EXISTS (SELECT 1 FROM device_sessions WHERE device=jobs.device);",
    )
}

pub(super) fn reap(db: &mut Connection) -> rusqlite::Result<()> {
    let time = now();
    let expired: bool = db.query_row(
        "SELECT EXISTS (SELECT 1 FROM device_sessions WHERE expires<=?)",
        [time],
        |row| row.get(0),
    )?;
    if !expired {
        return Ok(());
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if tx.execute("DELETE FROM device_sessions WHERE expires<=?", [time])? > 0 {
        reconcile_orphans(&tx)?;
    }
    tx.commit()
}

pub(super) fn claim(
    tx: &rusqlite::Transaction<'_>,
    device: Uuid,
    generation: Uuid,
    node: &str,
    fingerprint: &Fingerprint,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO device_sessions(device,generation,node,expires,fingerprint) VALUES (?,?,?,?,?)
         ON CONFLICT(device) DO UPDATE SET generation=excluded.generation,node=excluded.node,
           expires=excluded.expires,fingerprint=excluded.fingerprint,heartbeat=0",
        params![
            device.to_string(),
            generation.to_string(),
            node,
            now() + LEASE_SECONDS,
            fingerprint.as_slice()
        ],
    )?;
    tx.execute(
        "UPDATE devices SET status=json_remove(json_set(status,'$.link','connecting','$.uplink','none'),
         '$.management_session_id') WHERE id=?",
        [device.to_string()],
    )?;
    // Recovery on the new session may replay only a durable job with no receipt.
    tx.execute(
        "UPDATE jobs SET state='unknown_outcome' WHERE device=? AND state='applying'",
        [device.to_string()],
    )?;
    Ok(())
}

pub(super) fn touch(db: &Connection, device: Uuid, generation: Uuid) -> Result<(), Error> {
    let time = now();
    if db.execute(
        "UPDATE device_sessions SET expires=?1,heartbeat=1 WHERE device=?2 AND generation=?3 AND expires>?4",
        params![
            time + LEASE_SECONDS,
            device.to_string(),
            generation.to_string(),
            time
        ],
    )? == 0
    {
        return Err("superseded relay session".into());
    }
    Ok(())
}

pub(super) fn current(db: &Connection, device: Uuid, generation: Uuid) -> rusqlite::Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM device_sessions WHERE device=? AND generation=? AND expires>?)",
        params![device.to_string(), generation.to_string(), now()],
        |row| row.get(0),
    )
}

pub(super) fn heartbeat_fingerprint(
    db: &Connection,
    device: Uuid,
) -> rusqlite::Result<Option<Vec<u8>>> {
    db.query_row(
        "SELECT fingerprint FROM device_sessions WHERE device=? AND heartbeat=1 AND expires>?",
        params![device.to_string(), now()],
        |row| row.get(0),
    )
    .optional()
}

pub(super) fn require(db: &Connection, device: Uuid, generation: Uuid) -> Result<(), Error> {
    if current(db, device, generation)? {
        Ok(())
    } else {
        Err("superseded relay session".into())
    }
}

pub(super) fn release(db: &mut Connection, device: Uuid, generation: Uuid) -> rusqlite::Result<()> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if tx.execute(
        "DELETE FROM device_sessions WHERE device=? AND generation=?",
        params![device.to_string(), generation.to_string()],
    )? > 0
    {
        tx.execute(
            "UPDATE devices SET status=json_set(status,'$.link','offline') WHERE id=?",
            [device.to_string()],
        )?;
        tx.execute(
            "UPDATE jobs SET state='unknown_outcome' WHERE device=? AND state='applying'",
            [device.to_string()],
        )?;
    }
    tx.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expired_owner_is_offline_and_cannot_renew_or_report() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE devices(id TEXT PRIMARY KEY,status TEXT NOT NULL);
             CREATE TABLE jobs(device TEXT NOT NULL,state TEXT NOT NULL);
             INSERT INTO devices VALUES ('00000000-0000-0000-0000-000000000001','{\"link\":\"online\"}');
             INSERT INTO jobs VALUES ('00000000-0000-0000-0000-000000000001','queued');",
        ).unwrap();
        setup(&mut db, "standby").unwrap();
        let device = Uuid::from_u128(1);
        let generation = Uuid::new_v4();
        let tx = db.transaction().unwrap();
        claim(&tx, device, generation, "primary", &[1; 32]).unwrap();
        tx.commit().unwrap();
        touch(&db, device, generation).unwrap();
        assert_eq!(
            heartbeat_fingerprint(&db, device).unwrap(),
            Some(vec![1; 32])
        );
        db.execute_batch(
            "UPDATE devices SET status='{\"link\":\"online\"}';
             UPDATE jobs SET state='applying';
             UPDATE device_sessions SET expires=0;",
        )
        .unwrap();
        assert!(touch(&db, device, generation).is_err());
        assert!(require(&db, device, generation).is_err());
        assert_eq!(heartbeat_fingerprint(&db, device).unwrap(), None);
        reap(&mut db).unwrap();
        let states: (String, String) = db
            .query_row(
                "SELECT json_extract(status,'$.link'), (SELECT state FROM jobs) FROM devices",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(states, ("offline".into(), "unknown_outcome".into()));
    }
}
