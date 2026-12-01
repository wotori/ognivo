use alloc::format;
use core::ffi::{c_int, CStr};
use gateway_core::{
    command_journal::{self, Decision, Request, Reservation},
    config::Config,
};
use gateway_protocol::{
    deadline,
    wss::{
        report::{
            ConfigReport, JobReport, JobState, MicroSdState, SupportMicroSd,
            SupportTelemetryStorage, SUPPORT_JOB_EVENTS,
        },
        Frame, RemoteCommand, RemoteJob,
    },
};
use serde_json::Value;

use crate::{command_store::CommandStore, diagnostics, identity, ota, settings, uplink::Path};

extern "C" {
    fn mbedtls_sha256(data: *const u8, count: usize, digest: *mut u8, sha224: c_int) -> c_int;
}

pub fn config_report() -> Option<ConfigReport<Config>> {
    serde_json::from_value(settings::action("config", "", 0, &[]).ok()?).ok()
}

fn rejected(id: &str, state: JobState, reason: &str) -> JobReport {
    let mut report = JobReport::new(id.into(), state);
    report.reason = Some(reason.into());
    report
}

fn config_result(id: &str, data: Option<Value>) -> JobReport {
    let parsed = data.and_then(|data| serde_json::from_value::<JobReport>(data).ok());
    if let Some(previous) = parsed {
        // A confirm/cancel reports the command ID; the settings operation
        // returned the target trial ID.
        let mut result = JobReport::new(id.into(), previous.state);
        result.config_revision = previous.config_revision;
        result
    } else {
        rejected(id, JobState::Failed, "config_rejected")
    }
}

pub fn run(frame: &Frame<'_>, job: RemoteJob<'_>, relay_host: &CStr, path: Path) -> JobReport {
    let id = frame.id;
    let Some((now, expires)) = identity::utc()
        .zip(deadline::parse(job.expires_at))
        .filter(|&(now, expires)| deadline::is_live(expires, now))
    else {
        return rejected(id, JobState::Expired, "deadline");
    };
    let Some(request) = journal_request(frame, expires, job.download_session_bound) else {
        return rejected(id, JobState::Failed, "invalid_job");
    };
    // The relay task serializes dispatch and commits the reservation before
    // a command can change configuration or start an update.
    let Ok(mut store) = CommandStore::open() else {
        return rejected(id, JobState::Failed, "command_storage");
    };
    match command_journal::reserve(&mut store, request, now) {
        Ok(Decision::Execute(reservation)) => {
            let mut response = execute(id, job.command, relay_host, expires, path);
            if persist_result(reservation, &mut store, &mut response) {
                response
            } else {
                rejected(id, JobState::UnknownOutcome, "result_storage")
            }
        }
        Ok(Decision::Replay(result)) => replay_result(&result)
            .filter(|report| report.job_id == id)
            .unwrap_or_else(|| rejected(id, JobState::UnknownOutcome, "result_storage")),
        Ok(Decision::Interrupted) => rejected(id, JobState::UnknownOutcome, "interrupted_command"),
        Ok(Decision::Conflict) => rejected(id, JobState::Failed, "conflict"),
        Ok(Decision::Busy) => rejected(id, JobState::Failed, "busy"),
        Ok(Decision::Expired) => rejected(id, JobState::Expired, "deadline"),
        Err(_) => rejected(id, JobState::Failed, "command_storage"),
    }
}

fn journal_payload(frame: &Frame<'_>, download_session_bound: bool) -> Option<alloc::vec::Vec<u8>> {
    let mut body: Value = serde_json::from_str(frame.body.get()).ok()?;
    if download_session_bound {
        // A retry carries a fresh transport grant. The release, signed manifest
        // and deadline still belong to the immutable application command.
        let fields = body.as_object_mut()?;
        fields.remove("download_token");
        fields.remove("https_port");
    }
    body.sort_all_objects();
    serde_json::to_vec(&(frame.kind, body)).ok()
}

fn journal_request(
    frame: &Frame<'_>,
    expires: i64,
    download_session_bound: bool,
) -> Option<Request> {
    let encoded = journal_payload(frame, download_session_bound)?;
    let mut fingerprint = [0; 32];
    if unsafe { mbedtls_sha256(encoded.as_ptr(), encoded.len(), fingerprint.as_mut_ptr(), 0) } != 0
    {
        return None;
    }
    Request::new(frame.id, fingerprint, expires)
}

fn journal_result(result: &JobReport) -> Result<alloc::vec::Vec<u8>, serde_json::Error> {
    let restored = result.events.as_ref().map_or(0, |events| {
        events
            .iter()
            .take_while(|event| event.previous_boot)
            .count()
    });
    let storage = result
        .diagnostics
        .as_ref()
        .and_then(|diagnostics| diagnostics.telemetry_storage.as_ref());
    if restored == 0 && storage.is_none() {
        return serde_json::to_vec(result);
    }
    let mut stored = serde_json::to_value(result)?;
    if restored > 0 {
        // The snapshots are oldest first. Record the historical prefix once in NVS.
        if let Some(events) = stored["events"].as_array_mut() {
            for event in events.iter_mut().take(restored) {
                if let Some(event) = event.as_object_mut() {
                    event.remove("previous_boot");
                }
            }
        }
        stored["previous_boot_events"] = restored.into();
    }
    if let Some(storage) = storage {
        // Keep the existing journal size and all events. Older firmware can still
        // replay the aggregate counters and ignores the optional storage tuple.
        let diagnostics = &mut stored["diagnostics"];
        diagnostics
            .as_object_mut()
            .unwrap()
            .remove("telemetry_storage");
        diagnostics["storage"] = serde_json::to_value((
            storage.nvs_capacity,
            storage.nvs_queued,
            storage.microsd.state,
            storage.microsd.capacity,
            storage.microsd.queued,
        ))?;
    }
    serde_json::to_vec(&stored)
}

fn replay_result(data: &[u8]) -> Option<JobReport> {
    let mut stored: Value = serde_json::from_slice(data).ok()?;
    if let Some(count) = stored.get("previous_boot_events") {
        let count = usize::try_from(count.as_u64()?).ok()?;
        let events = stored.get_mut("events")?.as_array_mut()?.get_mut(..count)?;
        for event in events {
            event
                .as_object_mut()?
                .insert("previous_boot".into(), Value::Bool(true));
        }
    }
    if let Some(diagnostics) = stored.get_mut("diagnostics").and_then(Value::as_object_mut) {
        if let Some(storage) = diagnostics.remove("storage") {
            let (nvs_capacity, nvs_queued, state, capacity, queued): (
                u16,
                Option<u16>,
                MicroSdState,
                u16,
                Option<u16>,
            ) = serde_json::from_value(storage).ok()?;
            diagnostics.insert(
                "telemetry_storage".into(),
                serde_json::to_value(SupportTelemetryStorage {
                    nvs_capacity,
                    nvs_queued,
                    microsd: SupportMicroSd {
                        state,
                        capacity,
                        queued,
                    },
                })
                .ok()?,
            );
        }
    }
    serde_json::from_value(stored).ok()
}

fn bounded_journal_result(result: &mut JobReport) -> Option<alloc::vec::Vec<u8>> {
    loop {
        let data = journal_result(result).ok()?;
        if data.len() <= command_journal::MAX_RESULT {
            return Some(data);
        }
        result.diagnostics.as_ref()?;
        let events = result.events.as_mut().filter(|events| !events.is_empty())?;
        // Keep all current diagnostics and the newest events. The same report
        // is sent and stored so a replay never changes the result.
        events.remove(0);
    }
}

fn persist_result(
    reservation: Reservation,
    store: &mut CommandStore,
    result: &mut JobReport,
) -> bool {
    bounded_journal_result(result).is_some_and(|data| reservation.finish(store, &data).is_ok())
}

fn execute(
    id: &str,
    command: RemoteCommand<'_>,
    host: &CStr,
    expires: i64,
    path: Path,
) -> JobReport {
    match command {
        RemoteCommand::Apply {
            revision,
            config: value,
        } => {
            let payload = format!("{{\"config\":{}}}", value.get());
            config_result(
                id,
                settings::action("start", id, revision, payload.as_bytes()).ok(),
            )
        }
        RemoteCommand::Finish {
            confirm,
            target,
            revision,
        } => {
            let op = if confirm { "confirm_at" } else { "cancel_at" };
            config_result(id, settings::action(op, target, revision, &[]).ok())
        }
        RemoteCommand::Update {
            release,
            manifest,
            token,
            port,
        } => ota::download(id, manifest, release, token, port, (host, path))
            .unwrap_or_else(|| rejected(id, JobState::Failed, "release_rejected")),
        RemoteCommand::Diagnostics => {
            let mut response = JobReport::new(id.into(), JobState::Succeeded);
            response.events = Some(diagnostics::latest_events(SUPPORT_JOB_EVENTS));
            response.diagnostics = Some(crate::reports::DeviceSnapshot::read().support());
            response
        }
        RemoteCommand::WakeConnection { index, revision } => {
            settings::wake_profile(index, revision, expires)
                .map(|()| JobReport::new(id.into(), JobState::Succeeded))
                .unwrap_or_else(|reason| rejected(id, JobState::Failed, reason))
        }
        RemoteCommand::Reboot => rejected(id, JobState::Failed, "unsupported_command"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gateway_protocol::wss::report::{
        CertificateValidity, Diagnostic, Level, PortState, SupportSlot, DIAGNOSTIC_CODES,
    };

    #[test]
    fn session_bound_ota_replays_with_new_transport_and_same_signed_release() {
        fn payload(token: &str, port: u16, manifest: &str, bound: bool) -> alloc::vec::Vec<u8> {
            let id = "12345678-0000-4000-8000-000000000001";
            let mut body = serde_json::json!({
                "job_id": id, "release_id": "pilot", "manifest_jws": manifest,
                "expires_at": "2027-01-01T00:00:00Z", "download_token": token, "https_port": port,
            });
            if bound {
                body["download_session_bound"] = serde_json::json!(true);
            }
            let wire = serde_json::json!({"v": 1, "id": id, "type": "ota.start", "body": body});
            let bytes = serde_json::to_vec(&wire).unwrap();
            let frame = Frame::decode(&bytes, gateway_protocol::wss::MAX_MESSAGE_BYTES).unwrap();
            let command = frame.remote_job().unwrap();
            journal_payload(&frame, command.download_session_bound).unwrap()
        }

        const FIRST: &str = "12345678-0000-4000-8000-000000000002";
        const NEXT: &str = "12345678-0000-4000-8000-000000000003";
        assert_eq!(
            payload(FIRST, 443, "signed-a", true),
            payload(NEXT, 8443, "signed-a", true)
        );
        assert_ne!(
            payload(FIRST, 443, "signed-a", true),
            payload(NEXT, 8443, "signed-b", true)
        );
        assert_ne!(
            payload(FIRST, 443, "signed-a", false),
            payload(NEXT, 8443, "signed-a", false)
        );
    }

    #[test]
    fn support_job_fits_the_durable_command_journal() {
        let fixture: Value =
            serde_json::from_str(include_str!("../../../tests/fixtures/support-report.json"))
                .unwrap();
        let mut report = JobReport::new(
            "12345678-0000-4000-8000-000000000001".into(),
            JobState::Succeeded,
        );
        let mut diagnostics: gateway_protocol::wss::report::SupportDiagnostics =
            serde_json::from_value(fixture["diagnostics"].clone()).unwrap();
        diagnostics.uptime_ms = u64::MAX;
        diagnostics.local_certificate_validity = Some(CertificateValidity::UntrustedClock);
        diagnostics.relay_client_certificate_validity = Some(CertificateValidity::UntrustedClock);
        diagnostics.active_slot = SupportSlot::Unknown;
        diagnostics.ota_state = Some(JobState::AwaitingImage);
        diagnostics.task_count = u32::MAX;
        diagnostics.free_internal_bytes = u32::MAX;
        diagnostics.minimum_internal_bytes = u32::MAX;
        diagnostics.free_psram_bytes = u32::MAX;
        diagnostics.effective_config_revision = u32::MAX;
        diagnostics.telemetry_queued = Some(u16::MAX);
        diagnostics.telemetry_capacity = u16::MAX;
        let storage = diagnostics.telemetry_storage.as_mut().unwrap();
        storage.nvs_capacity = u16::MAX;
        storage.nvs_queued = Some(u16::MAX);
        storage.microsd.state = MicroSdState::InvalidJournal;
        storage.microsd.capacity = u16::MAX;
        storage.microsd.queued = Some(u16::MAX);
        diagnostics.dropped_measurements = u32::MAX;
        for contact in diagnostics.dry_contacts.as_mut().unwrap() {
            contact.transitions = u32::MAX;
        }
        for port in [&mut diagnostics.rs232, &mut diagnostics.rs485] {
            port.state = PortState::Exchanging;
            port.rx_bytes = u64::MAX;
            port.tx_bytes = u64::MAX;
            port.timeouts = u64::MAX;
            port.crc_errors = u64::MAX;
            port.overruns = u64::MAX;
            port.last_rx_ms = Some(u64::MAX);
            port.last_tx_ms = Some(u64::MAX);
            port.last_modbus_reply_ms = Some(u64::MAX);
        }
        let longest = DIAGNOSTIC_CODES
            .iter()
            .max_by_key(|code| code.len())
            .unwrap();
        report.diagnostics = Some(diagnostics);
        report.events = Some(
            (0..SUPPORT_JOB_EVENTS)
                .map(|index| Diagnostic {
                    code: (*longest).into(),
                    level: Level::Warning,
                    monotonic_ms: u64::MAX - (SUPPORT_JOB_EVENTS - 1 - index) as u64,
                    previous_boot: true,
                })
                .collect(),
        );
        let stored = bounded_journal_result(&mut report).unwrap();
        let events = report.events.as_ref().unwrap();
        assert!(!events.is_empty() && events.len() < SUPPORT_JOB_EVENTS);
        assert_eq!(events.last().unwrap().monotonic_ms, u64::MAX);
        assert!(
            stored.len() <= command_journal::MAX_RESULT,
            "{}",
            stored.len()
        );
        let restored = replay_result(&stored).unwrap();
        assert_eq!(
            serde_json::to_value(restored).unwrap(),
            serde_json::to_value(&report).unwrap()
        );
        assert!(serde_json::from_slice::<JobReport>(&stored)
            .unwrap()
            .diagnostics
            .unwrap()
            .telemetry_storage
            .is_none());

        let mut previous = serde_json::to_value(&report).unwrap();
        let diagnostics = previous["diagnostics"].as_object_mut().unwrap();
        diagnostics.remove("telemetry_storage");
        diagnostics.remove("dry_contacts");
        let diagnostics = replay_result(&serde_json::to_vec(&previous).unwrap())
            .unwrap()
            .diagnostics
            .unwrap();
        assert!(diagnostics.telemetry_storage.is_none());
        assert!(diagnostics.dry_contacts.is_none());
    }
}
