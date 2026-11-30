use alloc::format;
use core::ffi::{c_int, CStr};
use gateway_core::{
    command_journal::{self, Decision, Request, Reservation},
    config::Config,
};
use gateway_protocol::{
    deadline,
    wss::{
        report::{ConfigReport, JobReport, JobState},
        Frame, RemoteCommand, RemoteJob,
    },
};
use serde_json::Value;

use crate::{command_store::CommandStore, diagnostics, ota, settings};

extern "C" {
    fn relay_command_time(now: &mut i64) -> bool;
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

pub fn run(frame: &Frame<'_>, job: RemoteJob<'_>, relay_host: &CStr) -> JobReport {
    let id = frame.id;
    let mut now = 0;
    let Some(expires) = deadline::parse(job.expires_at).filter(|&expiry| {
        (unsafe { relay_command_time(&mut now) }) && deadline::is_live(expiry, now)
    }) else {
        return rejected(id, JobState::Expired, "deadline");
    };
    let Some(request) = journal_request(frame, expires) else {
        return rejected(id, JobState::Failed, "invalid_job");
    };
    // The relay task serializes dispatch and commits the reservation before
    // a command can change configuration or start an update.
    let Ok(mut store) = CommandStore::open() else {
        return rejected(id, JobState::Failed, "command_storage");
    };
    match command_journal::reserve(&mut store, request, now) {
        Ok(Decision::Execute(reservation)) => {
            let response = execute(id, job.command, relay_host);
            if persist_result(reservation, &mut store, &response) {
                response
            } else {
                rejected(id, JobState::UnknownOutcome, "result_storage")
            }
        }
        Ok(Decision::Replay(result)) => serde_json::from_slice(&result)
            .ok()
            .filter(|report: &JobReport| report.job_id == id)
            .unwrap_or_else(|| rejected(id, JobState::UnknownOutcome, "result_storage")),
        Ok(Decision::Interrupted) => rejected(id, JobState::UnknownOutcome, "interrupted_command"),
        Ok(Decision::Conflict) => rejected(id, JobState::Failed, "conflict"),
        Ok(Decision::Busy) => rejected(id, JobState::Failed, "busy"),
        Ok(Decision::Expired) => rejected(id, JobState::Expired, "deadline"),
        Err(_) => rejected(id, JobState::Failed, "command_storage"),
    }
}

fn journal_request(frame: &Frame<'_>, expires: i64) -> Option<Request> {
    let mut body: Value = serde_json::from_str(frame.body.get()).ok()?;
    body.sort_all_objects();
    let encoded = serde_json::to_vec(&(frame.kind, body)).ok()?;
    let mut fingerprint = [0; 32];
    if unsafe { mbedtls_sha256(encoded.as_ptr(), encoded.len(), fingerprint.as_mut_ptr(), 0) } != 0
    {
        return None;
    }
    Request::new(frame.id, fingerprint, expires)
}

fn persist_result(reservation: Reservation, store: &mut CommandStore, result: &JobReport) -> bool {
    serde_json::to_vec(result).is_ok_and(|data| reservation.finish(store, &data).is_ok())
}

fn execute(id: &str, command: RemoteCommand<'_>, host: &CStr) -> JobReport {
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
        } => ota::download(id, manifest, release, token, port, host)
            .unwrap_or_else(|| rejected(id, JobState::Failed, "release_rejected")),
        RemoteCommand::Diagnostics => {
            let mut response = JobReport::new(id.into(), JobState::Succeeded);
            response.events = Some(diagnostics::events());
            response
        }
        RemoteCommand::Reboot => rejected(id, JobState::Failed, "unsupported_command"),
    }
}
