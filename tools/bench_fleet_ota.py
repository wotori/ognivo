"""Run an isolated Fleet OTA and reconcile relay and local gateway evidence."""

import argparse
from getpass import getpass
from http.client import HTTPException
import json
from pathlib import Path
import re
import sys
from time import monotonic, sleep
from uuid import UUID, uuid4

from bench_fleet import Fleet, expiry, https_host
from bench_ota import (
    BASELINE_FIELDS, TRANSPORT_ERRORS, close_after_transport_error, observe_job,
    recovered_snapshot, verify_recovery,
)
from bench_probe import Gateway, HttpStatus, config_hash, fingerprint, read_image, snapshot
from bench_soak import append, error_code

PENDING = {
    "queued", "accepted", "applying", "awaiting_image", "receiving", "staged", "rebooting", "trial",
    "unknown_outcome",
}
OUTCOMES = {"succeeded", "rolled_back"}


def fleet_matches(fleet, baseline, image):
    status, _ = fleet.request("GET", "", 200)
    if UUID(status["device_id"]) != fleet.device:
        raise ValueError("Fleet returned a different gateway")
    observed = (status.get("link"), status.get("time_quality"), status.get("fw_version"),
                status.get("build_id"), status.get("hw_revision"), status.get("active_slot"),
                status.get("active_config_revision"))
    expected = ("online", "trusted", image["version"], image["build_id"],
                baseline["hw_revision"], baseline["slot"], baseline["revision"])
    if observed != expected:
        return False
    config, _ = fleet.config()
    active = config["reported"] or {}
    return (active.get("active_revision") == baseline["revision"]
            and not active.get("trial_job_id") and not active.get("trial")
            and config_hash(active.get("active_config")) == baseline["config"])


def check_release(fleet, release, image, hardware):
    catalogue, _ = fleet.request("GET", "/releases", 200)
    matches = [item for item in catalogue["items"] if item["release_id"] == release]
    if len(matches) != 1:
        raise ValueError("the requested release is not in the gateway's verified catalogue")
    metadata = matches[0]
    if (
        metadata["model"] != "ognivo-puls-g1"
        or hardware not in metadata["hw_revisions"]
        or metadata["version"] != image["version"]
        or metadata["image_size"] != image["bytes"]
        or metadata["sha256"].lower() != image["sha256"]
    ):
        raise ValueError("the Fleet release does not match the candidate image and board")


def fleet_scope(fleet):
    return fingerprint(fleet.gateway.origin.lower().encode()), fingerprint(fleet.device.bytes)


def start(fleet, gateway, password, current, candidate, release, outcome, timeout, evidence):
    if current["build_id"] == candidate["build_id"]:
        raise ValueError("use distinct running and candidate application builds")
    gateway.login(password)
    observed = snapshot(gateway, current)
    fleet_origin, device = fleet_scope(fleet)
    if observed["device"] != device or observed["slot"] not in ("ota_0", "ota_1"):
        raise ValueError("the local device ID or active OTA slot does not match the bench")
    baseline = {"format": 1, "image": current, **{field: observed[field] for field in BASELINE_FIELDS}}
    if not fleet_matches(fleet, baseline, current):
        raise ValueError("Fleet must report the same running image, configuration and online state as the gateway")
    check_release(fleet, release, candidate, baseline["hw_revision"])
    record = {
        "job_id": str(uuid4()), "fleet_origin_sha256": fleet_origin, "release_id": release,
        "baseline": baseline, "candidate": candidate, "expected_outcome": outcome,
    }
    append(evidence, "baseline", **record)
    deadline = monotonic() + timeout
    fleet.submit("POST", "/updates", record["job_id"], {
        "release_id": release, "expected_sha256": candidate["sha256"], "expires_at": expiry(timeout),
    }, evidence)
    verify(fleet, gateway, password, record, deadline, evidence)


def wait_on_fleet(fleet, deadline, observe, message):
    while monotonic() < deadline:
        try:
            result = observe()
        except HttpStatus as error:
            if error.status not in (404, 502, 503, 504):
                raise
        except TRANSPORT_ERRORS as error:
            close_after_transport_error(fleet.gateway, error)
        else:
            if result:
                return result
        sleep(1)
    raise TimeoutError(message)


def verify(fleet, gateway, password, record, deadline, evidence):
    baseline = record["baseline"]
    image = baseline["image"] if record["expected_outcome"] == "rolled_back" else record["candidate"]
    job = record["job_id"]
    outcome = record["expected_outcome"]
    if (record["fleet_origin_sha256"], baseline["device"]) != fleet_scope(fleet):
        raise ValueError("the evidence belongs to a different Fleet address or gateway")
    previous = None

    def observe():
        nonlocal previous
        result = fleet.job(job)
        state = result["state"]
        if state != previous:
            append(evidence, "fleet_job", job_id=job, state=state)
            previous = state
        if state == outcome:
            return result
        if state not in PENDING:
            raise ValueError(f"Fleet OTA job reported {state}")
        return None

    terminal = wait_on_fleet(fleet, deadline, observe, "Fleet did not report the expected terminal job state")
    local_job = observe_job(gateway, password, job, deadline, {outcome}, PENDING, evidence)
    current = recovered_snapshot(gateway, password, image, deadline)
    for result in (terminal, local_job):
        verify_recovery(current, baseline, image, result, job, outcome, require_digest=True)
    wait_on_fleet(fleet, deadline, lambda: fleet_matches(fleet, current, image),
                  "Fleet and local HTTPS did not converge after the reboot")
    append(evidence, "result", job_id=job, outcome=outcome, image=image,
           **{key: current[key] for key in BASELINE_FIELDS},
           **({"applied_sha256": image["sha256"]} if outcome == "succeeded" else {}))


def read_evidence(path):
    with path.open() as source:
        record = json.loads(source.readline(16385))
    if (record["type"] != "baseline" or record["baseline"]["format"] != 1
            or record.get("expected_outcome") not in OUTCOMES or "fleet_origin_sha256" not in record):
        raise ValueError("expected a baseline from a Fleet OTA bench run")
    record.pop("type")
    record.pop("utc")
    record["job_id"] = str(UUID(record["job_id"]))
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fleet", required=True, help="Fleet HTTPS origin")
    parser.add_argument("--fleet-ca", type=Path)
    parser.add_argument("--device", type=UUID, required=True)
    parser.add_argument("--host", required=True, help="gateway HTTPS name from its certificate")
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=240)
    parser.add_argument("--out", type=Path, required=True, help="new JSON Lines evidence file")
    commands = parser.add_subparsers(dest="command", required=True)
    activate = commands.add_parser("start", help="schedule a verified release, reboot the gateway and verify")
    activate.add_argument("--current-image", type=Path, required=True)
    activate.add_argument("--image", type=Path, required=True)
    activate.add_argument("--release", required=True, help="signed release ID in the Fleet catalogue")
    activate.add_argument("--expect-rollback", action="store_true")
    resume = commands.add_parser("verify", help="resume observation of an existing job without scheduling another")
    resume.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,126}", args.host):
        parser.error("--host must be a bare TLS hostname")
    if not 1 <= args.timeout <= 600:
        parser.error("--timeout must be between 1 and 600 seconds")

    try:
        fleet_host = https_host(args.fleet)
        with (args.out.open("x") as report, Gateway(fleet_host, args.fleet_ca, timeout=4) as relay,
              Gateway(args.host, args.ca, timeout=4) as gateway):
            try:
                fleet = Fleet(relay, args.device, getpass("Fleet access token: "), kind="firmware_update")
                password = getpass("Gateway admin password: ")
                if args.command == "start":
                    start(fleet, gateway, password, read_image(args.current_image), read_image(args.image),
                          args.release, "rolled_back" if args.expect_rollback else "succeeded", args.timeout, report)
                else:
                    record = read_evidence(args.evidence)
                    append(report, "baseline", **record)
                    verify(fleet, gateway, password, record, monotonic() + args.timeout, report)
            except (OSError, HTTPException, ValueError, TypeError, KeyError) as error:
                append(report, "error", code=error_code(error))
                raise
        print(args.out)
    except (OSError, HTTPException, ValueError, TypeError, KeyError) as error:
        print(f"Fleet OTA probe failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
