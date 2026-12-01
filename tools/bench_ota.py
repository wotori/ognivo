"""Stage and verify signed local OTA on an isolated Ognivo bench."""

import argparse
import base64
from getpass import getpass
from http.client import HTTPException
import json
from pathlib import Path
import re
import ssl
import sys
from time import monotonic, sleep
from uuid import UUID, uuid4

from bench_probe import Gateway, HttpStatus, describe_image, read_image, snapshot, verify_rollback
from bench_soak import append, error_code, with_session


OTA_PATH = "/api/v1/firmware/jobs"
BASELINE_FIELDS = ("device", "hw_revision", "slot", "revision", "config")
TRANSPORT_ERRORS = (OSError, HTTPException)


def matched_manifest(path, image, hardware):
    with path.open("rb") as source:
        raw = source.read(8194)
    value = raw.strip()
    if len(raw) >= 8194 or not re.fullmatch(rb"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", value):
        raise ValueError("expected a compact signed manifest up to 8192 bytes")
    payload = value.split(b".")[1]
    manifest = json.loads(base64.urlsafe_b64decode(payload + b"=" * (-len(payload) % 4)))
    revisions = manifest.get("hw_revisions") if isinstance(manifest, dict) else None
    if (
        len(value) > 8192
        or not isinstance(revisions, list)
        or hardware not in revisions
        or manifest.get("model") != "ognivo-puls-g1"
        or manifest.get("version") != image["version"]
        or manifest.get("image_size") != image["bytes"]
        or manifest.get("sha256") != image["sha256"]
    ):
        raise ValueError("signed manifest claims do not match the candidate image and board")
    return value.decode("ascii")


def close_after_transport_error(gateway, error):
    if isinstance(error, ssl.SSLError) and not isinstance(error, ssl.SSLEOFError):
        raise error
    gateway.connection.close()


def check_job(response, job):
    if response["job_id"] != job or response["kind"] != "firmware_update":
        raise ValueError("the gateway reported a different job")
    return response["state"]


def get_job(gateway, password, job):
    response, _ = with_session(
        gateway, password, lambda: gateway.request("GET", f"/api/v1/jobs/{job}", 200)
    )
    check_job(response, job)
    return response


def observe_job(gateway, password, job, deadline, expected, pending, report):
    last = None
    while monotonic() < deadline:
        try:
            response = get_job(gateway, password, job)
        except HttpStatus as error:
            if error.status != 404:
                raise
        except TRANSPORT_ERRORS as error:
            close_after_transport_error(gateway, error)
        else:
            state = response["state"]
            if state != last:
                append(report, "job", job_id=job, state=state)
                last = state
            if state in expected:
                return response
            if state not in pending:
                raise ValueError(f"OTA job reported {state}")
        sleep(0.5)
    raise TimeoutError("OTA job did not reach the expected state")


def recovered_snapshot(gateway, password, image, deadline):
    while monotonic() < deadline:
        try:
            status, _ = with_session(
                gateway, password, lambda: gateway.request("GET", "/api/v1/status", 200)
            )
            if (status["link"], status["time_quality"]) == ("online", "trusted"):
                return with_session(gateway, password, lambda: snapshot(gateway, image))
        except TRANSPORT_ERRORS as error:
            close_after_transport_error(gateway, error)
        sleep(0.5)
    raise TimeoutError("the gateway did not restore trusted time and its relay session")


def verify_recovery(current, baseline, image, terminal, job, outcome, *, require_digest=False):
    if any(current[key] != baseline[key] for key in BASELINE_FIELDS if key != "slot"):
        raise ValueError("the device or confirmed configuration changed during OTA")
    if outcome == "rolled_back":
        verify_rollback({**current, "format": 1, "image": image}, baseline, terminal, job)
        return
    digest = terminal.get("applied_sha256", "" if require_digest else image["sha256"])
    if (
        {current["slot"], baseline["slot"]} != {"ota_0", "ota_1"}
        or terminal["active_slot"] != current["slot"]
        or terminal.get("applied_version") != image["version"]
        or not isinstance(digest, str)
        or digest.lower() != image["sha256"]
    ):
        raise ValueError("the reported firmware job does not match the new slot and image")


def verify_result(gateway, password, baseline, candidate, job, outcome, timeout, report):
    deadline = monotonic() + timeout
    terminal = observe_job(
        gateway, password, job, deadline, {outcome}, {"staged", "rebooting"}, report
    )
    image = baseline["image"] if outcome == "rolled_back" else candidate
    current = recovered_snapshot(gateway, password, image, deadline)
    verify_recovery(current, baseline, image, terminal, job, outcome)
    append(report, "result", outcome=outcome, job_id=job, image=image,
           **{key: current[key] for key in BASELINE_FIELDS},
           **({"applied_sha256": terminal["applied_sha256"]} if "applied_sha256" in terminal else {}))


def reserve_job(gateway, password, job, manifest, timeout, report):
    create = lambda: gateway.request(
        "POST", OTA_PATH, 202, {"manifest_jws": manifest}, headers={"Idempotency-Key": job}
    )[0]
    try:
        response = with_session(gateway, password, create)
    except TRANSPORT_ERRORS as error:
        close_after_transport_error(gateway, error)
        append(report, "retry", job_id=job, operation="create")
        response = with_session(gateway, password, create)
    state = check_job(response, job)
    if state == "receiving":
        response = observe_job(
            gateway, password, job, monotonic() + timeout,
            {"awaiting_image", "staged"}, {"receiving"}, report,
        )
        state = response["state"]
    if state not in {"awaiting_image", "staged"}:
        raise ValueError(f"OTA creation reported {state}")
    return state


def stage_image(gateway, password, job, data, timeout, report):
    upload = lambda: gateway.request("PUT", f"{OTA_PATH}/{job}/image", 200, data)[0]
    try:
        response = with_session(gateway, password, upload)
    except TRANSPORT_ERRORS as error:
        close_after_transport_error(gateway, error)
        response = observe_job(
            gateway, password, job, monotonic() + timeout,
            {"awaiting_image", "staged"}, {"receiving"}, report,
        )
        if response["state"] == "awaiting_image":
            append(report, "retry", job_id=job, operation="upload")
            response = with_session(gateway, password, upload)
    if check_job(response, job) != "staged":
        raise ValueError("the gateway did not verify the uploaded application")


def stage(gateway, password, current, data, manifest_path, job, activate, outcome, timeout, report):
    candidate = describe_image(data)
    if current["build_id"] == candidate["build_id"]:
        raise ValueError("use distinct running and candidate application builds")
    initial = snapshot(gateway, current)
    manifest = matched_manifest(manifest_path, candidate, initial["hw_revision"])
    baseline = {"format": 1, "image": current, **{key: initial[key] for key in BASELINE_FIELDS}}
    append(report, "baseline", job_id=job, baseline=baseline, candidate=candidate)
    if reserve_job(gateway, password, job, manifest, timeout, report) == "awaiting_image":
        stage_image(gateway, password, job, data, timeout, report)
    staged = with_session(gateway, password, lambda: snapshot(gateway, current))
    if any(staged[key] != baseline[key] for key in BASELINE_FIELDS):
        raise ValueError("the device, slot or confirmed configuration changed during staging")
    append(report, "job", job_id=job, state="staged")

    if activate:
        key = str(uuid4())
        append(report, "activate", job_id=job, request_id=key)
        try:
            response, _ = with_session(gateway, password, lambda: gateway.request(
                "POST", f"{OTA_PATH}/{job}/activate", 202, headers={"Idempotency-Key": key}
            ))
            if check_job(response, job) not in {"rebooting", "succeeded"}:
                raise ValueError("the gateway did not accept activation")
        except TRANSPORT_ERRORS as error:
            close_after_transport_error(gateway, error)
            append(report, "activation_response_lost", job_id=job)
        verify_result(gateway, password, baseline, candidate, job, outcome, timeout, report)
    else:
        append(report, "result", outcome="staged", job_id=job)


def load_evidence(path):
    with path.open() as source:
        event = json.loads(source.readline(16385))
    if event["type"] != "baseline" or event["baseline"]["format"] != 1:
        raise ValueError("expected the first record from a local OTA staging report")
    return event["baseline"], event["candidate"], str(UUID(event["job_id"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="gateway HTTPS name")
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new JSON Lines evidence file")
    parser.add_argument("--timeout", type=int, default=120, help="seconds to observe OTA recovery")
    subcommands = parser.add_subparsers(dest="command", required=True)
    upload = subcommands.add_parser("stage", help="verify and upload a signed application")
    upload.add_argument("--current-image", type=Path, required=True)
    upload.add_argument("--image", type=Path, required=True)
    upload.add_argument("--manifest", type=Path, required=True)
    upload.add_argument("--job-id", type=UUID, help="resume a named upload on the previous image")
    upload.add_argument("--activate", action="store_true")
    upload.add_argument("--expect-rollback", action="store_true", help="observe a planned power-cut rollback")
    verify = subcommands.add_parser("verify", help="verify a previously staged job after a restart")
    verify.add_argument("--evidence", type=Path, required=True)
    verify.add_argument("--expect-rollback", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,126}", args.host):
        parser.error("--host must be a bare TLS hostname")
    if not 1 <= args.timeout <= 600:
        parser.error("--timeout must be between 1 and 600 seconds")
    if args.command == "stage" and args.expect_rollback and not args.activate:
        parser.error("--expect-rollback in stage requires --activate")
    outcome = "rolled_back" if args.expect_rollback else "succeeded"

    try:
        with args.out.open("x") as report:
            try:
                with Gateway(args.host, args.ca) as gateway:
                    password = getpass("Gateway admin password: ")
                    if args.command == "stage":
                        gateway.login(password)
                        stage(
                            gateway, password, read_image(args.current_image), args.image.read_bytes(),
                            args.manifest, str(args.job_id or uuid4()), args.activate,
                            outcome, args.timeout, report,
                        )
                    else:
                        baseline, candidate, job = load_evidence(args.evidence)
                        append(report, "baseline", job_id=job, baseline=baseline, candidate=candidate)
                        verify_result(gateway, password, baseline, candidate, job, outcome, args.timeout, report)
            except (OSError, HTTPException, ValueError, TypeError, KeyError) as error:
                append(report, "error", code=error_code(error))
                raise
        print(args.out)
    except (OSError, HTTPException, ValueError, TypeError, KeyError) as error:
        print(f"OTA probe failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
