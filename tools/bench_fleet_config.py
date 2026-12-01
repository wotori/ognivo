"""Verify a Fleet Ethernet trial on a provisioned, isolated Ognivo bench."""

import argparse
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from getpass import getpass
from http.client import HTTPException
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
import ssl
import sys
from time import monotonic, sleep
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from bench_probe import Gateway, HttpStatus, fingerprint, read_image
from bench_soak import append, error_code

TRANSPORT_ERRORS = (OSError, HTTPException)
TERMINAL = {"succeeded", "rolled_back", "cancelled", "failed", "expired", "unknown_outcome"}
CONFIG = "/api/v1/config"
STATUS = "/api/v1/status"


def https_host(url):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment
            or parsed.port == 0):
        raise ValueError("expected an HTTPS origin")
    return parsed.netloc


def expiry(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(timespec="seconds")


def config_hash(config):
    return fingerprint(json.dumps(config, sort_keys=True).encode())


def active(snapshot):
    return snapshot["active_revision"], snapshot["active_config"]


def trial_matches(trial, job, revision, state):
    return (trial.get("job_id"), trial.get("config_revision"), trial.get("state")) == (
        job, revision, state,
    )


class Fleet:
    def __init__(self, gateway, device, token):
        self.gateway = gateway
        self.device = device
        self.path = f"/api/v1/devices/{device}"
        self.authorization = {"Authorization": "Bearer " + token}

    def request(self, method, route, status, body=None, **headers):
        return self.gateway.request(
            method, self.path + route, status, body, headers={**self.authorization, **headers},
        )

    def config(self):
        return self.request("GET", "/config", 200)

    def job(self, job):
        result, _ = self.request("GET", f"/jobs/{job}", 200)
        if result["job_id"] != job or result["kind"] != "config":
            raise ValueError("Fleet returned a different job")
        return result

    def submit(self, method, path, job, body, report, **headers):
        try:
            result, _ = self.request(method, path, 202, body, **{"Idempotency-Key": job, **headers})
        except ssl.SSLError:
            raise
        except TRANSPORT_ERRORS as error:
            # A lost reply does not establish whether Fleet stored the write.
            self.gateway.connection.close()
            append(report, "submission_uncertain", job_id=job, code=error_code(error))
            return
        if result["job_id"] != job or result["kind"] != "config":
            raise ValueError("Fleet acknowledged a different job")


def local_config(connect, address, password, device, image, slot=None):
    with connect(address) as gateway:
        gateway.login(password)
        status, _ = gateway.request("GET", STATUS, 200)
        if (UUID(status["device_id"]) != device
                or (status["fw_version"], status["build_id"]) != (image["version"], image["build_id"])
                or (slot is not None and status["active_slot"] != slot)):
            raise ValueError("local HTTPS reported a different gateway, image or slot")
        snapshot, headers = gateway.request("GET", CONFIG, 200)
    if (snapshot["active_revision"] != status["active_config_revision"]
            or headers.get("ETag") != f'"{snapshot["active_revision"]}"'):
        raise ConnectionError("local status changed while reading the configuration")
    readiness = status["link"] == "online" and status["time_quality"] == "trusted"
    return snapshot, status["active_slot"], readiness


def run(fleet, connect, password, image, from_ip, ethernet, outcome, report, timeout=150):
    to_ip = ethernet["address"]
    local, slot, online = local_config(connect, from_ip, password, fleet.device, image)
    snapshot, headers = fleet.config()
    reported = snapshot["reported"]
    baseline = active(local)
    revision = baseline[0] + 1
    desired_revision = snapshot["desired_revision"]
    fleet_tag = headers.get("ETag")
    if (not online or not reported or active(reported) != baseline
            or any(value.get("trial_job_id") or value.get("trial") for value in (local, reported))
            or fleet_tag != f'"{desired_revision}"'):
        raise ValueError("local and Fleet must agree on a stable configuration with a working relay")
    current_ethernet = baseline[1]["network"]["ethernet"]
    if from_ip == to_ip or (current_ethernet["mode"] == "static" and current_ethernet["address"] != from_ip):
        raise ValueError("source and candidate must be distinct, and the source must match the static configuration")

    candidate = deepcopy(baseline[1])
    candidate["network"]["ethernet"] = ethernet
    job = str(uuid4())
    append(report, "baseline", job_id=job, device_sha256=fingerprint(fleet.device.bytes),
           image=image, slot=slot, active_revision=baseline[0], desired_revision=desired_revision,
           active_sha256=config_hash(baseline[1]), candidate_sha256=config_hash(candidate), outcome=outcome)
    deadline = monotonic() + timeout
    fleet.submit("PUT", "/config", job, {
        "base_revision": baseline[0], "config": candidate, "expires_at": expiry(120),
    }, report, **{"If-Match": fleet_tag})

    expected_state = "succeeded" if outcome == "confirm" else "rolled_back"
    expected = (revision, candidate) if outcome == "confirm" else baseline
    final_ip = to_ip if outcome == "confirm" else from_ip
    verified_candidate = False
    confirmation = None
    while monotonic() < deadline:
        try:
            result = fleet.job(job)
            snapshot, _ = fleet.config()
            reported = snapshot["reported"] or {}
            if snapshot["desired_revision"] != desired_revision + 1 or snapshot["desired_config"] != candidate:
                raise ValueError("the desired configuration changed during the bench trial")
            if result["state"] in TERMINAL:
                if result["state"] != expected_state or not verified_candidate:
                    raise ValueError(f"unexpected trial outcome {result['state']}")
                if (result.get("config_revision") == revision and active(reported) == expected
                        and trial_matches(reported.get("last_trial") or {}, job, revision, expected_state)
                        and not reported.get("trial_job_id") and not reported.get("trial")):
                    local, _, online = local_config(connect, final_ip, password, fleet.device, image, slot)
                    if (online and active(local) == expected and not local.get("trial_job_id")
                            and not local.get("trial")
                            and trial_matches(local.get("last_trial") or {}, job, revision, expected_state)):
                        if confirmation:
                            confirmed = fleet.job(confirmation)
                            if confirmed["state"] not in TERMINAL:
                                sleep(2)
                                continue
                            if not trial_matches(confirmed, confirmation, revision, "succeeded"):
                                raise ValueError("the Fleet confirmation did not succeed")
                        append(report, "result", job_id=job, state=expected_state,
                               active_revision=expected[0], active_sha256=config_hash(expected[1]))
                        return

            candidate_trial = reported.get("trial") or {}
            observed_at = monotonic()
            if (not verified_candidate and result["state"] == "awaiting_confirmation"
                    and result.get("config_revision") == revision and active(reported) == baseline
                    and reported.get("trial_job_id") == job
                    and trial_matches(candidate_trial, job, revision, "awaiting_confirmation")
                    and candidate_trial.get("ethernet_reconnect") == {"mode": "static", "address": to_ip}):
                local, _, online = local_config(connect, to_ip, password, fleet.device, image, slot)
                local_trial = local.get("trial") or {}
                if (online and active(local) == baseline and local.get("trial_job_id") == job
                        and trial_matches(local_trial, job, revision, "awaiting_confirmation")
                        and local_trial.get("ethernet_reconnect") == candidate_trial["ethernet_reconnect"]):
                    verified_candidate = True
                    append(report, "candidate_verified", job_id=job, config_revision=revision)
                    if outcome == "confirm":
                        remaining = min(candidate_trial["remaining_seconds"], local_trial["remaining_seconds"])
                        seconds = min(30, int(remaining - (monotonic() - observed_at)) - 2)
                        if seconds < 5:
                            raise ValueError("the verified candidate has too little time left to confirm")
                        confirmation = str(uuid4())
                        append(report, "confirmation_requested", job_id=confirmation, target_job_id=job)
                        fleet.submit("POST", "/commands", confirmation, {
                            "kind": "config.confirm", "target_job_id": job,
                            "config_revision": revision, "expires_at": expiry(seconds),
                        }, report)
        except HttpStatus as error:
            if error.status not in (404, 502, 503, 504):
                raise
        except ssl.SSLError:
            raise
        except TRANSPORT_ERRORS:
            fleet.gateway.connection.close()
        sleep(2)
    raise TimeoutError("timed out waiting for the trial and matching Fleet and local reports")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fleet", required=True, help="Fleet HTTPS origin")
    parser.add_argument("--fleet-ca", type=Path)
    parser.add_argument("--device", required=True, type=UUID)
    parser.add_argument("--host", required=True, help="gateway HTTPS name from its certificate")
    parser.add_argument("--ca", required=True, type=Path, help="gateway HTTPS CA")
    parser.add_argument("--image", required=True, type=Path, help="currently running -app.bin")
    parser.add_argument("--from-ip", required=True, type=IPv4Address)
    parser.add_argument("--to-ip", required=True, type=IPv4Address)
    parser.add_argument("--prefix", required=True, type=int, choices=range(1, 33), metavar="1..32")
    parser.add_argument("--gateway", type=IPv4Address)
    parser.add_argument("--dns", action="append", default=[], type=IPv4Address)
    parser.add_argument("--outcome", required=True, choices=("rollback", "confirm"))
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    try:
        fleet_host = https_host(args.fleet)
        device_host = https_host("https://" + args.host)
        network = IPv4Network((args.to_ip, args.prefix), strict=False)
        if len(args.dns) > 2 or (args.gateway and args.gateway not in network):
            raise ValueError("use at most two DNS servers and a default gateway within the candidate subnet")
        if args.to_ip == args.from_ip:
            raise ValueError("source and candidate addresses must differ")
        ethernet = {
            "mode": "static", "address": str(args.to_ip), "prefix_length": args.prefix,
            "gateway": str(args.gateway) if args.gateway else None, "dns": list(map(str, args.dns)),
        }
        image = read_image(args.image)

        def connect(address):
            return Gateway(device_host, args.ca, address=address, timeout=2)

        with args.out.open("x") as report:
            try:
                with Gateway(fleet_host, args.fleet_ca, timeout=3) as gateway:
                    fleet = Fleet(gateway, args.device, getpass("Fleet access token: "))
                    run(fleet, connect, getpass("Gateway admin password: "), image, str(args.from_ip),
                        ethernet, args.outcome, report)
            except (OSError, HTTPException, ValueError, TypeError, KeyError) as error:
                append(report, "error", code=error_code(error))
                raise
        print(args.out)
    except (OSError, HTTPException, ValueError, TypeError, KeyError) as error:
        print(f"Fleet config probe failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
