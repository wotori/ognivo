"""Measure an Ethernet–PPP failover and return using read-only Fleet status."""

import argparse
from datetime import datetime
from getpass import getpass
from pathlib import Path
import ssl
import sys
from time import monotonic, sleep
from uuid import UUID

from bench_fleet import Fleet, TRANSPORT_ERRORS, https_host
from bench_probe import Gateway, HttpStatus, fingerprint, read_image
from bench_soak import append, error_code


ACTIONS = {
    "link": ("Disconnect the Ethernet cable", "Reconnect the Ethernet cable"),
    "relay": ("Block the gateway's Ethernet access to all configured relay endpoints",
              "Restore relay access while keeping the Ethernet link and DHCP path in place"),
}
FIRMWARE_FIELDS = ("hw_revision", "active_slot", "active_config_revision")
PROBE_ERRORS = TRANSPORT_ERRORS + (ValueError, KeyError, TypeError, EOFError)


def wait_for_path(fleet, image, baseline, previous_sessions, expected, timeout, report, stage):
    start = monotonic()
    deadline = start + timeout
    candidate = None
    while (requested := monotonic()) < deadline:
        try:
            status, _ = fleet.request("GET", "", 200)
        except HttpStatus as error:
            if error.status not in (502, 503, 504):
                raise
            status = None
        except ssl.SSLError:
            raise
        except TRANSPORT_ERRORS:
            fleet.gateway.connection.close()
            status = None

        if status is not None and not isinstance(status, dict):
            raise ValueError("Fleet returned an invalid status object")
        if status is None or status.get("link") != "online" or status.get("uplink") != expected:
            candidate = None
        else:
            if UUID(str(status["device_id"])) != fleet.device:
                raise ValueError("Fleet returned a different gateway")
            if (status["fw_version"], status.get("build_id")) != (image["version"], image["build_id"]):
                raise ValueError("Fleet reported a different application image")
            firmware = tuple(status[key] for key in FIRMWARE_FIELDS)
            if (not isinstance(firmware[0], str) or not firmware[0] or firmware[0] == "unknown"
                    or firmware[1] not in ("ota_0", "ota_1")
                    or type(firmware[2]) is not int or firmware[2] < 0):
                raise ValueError("Fleet did not report hardware, OTA slot and confirmed config revision")
            if baseline is not None and firmware != baseline:
                raise ValueError("hardware, OTA slot or confirmed config revision changed")

            if not status.get("management_session_id"):
                raise ValueError("Fleet must report a management session for an online gateway")
            session = UUID(str(status["management_session_id"]))
            observed_at = status.get("observed_at")
            if not isinstance(observed_at, str):
                raise ValueError("Fleet did not report a heartbeat timestamp")
            observed = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
            if observed.tzinfo is None:
                raise ValueError("Fleet reported a heartbeat timestamp without a timezone")
            if session in previous_sessions or status.get("time_quality") != "trusted":
                candidate = None
            elif (received := monotonic()) <= deadline:
                if candidate is None or candidate[0] != session:
                    candidate = session, observed, received
                elif candidate[1] < observed:
                    append(report, "path_confirmed", stage=stage, uplink=expected,
                           session_sha256=fingerprint(session.bytes),
                           first_seen_ms=round((candidate[2] - start) * 1000),
                           confirmed_ms=round((received - start) * 1000),
                           observed_at=observed_at, **dict(zip(FIRMWARE_FIELDS, firmware)))
                    return session, firmware
        sleep(max(0, min(requested + 1, deadline) - monotonic()))
    raise TimeoutError(f"{stage}: did not see two fresh Fleet reports on a new {expected} session")


def run(fleet, image, fault, timeout, report, prompt=input):
    append(report, "run_started", fault=fault, device_sha256=fingerprint(fleet.device.bytes), image=image)
    used = set()
    baseline = None
    interrupt, restore = ACTIONS[fault]
    for stage, expected, action in (("baseline", "ethernet", None),
                                    ("failover", "lte", interrupt), ("return", "ethernet", restore)):
        if action:
            prompt(f"Press Enter, then immediately perform this step. {action}. ")
        append(report, "stage_started", stage=stage, expected_uplink=expected)
        session, baseline = wait_for_path(fleet, image, baseline, used, expected, timeout, report, stage)
        used.add(session)
    append(report, "result", state="passed", fault=fault)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fleet", required=True, help="Fleet HTTPS origin")
    parser.add_argument("--fleet-ca", type=Path)
    parser.add_argument("--device", required=True, type=UUID)
    parser.add_argument("--image", required=True, type=Path, help="running Ognivo ESP32-S3 application image")
    parser.add_argument("--fault", required=True, choices=ACTIONS)
    parser.add_argument("--timeout", default=180, type=int, help="seconds allowed per stage")
    parser.add_argument("--out", required=True, type=Path, help="new JSONL report")
    args = parser.parse_args()
    if not 40 <= args.timeout <= 900:
        parser.error("--timeout must be between 40 and 900 seconds")

    try:
        image = read_image(args.image)
        with (Gateway(https_host(args.fleet), args.fleet_ca, timeout=4) as gateway,
              args.out.open("x") as report):
            try:
                fleet = Fleet(gateway, args.device, getpass("Fleet access token: "), kind="network")
                run(fleet, image, args.fault, args.timeout, report)
            except KeyboardInterrupt:
                append(report, "result", state="interrupted")
                return 130
            except PROBE_ERRORS as error:
                append(report, "result", state="failed", code=error_code(error))
                raise
        print(args.out)
    except PROBE_ERRORS as error:
        print(f"Fleet PPP probe failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
