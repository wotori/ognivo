"""Measure Ethernet, trusted UTC and relay startup on an isolated Ognivo bench."""

import argparse
from getpass import getpass
from http.client import HTTPException
from pathlib import Path
import re
import ssl
import sys
from time import monotonic, sleep
from uuid import UUID

from bench_probe import Gateway, HttpStatus, fingerprint, read_image
from bench_soak import append, count, error_code, flag, get

CLOCK_SOURCES = ("retained", "signed", "service")


def observation(report, status, image):
    if (status["fw_version"], status["build_id"]) != (image["version"], image["build_id"]):
        raise ValueError("the running application does not match the bench image")
    diagnostics = report["diagnostics"]
    if "startup" not in report or diagnostics["schema_version"] != 1:
        raise ValueError("the gateway does not report startup timing")
    if diagnostics["active_slot"] != status["active_slot"]:
        raise ValueError("the active slot changed while sampling")
    startup = report["startup"]
    sample = {
        "device_sha256": fingerprint(UUID(status["device_id"]).bytes),
        "slot": status["active_slot"], "revision": count(status["active_config_revision"]),
        "uptime_ms": count(diagnostics["uptime_ms"]),
        "ethernet_up": flag(diagnostics["ethernet_up"]),
        "time_trusted": flag(diagnostics["time_trusted"]),
        "relay_online": flag(diagnostics["relay_online"]),
    }
    for field in ("ethernet_address_ms", "relay_online_ms"):
        if field in startup:
            sample[field] = count(startup[field])
    if "relay_position" in diagnostics:
        sample["relay_position"] = position(diagnostics["relay_position"])
    if "clock" in startup:
        clock = startup["clock"]
        source = clock["source"]
        if source not in CLOCK_SOURCES:
            raise ValueError("the gateway reported an unknown clock source")
        sample["clock"] = {"source": source, "ready_ms": count(clock["ready_ms"])}
        if source == "signed":
            sample["clock"]["server_position"] = position(clock["server_position"])
    ethernet = sample.get("ethernet_address_ms")
    ready = sample.get("clock", {}).get("ready_ms")
    relay = sample.get("relay_online_ms")
    if (any(mark is not None and mark > sample["uptime_ms"] for mark in (ethernet, ready, relay))
            or (relay is not None and (ethernet is None or ready is None or relay < max(ethernet, ready)))):
        raise ValueError("the gateway reported inconsistent startup timestamps")
    return sample


def position(value):
    observed = count(value)
    if not 1 <= observed <= 9:
        raise ValueError("the server position must be between 1 and 9")
    return observed


def verify_clock(sample, expected, server_position):
    clock = sample.get("clock")
    if expected == "untrusted":
        if clock or sample["time_trusted"] or "relay_online_ms" in sample or sample["relay_online"]:
            raise ValueError("the gateway trusted UTC or opened relay during the outage")
        return sample["ethernet_up"] and "ethernet_address_ms" in sample
    if clock and (clock["source"] != expected
                  or (server_position is not None and clock.get("server_position") != server_position)):
        raise ValueError("the gateway used an unexpected clock source")
    return (clock is not None and sample["time_trusted"] and sample["ethernet_up"]
            and sample["relay_online"] and "relay_online_ms" in sample)


def run(gateway, password, image, expected, server_position, timeout, hold, report):
    append(report, "start", expected_clock=expected, expected_time_server_position=server_position, image=image)
    deadline = monotonic() + timeout
    baseline = None
    untrusted_since = None
    while monotonic() < deadline:
        try:
            status = get(gateway, "/api/v1/status", password)
            sample = observation(get(gateway, "/api/v1/diagnostics/report", password), status, image)
        except (OSError, HTTPException, HttpStatus) as error:
            if (isinstance(error, ssl.SSLError)
                    or isinstance(error, HttpStatus) and error.status not in (502, 503, 504)):
                raise
            gateway.connection.close()
            append(report, "sample_unavailable", code=error_code(error))
            if untrusted_since is not None:
                raise ConnectionError("lost local HTTPS during the untrusted-time observation") from error
            sleep(2)
            continue
        identity = tuple(sample[field] for field in ("device_sha256", "slot", "revision"))
        if baseline and (identity != baseline[0] or sample["uptime_ms"] < baseline[1]):
            raise ValueError("the boot, configuration or gateway changed during the run")
        baseline = identity, sample["uptime_ms"]
        append(report, "sample", **sample)
        if verify_clock(sample, expected, server_position):
            if expected != "untrusted":
                ethernet = sample["ethernet_address_ms"]
                ready = sample["clock"]["ready_ms"]
                append(report, "result", clock_wait_after_ethernet_ms=max(ready - ethernet, 0),
                       relay_wait_after_ethernet_ms=sample["relay_online_ms"] - ethernet, **sample)
                return
            now = monotonic()
            if untrusted_since is None:
                untrusted_since = now
            if now - untrusted_since >= hold:
                append(report, "result", observed_seconds=round(now - untrusted_since, 3), **sample)
                return
        elif untrusted_since is not None:
            raise ValueError("lost Ethernet during the untrusted-time observation")
        sleep(2)
    raise TimeoutError("the expected startup state was not confirmed before the deadline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="gateway HTTPS name from its certificate")
    parser.add_argument("--ca", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path, help="currently running -app.bin")
    parser.add_argument("--expect", required=True, choices=(*CLOCK_SOURCES, "untrusted"))
    parser.add_argument("--time-position", type=int, choices=range(1, 10))
    parser.add_argument("--timeout", type=int, default=150)
    parser.add_argument("--untrusted-seconds", type=int, default=30)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,126}", args.host):
        parser.error("--host must be a bare TLS hostname")
    if args.time_position is not None and args.expect != "signed":
        parser.error("--time-position requires --expect signed")
    if args.timeout < 1 or (args.expect == "untrusted" and not 1 <= args.untrusted_seconds < args.timeout):
        parser.error("the observation interval must fit in the positive total timeout")
    try:
        image = read_image(args.image)
        with args.out.open("x") as report, Gateway(args.host, args.ca, timeout=3) as gateway:
            try:
                run(gateway, getpass("Gateway admin password: "), image, args.expect,
                    args.time_position, args.timeout, args.untrusted_seconds, report)
            except (OSError, HTTPException, ValueError, TypeError, KeyError) as error:
                append(report, "error", code=error_code(error))
                raise
        print(args.out)
    except (OSError, HTTPException, ValueError, TypeError, KeyError) as error:
        print(f"Startup probe failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
