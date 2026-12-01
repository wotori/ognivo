"""Record a long Ethernet/RS-232/RS-485 acceptance run on one provisioned gateway."""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from getpass import getpass
from http.client import HTTPException
import json
from math import ceil
import os
from pathlib import Path
import re
import socket
import ssl
import statistics
import sys
from time import monotonic, sleep
import uuid

from bench_probe import (
    Gateway, HttpStatus, ModbusException, PORTS, fingerprint, raw, read_image, sht30, snapshot,
)

EXCHANGES = {"rs232": raw, "rs485": sht30}
PATHS = ("https", *EXCHANGES)
COUNTERS = ("rx_bytes", "tx_bytes", "timeouts", "crc_errors", "overruns")
DIAGNOSTICS = (
    "uptime_ms", "task_count", "free_internal_bytes", "minimum_internal_bytes",
    "free_psram_bytes", "dropped_measurements",
)


class BenchChanged(ValueError):
    """The image, provisioned device or confirmed configuration changed."""


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def append(report, kind, **fields):
    record = {"type": kind, "utc": timestamp(), **fields}
    report.write(json.dumps(record, allow_nan=False, separators=(",", ":")) + "\n")
    report.flush()
    os.fsync(report.fileno())


def error_code(error):
    if isinstance(error, ModbusException):
        return f"modbus_{error.code:02x}"
    if isinstance(error, HttpStatus):
        return f"http_{error.status}"
    if isinstance(error, ssl.SSLCertVerificationError):
        return "tls_verification"
    if isinstance(error, TimeoutError):
        return "timeout"
    if isinstance(error, OSError):
        return "io"
    return "invalid_response"


def with_session(gateway, password, fetch):
    try:
        return fetch()
    except HttpStatus as error:
        if error.status != 401:
            raise
    gateway.cookie = gateway.csrf = ""
    try:
        gateway.login(password)
    except HttpStatus as error:
        if error.status in (401, 403, 429):
            raise BenchChanged("gateway rejected renewal of the bench session") from error
        raise
    return fetch()


def get(gateway, path, password):
    return with_session(gateway, password, lambda: gateway.request("GET", path, 200)[0])


def count(value):
    if type(value) is not int or value < 0:
        raise ValueError("invalid counter")
    return value


def flag(value):
    if type(value) is not bool:
        raise ValueError("invalid state flag")
    return value


def storage_usage(storage):
    card = storage["microsd"]
    state = card["state"]
    if state not in ("disabled", "unavailable", "ready", "invalid_journal", "io_error"):
        raise ValueError("invalid microSD state")
    capacity = count(card["capacity"])
    microsd = {"state": state, "capacity": capacity}
    if state == "ready":
        queued = count(card["queued"])
        if not capacity or queued > capacity:
            raise ValueError("invalid microSD occupancy")
        microsd["queued"] = queued
    elif capacity or "queued" in card:
        raise ValueError("inaccessible microSD reported space or occupancy")
    observation = {"nvs_capacity": count(storage["nvs_capacity"]), "microsd": microsd}
    if "nvs_queued" in storage:
        queued = count(storage["nvs_queued"])
        if queued > observation["nvs_capacity"]:
            raise ValueError("invalid NVS occupancy")
        observation["nvs_queued"] = queued
    return observation


def verify_identity(status, baseline, image):
    observed = (
        fingerprint(uuid.UUID(status["device_id"]).bytes), status["hw_revision"],
        status["fw_version"], status["build_id"], status["active_slot"],
        status["active_config_revision"],
    )
    expected = (
        baseline["device"], baseline["hw_revision"], image["version"], image["build_id"],
        baseline["slot"], baseline["revision"],
    )
    if observed != expected:
        raise BenchChanged("gateway identity, application, slot or configuration revision changed")


def management(gateway, password, baseline, image):
    started = monotonic()
    try:
        status = get(gateway, "/api/v1/status", password)
        verify_identity(status, baseline, image)
        diag = get(gateway, "/api/v1/diagnostics/report", password)["diagnostics"]
        if diag["schema_version"] != 1:
            raise ValueError("unsupported diagnostic schema")
        if (diag["effective_config_revision"], diag["active_slot"]) != (
            baseline["revision"], baseline["slot"]
        ) or diag.get("config_trial") is not None:
            raise BenchChanged("gateway configuration or active slot changed")
        observation = {name: count(diag[name]) for name in DIAGNOSTICS}
        for name in ("ethernet_up", "relay_online", "time_trusted"):
            observation[name] = flag(diag[name])
        if "relay_position" in diag:
            position = count(diag["relay_position"])
            if not 1 <= position <= 9:
                raise ValueError("invalid relay position")
            observation["relay_position"] = position
        observation["uart"] = {
            port: {name: count(diag[port][name]) for name in COUNTERS} for port in EXCHANGES
        }
        if "telemetry_storage" in diag:
            observation["telemetry_storage"] = storage_usage(diag["telemetry_storage"])
    except BenchChanged:
        raise
    except (OSError, HTTPException, ValueError, KeyError, TypeError) as error:
        gateway.connection.close()
        return {"error": error_code(error)}
    return {"latency_ms": round((monotonic() - started) * 1000, 3), **observation}


def probe(host, port, sequence):
    try:
        with socket.create_connection((host, PORTS[port]), timeout=5) as connection:
            connection.settimeout(5)
            started = monotonic()
            EXCHANGES[port](sequence % 65536, connection)
            return {"latency_ms": round((monotonic() - started) * 1000, 3)}
    except (OSError, ValueError) as error:
        return {"error": error_code(error)}


def summarize(path, latencies, failures):
    ordered = sorted(latencies[path])
    result = {"ok": len(ordered), "errors": dict(failures[path])}
    if ordered:
        result.update(
            p50_ms=round(statistics.median(ordered), 3),
            p95_ms=ordered[ceil(len(ordered) * 0.95) - 1],
            max_ms=ordered[-1],
        )
    return result


def run(gateway, host, password, image, duration, interval, report):
    baseline = snapshot(gateway, image)
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", baseline["hw_revision"]):
        raise ValueError("invalid board revision")
    append(
        report, "start", format=1, image=image, seconds=duration, interval_seconds=interval,
        **{key: baseline[key] for key in ("device", "hw_revision", "slot", "revision", "config")},
    )
    started = monotonic()
    slots = ceil(duration / interval)
    latencies = {key: [] for key in PATHS}
    failures = {key: Counter() for key in PATHS}
    sample_count = missed = relay_offline = relay_changes = uptime_decreases = 0
    minimum_heap = previous_position = previous_uptime = None
    outcome = "interrupted"
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            index = 0
            while index < slots:
                sleep(max(0, started + index * interval - monotonic()))
                elapsed = monotonic() - started
                current = min(int(elapsed // interval), slots)
                if elapsed >= duration:
                    current = slots
                if current > index:
                    append(report, "gap", first_sample=index, skipped=current - index)
                    missed += current - index
                    index = current
                if index == slots:
                    break
                pending = {port: pool.submit(probe, host, port, index) for port in EXCHANGES}
                observation = management(gateway, password, baseline, image)
                results = {port: future.result() for port, future in pending.items()}
                results["https"] = observation
                for path, result in results.items():
                    if "error" in result:
                        failures[path][result["error"]] += 1
                    else:
                        latencies[path].append(result["latency_ms"])
                if "error" not in observation:
                    uptime = observation["uptime_ms"]
                    uptime_decreases += previous_uptime is not None and uptime < previous_uptime
                    previous_uptime = uptime
                    relay_offline += not observation["relay_online"]
                    position = observation.get("relay_position")
                    if position is not None:
                        relay_changes += previous_position is not None and position != previous_position
                        previous_position = position
                    available = observation["minimum_internal_bytes"]
                    minimum_heap = available if minimum_heap is None else min(available, minimum_heap)
                append(report, "sample", index=index, elapsed_seconds=round(elapsed, 3), paths=results)
                sample_count += 1
                index += 1
        sleep(max(0, started + duration - monotonic()))
        final = with_session(gateway, password, lambda: snapshot(gateway, image))
        if any(final[key] != baseline[key] for key in ("device", "hw_revision", "slot", "revision", "config")):
            raise BenchChanged("gateway or confirmed configuration changed at the end of the run")
        outcome = "recorded"
    except BenchChanged:
        outcome = "bench_changed"
        raise
    finally:
        append(
            report, "summary", outcome=outcome, elapsed_seconds=round(monotonic() - started, 3),
            scheduled=slots, samples=sample_count, skipped=missed,
            relay_offline_samples=relay_offline, relay_position_changes=relay_changes,
            uptime_decreases=uptime_decreases, minimum_internal_bytes=minimum_heap,
            paths={path: summarize(path, latencies, failures) for path in PATHS},
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="HTTPS name of a provisioned bench gateway")
    parser.add_argument("--ca", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path, help="new JSON Lines evidence file")
    parser.add_argument("--seconds", type=int, default=72 * 3600)
    parser.add_argument("--interval", type=int, default=5, help="seconds between scheduled polls")
    args = parser.parse_args()
    if not 1 <= args.interval <= args.seconds <= 72 * 3600:
        parser.error("expected an interval of at least 1 second and a duration of up to 72 hours")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,126}", args.host):
        parser.error("--host must be a bare TLS hostname")
    try:
        image = read_image(args.image)
        with args.out.open("x") as report, Gateway(args.host, args.ca) as gateway:
            password = getpass("Gateway admin password: ")
            gateway.login(password)
            run(gateway, args.host, password, image, args.seconds, args.interval, report)
        print(args.out)
    except KeyboardInterrupt:
        print("Bench soak interrupted", file=sys.stderr)
        return 130
    except (OSError, HTTPException, ValueError, KeyError, TypeError) as error:
        print(f"Bench soak failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
