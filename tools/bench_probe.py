"""Measure both serial paths on an isolated, provisioned ESP32-S3-ETH-M bench."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from getpass import getpass
import hashlib
from http.client import HTTPSConnection, HTTPException
from http.cookies import SimpleCookie
import json
from pathlib import Path
import re
import secrets
import socket
import ssl
import statistics
import struct
import sys
from threading import Barrier, BrokenBarrierError
from time import perf_counter_ns
import uuid


PORTS = {"rs232": 4001, "rs485": 1502}


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()


def config_hash(config):
    return fingerprint(json.dumps(config, sort_keys=True).encode())


def read_image(path):
    return describe_image(path.read_bytes())


def describe_image(image):
    # ESP32-S3 file header, first segment header, then esp_app_desc_t.
    if (
        not 184 <= len(image) <= 0x400000
        or image[0] != 0xE9
        or image[12:14] != b"\x09\x00"
        or image[32:36] != b"\x32\x54\xcd\xab"
        or image[80:112].split(b"\0", 1)[0] != b"ognivo-puls-g1"
        or not any(image[176:184])
    ):
        raise ValueError("expected an Ognivo ESP32-S3 application image (-app.bin)")
    return {
        "version": image[48:80].split(b"\0", 1)[0].decode("ascii"),
        "build_id": image[176:184].hex(),
        "sha256": fingerprint(image),
        "bytes": len(image),
    }


class HttpStatus(ValueError):
    def __init__(self, method, path, status):
        super().__init__(f"{method} {path} returned HTTP {status}")
        self.status = status


class PinnedHttpsConnection(HTTPSConnection):
    def __init__(self, host, address, context, timeout):
        super().__init__(host, context=context, timeout=timeout)
        self.address = address
        self.context = context

    def connect(self):
        connection = socket.create_connection((self.address, self.port), self.timeout)
        try:
            self.sock = self.context.wrap_socket(connection, server_hostname=self.host)
        except (OSError, ValueError):
            connection.close()
            raise


class Gateway:
    def __init__(self, host, ca, *, address=None, timeout=8):
        context = ssl.create_default_context(cafile=str(ca) if ca is not None else None)
        self.connection = (
            HTTPSConnection(host, timeout=timeout, context=context)
            if address is None else PinnedHttpsConnection(host, address, context, timeout)
        )
        self.origin = "https://" + host
        self.cookie = ""
        self.csrf = ""

    def request(self, method, path, status, payload=None, *, headers=None):
        request_headers = {"Accept": "application/json", **(headers or {})}
        if self.cookie:
            request_headers["Cookie"] = self.cookie
        if method != "GET":
            request_headers["Origin"] = self.origin
            if self.csrf:
                request_headers["X-CSRF-Token"] = self.csrf
        if isinstance(payload, bytes):
            request_headers["Content-Type"] = "application/octet-stream"
        elif payload is not None:
            request_headers["Content-Type"] = "application/json"
            payload = json.dumps(payload).encode()
        self.connection.request(method, path, body=payload, headers=request_headers)
        response = self.connection.getresponse()
        value = response.read(32769)
        if response.status != status:
            raise HttpStatus(method, path, response.status)
        if len(value) > 32768:
            raise ValueError(f"{path} returned an oversized response")
        return (json.loads(value) if value else None), response.headers

    def login(self, password):
        session, headers = self.request(
            "POST", "/api/v1/session", 200, {"username": "admin", "password": password}
        )
        cookie = SimpleCookie(headers.get("Set-Cookie", "")).get("gateway_session")
        csrf = session.get("csrf_token", "")
        if cookie is None or not re.fullmatch(r"[0-9a-f]{64}", cookie.value):
            raise ValueError("gateway did not return a session cookie")
        if not re.fullmatch(r"[0-9a-f]{64}", csrf):
            raise ValueError("gateway did not return a CSRF token")
        self.cookie = "gateway_session=" + cookie.value
        self.csrf = csrf
        if session.get("role") != "admin" or session.get("password_change_required"):
            raise ValueError("the bench requires an initialized admin account")

    def __enter__(self):
        return self

    def __exit__(self, exception_type, *_):
        try:
            if self.cookie:
                self.request("DELETE", "/api/v1/session", 204)
        except (OSError, ValueError, HTTPException):
            if exception_type is None:
                raise
        finally:
            self.connection.close()


def read_exact(connection, count):
    data = bytearray()
    while len(data) < count:
        chunk = connection.recv(count - len(data))
        if not chunk:
            raise ValueError("connection closed before a complete response")
        data.extend(chunk)
    return data


def raw(transaction, connection):
    payload = b"\x00\xff" + transaction.to_bytes(2, "big") + secrets.token_bytes(12)
    connection.sendall(payload)
    if read_exact(connection, len(payload)) != payload:
        raise ValueError("RS-232 loopback returned different bytes")


class ModbusException(ValueError):
    def __init__(self, code):
        super().__init__(f"SHT30 returned Modbus exception 0x{code:02x}")
        self.code = code


def sht30(transaction, connection):
    connection.sendall(struct.pack(">HHHBBHH", transaction, 0, 6, 1, 4, 0, 2))
    header = read_exact(connection, 6)
    received_transaction, protocol, length = struct.unpack(">HHH", header)
    if (received_transaction, protocol) != (transaction, 0) or length not in (3, 7):
        raise ValueError("Modbus TCP reply has the wrong transaction, protocol or length")
    body = read_exact(connection, length)
    if length == 3 and body[:2] == b"\x01\x84":
        raise ModbusException(body[2])
    if length != 7 or body[:3] != b"\x01\x04\x04":
        raise ValueError("SHT30 reply must contain two input registers from Unit ID 1")


def run_port(host, port, exchange, sync, rounds):
    times = []
    try:
        with socket.create_connection((host, port), timeout=5) as connection:
            connection.settimeout(5)
            for transaction in range(rounds):
                sync.wait(timeout=8)
                start = perf_counter_ns()
                exchange(transaction, connection)
                times.append((perf_counter_ns() - start) / 1_000_000)
    except (OSError, ValueError):
        sync.abort()
        raise
    ordered = sorted(times)
    return {
        "samples": len(times),
        "p50_ms": round(statistics.median(times), 3),
        "p95_ms": round(ordered[(len(times) * 95 + 99) // 100 - 1], 3),
        "max_ms": round(ordered[-1], 3),
    }


def snapshot(gateway, expected):
    status, _ = gateway.request("GET", "/api/v1/status", 200)
    if (status.get("fw_version"), status.get("build_id")) != (
        expected["version"], expected["build_id"]
    ):
        raise ValueError("gateway is running a different application image")
    if status.get("link") != "online" or status.get("time_quality") != "trusted":
        raise ValueError("gateway must report a working relay session and trusted time")
    config, headers = gateway.request("GET", "/api/v1/config", 200)
    revision = config["active_revision"]
    if (
        config.get("trial_job_id") is not None
        or revision != status["active_config_revision"]
        or headers.get("ETag") != f'"{revision}"'
    ):
        raise ValueError("configuration must be confirmed and stable")
    return {
        "device": fingerprint(uuid.UUID(status["device_id"]).bytes),
        "hw_revision": status["hw_revision"],
        "slot": status["active_slot"],
        "revision": revision,
        "config": config_hash(config["active_config"]),
        "memory": {key: status[key] for key in (
            "free_internal_bytes", "minimum_internal_bytes", "free_psram_bytes",
        )},
        "ports": status["ports"],
    }


def run(gateway, host, expected, rounds):
    before = snapshot(gateway, expected)
    sync = Barrier(2)
    with ThreadPoolExecutor(max_workers=2) as pool:
        probes = {
            key: pool.submit(run_port, host, PORTS[key], exchange, sync, rounds)
            for key, exchange in (("rs232", raw), ("rs485", sht30))
        }
        results = {}
        for key, probe in probes.items():
            try:
                results[key] = probe.result()
            except BrokenBarrierError:
                # When one port reports a real error, prefer that error to the barrier failure.
                pass
    if len(results) != len(probes):
        raise ValueError("parallel port synchronization timed out")

    after = snapshot(gateway, expected)
    fields = ("device", "slot", "revision", "config")
    if any(before[key] != after[key] for key in fields):
        raise ValueError("device, slot or configuration changed during measurement")
    for key, result in results.items():
        counters = ("rx_bytes", "tx_bytes", "timeouts", "crc_errors", "overruns")
        delta = {name: after["ports"][key][name] - before["ports"][key][name] for name in counters}
        if delta["rx_bytes"] <= 0 or delta["tx_bytes"] <= 0 or min(delta.values()) < 0:
            raise ValueError(f"{key} UART counters did not advance consistently")
        result["uart_delta"] = delta
    return {
        "format": 1,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "image": expected,
        **{key: after[key] for key in fields},
        "memory": {"before": before["memory"], "after": after["memory"]},
        "parallel": results,
    }


def compare(current, previous):
    keys = ("device", "revision", "config")
    if previous["format"] != current["format"] or any(previous[key] != current[key] for key in keys):
        raise ValueError("previous probe must use the same board and confirmed configuration")
    if previous["image"]["build_id"] == current["image"]["build_id"]:
        raise ValueError("both probes recorded the same build")
    if previous["image"]["version"] != current["image"]["version"]:
        raise ValueError("compare builds of the same firmware version")
    for key in PORTS:
        if previous["parallel"][key]["samples"] != current["parallel"][key]["samples"]:
            raise ValueError("both builds must run the same number of samples")
    return {
        "previous_build_id": previous["image"]["build_id"],
        "image_bytes_delta": current["image"]["bytes"] - previous["image"]["bytes"],
        "minimum_internal_bytes_delta": (
            current["memory"]["after"]["minimum_internal_bytes"]
            - previous["memory"]["after"]["minimum_internal_bytes"]
        ),
        "p95_ms_delta": {
            key: round(current["parallel"][key]["p95_ms"] - previous["parallel"][key]["p95_ms"], 3)
            for key in PORTS
        },
    }


def verify_rollback(current, previous, job, requested_id):
    restored = ("device", "revision", "config", "slot", "image")
    if previous["format"] != current["format"] or any(
        current[key] != previous[key] for key in restored
    ):
        raise ValueError("the previous application, slot and configuration must be restored")
    if (
        job["job_id"] != requested_id
        or job["kind"] != "firmware_update"
        or job["state"] != "rolled_back"
        or job["reason"] != "previous_slot"
        or job["active_slot"] != current["slot"]
    ):
        raise ValueError("firmware job did not record rollback to the previous slot")
    return {
        "job_id": requested_id,
        "state": job["state"],
        "reason": job["reason"],
        "active_slot": job["active_slot"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="gateway HTTPS name on the wired bench network")
    parser.add_argument("--ca", required=True, type=Path)
    parser.add_argument("--image", required=True, type=Path)
    parser.add_argument("--rounds", default=10, type=int)
    parser.add_argument("--previous", type=Path, help="probe JSON for the other build")
    parser.add_argument("--rollback-job", type=uuid.UUID, help="verify this OTA job against --previous")
    parser.add_argument("--out", required=True, type=Path, help="new JSON evidence file")
    args = parser.parse_args()
    if args.rollback_job and args.previous is None:
        parser.error("--rollback-job requires --previous")
    if not 1 <= args.rounds <= 20:
        parser.error("--rounds must be between 1 and 20")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,126}", args.host):
        parser.error("--host must be a bare TLS hostname")

    try:
        expected = read_image(args.image)
        previous = json.loads(args.previous.read_text()) if args.previous else None
        with Gateway(args.host, args.ca) as gateway:
            gateway.login(getpass("Gateway admin password: "))
            evidence = run(gateway, args.host, expected, args.rounds)
            if args.rollback_job:
                job_id = str(args.rollback_job)
                job, _ = gateway.request("GET", f"/api/v1/jobs/{job_id}", 200)
                evidence["rollback"] = verify_rollback(evidence, previous, job, job_id)
            elif previous is not None:
                evidence["comparison"] = compare(evidence, previous)
        with args.out.open("x") as report:
            json.dump(evidence, report, indent=2)
            report.write("\n")
        print(args.out)
    except (OSError, ValueError, KeyError, TypeError, HTTPException, BrokenBarrierError) as error:
        print(f"Bench probe failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
