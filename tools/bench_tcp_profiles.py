"""Verify transparent TCP client failover and UART framing on a wired G1 bench."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from getpass import getpass
from http.client import HTTPException
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
from select import select
import socket
import sys
from time import monotonic, sleep

from bench_probe import Gateway, fingerprint, read_exact, read_image, snapshot


PREAMBLE = b"\x00\xa2"
FRAME = {"idle_ms": 150, "max_bytes": 256, "max_wait_ms": 200, "delimiter_hex": "0d0a"}
SERIAL = {"baud_rate": 9600, "data_bits": 8, "parity": "none", "stop_bits": 1}


def milliseconds(seconds):
    return round(seconds * 1000, 3)


def validate_profile(gateway, baseline, number, address, ports):
    settings, _ = gateway.request("GET", "/api/v1/config", 200)
    config = settings["active_config"]
    if (
        settings.get("trial_job_id") is not None
        or settings["active_revision"] != baseline["revision"]
        or fingerprint(json.dumps(config, sort_keys=True).encode()) != baseline["config"]
    ):
        raise ValueError("the confirmed configuration changed before the probe")
    profiles = config.get("connections", [])
    if number > len(profiles):
        raise ValueError("the bench TCP client profile is missing")
    profile = profiles[number - 1]
    transport = profile["transport"]
    frame = dict(profile.get("frame", {}))
    frame["delimiter_hex"] = frame.get("delimiter_hex", "").casefold()
    if (
        not profile["enabled"]
        or profile["port"] != "rs232"
        or profile["protocol"] != "raw"
        or profile.get("utc_hours") or profile.get("utc_windows")
        or transport.get("mode") != "client"
        or transport.get("addresses") != [{"host": str(address), "port": port} for port in ports]
        or profile.get("identification_hex", "").casefold() != PREAMBLE.hex()
        or frame != FRAME
    ):
        raise ValueError("the bench profile must match the address order, preamble and framing in docs/bench.md")
    uart = config["ports"]["rs232"]
    if uart["mode"] != "raw" or {key: uart[key] for key in SERIAL} != SERIAL:
        raise ValueError("RS-232 must be in transparent mode at 9600 8N1")
    if "serial" in profile and profile["serial"] != {"rx": SERIAL, "tx": SERIAL}:
        raise ValueError("both directions must use 9600 8N1")
    ack = profile.get("identification_ack")
    return bytes.fromhex(ack["expected_hex"]) if ack else b""


def accept_peer(listener, peer, deadline):
    while monotonic() < deadline:
        listener.settimeout(max(deadline - monotonic(), 0.001))
        connection, (host, _) = listener.accept()
        if host == str(peer):
            connection.settimeout(2)
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return connection
        connection.close()
    raise TimeoutError("gateway did not connect to the expected listener")


def wait_online(gateway, baseline, profile, position, deadline, uplink=None):
    while monotonic() < deadline:
        status, _ = gateway.request("GET", "/api/v1/status", 200)
        if status.get("active_config_revision") != baseline["revision"]:
            raise ValueError("the active configuration changed during failover")
        states = status.get("tcp_connections", [])
        positions = status.get("tcp_client_address_positions")
        if positions is None:
            raise ValueError("the firmware did not report TCP client address positions")
        reported = status.get("tcp_client_uplinks", [])
        actual = reported[profile - 1] if len(reported) >= profile else None
        if (
            len(states) >= profile and len(positions) >= profile
            and (states[profile - 1], positions[profile - 1]) == ("online", position)
            and (uplink is None or actual == uplink)
        ):
            return actual
        sleep(0.05)
    required = f" on {uplink}" if uplink else ""
    raise TimeoutError(f"profile {profile} did not report online at address {position}{required}")


def exchange(connection, fragments, timeout=2.0):
    """Measure a scheduled TCP write and compare the complete echoed byte stream."""
    expected = b"".join(data for _, data in fragments)
    received = bytearray()
    sending = iter(fragments)
    upcoming = next(sending, None)
    start = monotonic()
    deadline = start + timeout
    first_byte = None
    send_times = []
    while len(received) < len(expected):
        now = monotonic()
        if now >= deadline:
            raise TimeoutError("loopback did not return the complete byte stream")
        if upcoming and now >= start + upcoming[0]:
            connection.sendall(upcoming[1])
            send_times.append(now)
            upcoming = next(sending, None)

        wake = deadline if upcoming is None else min(deadline, start + upcoming[0])
        if select([connection], [], [], max(wake - monotonic(), 0))[0]:
            chunk = connection.recv(len(expected) - len(received) + 1)
            if not chunk:
                raise ValueError("the profile disconnected during UART loopback")
            observed_at = monotonic()
            if first_byte is None:
                first_byte = observed_at
            received.extend(chunk)
            if not expected.startswith(received):
                raise ValueError("loopback returned a different byte stream")

    if upcoming is not None:
        raise ValueError("loopback returned data before the matching write")
    return {
        "bytes": len(received),
        "first_byte_ms": milliseconds(first_byte - start),
        "complete_ms": milliseconds(observed_at - start),
        "last_write_ms": milliseconds(send_times[-1] - start),
        "max_write_gap_ms": milliseconds(max(
            (end - begin for begin, end in zip(send_times, send_times[1:])), default=0,
        )),
    }


def expect_quiet(connection):
    if select([connection], [], [], 0.25)[0]:
        raise ValueError("unexpected data or disconnection after the loopback response")


def framing(connection, report):
    expect_quiet(connection)
    small = report["idle"] = exchange(connection, [(0, bytes(range(255)))])
    expect_quiet(connection)
    full = report["size"] = exchange(connection, [(0, bytes(range(256)))])
    if small["first_byte_ms"] - full["first_byte_ms"] < 75:
        raise ValueError("255-byte idle flush and 256-byte size flush were not distinguishable")
    expect_quiet(connection)
    split = report["split_delimiter"] = exchange(connection, [(0, b"\x01\r"), (0.04, b"\n")])
    if not split["last_write_ms"] <= split["first_byte_ms"] < 140:
        raise ValueError("the split delimiter did not release the frame before the idle timer")
    expect_quiet(connection)
    joined = report["consecutive_delimiters"] = exchange(connection, [(0, b"\x02\r\n\x03\r\n")])
    if joined["first_byte_ms"] >= 125:
        raise ValueError("consecutive delimited frames did not start arriving before the idle timer")
    expect_quiet(connection)
    age = report["max_age"] = exchange(connection, [(i * 0.04, bytes([0xA5 + i])) for i in range(9)])
    if age["max_write_gap_ms"] >= 100:
        raise ValueError("host writes were too far apart for a valid max-age measurement")
    if not 160 <= age["first_byte_ms"] < min(310, age["last_write_ms"]):
        raise ValueError("the age timer did not release data during continuous writes")


def run(gateway, image, address, peer, ports, profile, timeout, report, *, uplink=None):
    before = snapshot(gateway, image)
    fields = ("device", "hw_revision", "slot", "revision", "config")
    report.update({key: before[key] for key in fields})
    report["image"] = image
    if uplink is not None:
        report["expected_uplink"] = uplink
    ack = validate_profile(gateway, before, profile, address, ports)
    report["outcome"] = "connecting"
    with ExitStack() as stack:
        # Reserve all ports before taking the primary, then enable each reserve in order.
        listeners = []
        for port in ports:
            listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((str(address), port))
            listeners.append(listener)
        listeners[0].listen(4)
        armed = monotonic()
        for offset, listener in enumerate(listeners):
            number = offset + 1
            sample = {"address_position": number}
            report["addresses"].append(sample)
            with accept_peer(listener, peer, armed + timeout) as connection:
                sample["connect_ms"] = milliseconds(monotonic() - armed)
                if read_exact(connection, len(PREAMBLE)) != PREAMBLE:
                    raise ValueError(f"address {number} received a different identification preamble")
                sample["preamble_verified"] = True
                if ack:
                    connection.sendall(ack)
                    sample["acknowledgement_bytes"] = len(ack)
                actual = wait_online(gateway, before, profile, number, monotonic() + 4, uplink)
                if actual is not None:
                    sample["uplink"] = actual
                sample["reported_online"] = True
                sample["loopback"] = exchange(connection, [(0, b"\x01\x00\xff\r\n")])
                if offset == 0:
                    report["framing"] = {}
                    framing(connection, report["framing"])
                expect_quiet(connection)
                if number < len(listeners):
                    listeners[number].listen(4)
                listener.close()
                armed = monotonic()
    after = snapshot(gateway, image)
    if any(before[key] != after[key] for key in fields):
        raise ValueError("device, slot or confirmed configuration changed during measurement")
    uart_before, uart_after = before["ports"]["rs232"], after["ports"]["rs232"]
    deltas = {key: uart_after[key] - uart_before[key] for key in ("rx_bytes", "tx_bytes", "overruns")}
    expected_bytes = sum(item["loopback"]["bytes"] for item in report["addresses"])
    expected_bytes += sum(item["bytes"] for item in report["framing"].values())
    report["uart_delta"] = deltas
    report["expected_uart_bytes"] = expected_bytes
    if deltas != {"rx_bytes": expected_bytes, "tx_bytes": expected_bytes, "overruns": 0}:
        raise ValueError("RS-232 counters do not match the probe byte count")
    report["outcome"] = "passed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="gateway HTTPS name")
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--listen", type=IPv4Address, required=True, help="bench computer IPv4")
    parser.add_argument("--peer", type=IPv4Address, required=True, help="expected gateway source IPv4 as seen by the listener")
    parser.add_argument("--uplink", choices=("ethernet", "lte"), help="require this uplink in firmware status")
    parser.add_argument("--ports", type=int, nargs="+", default=[4201, 4202, 4203])
    parser.add_argument("--profile", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=25, help="seconds allowed for each connection")
    parser.add_argument("--out", type=Path, required=True, help="new JSON evidence file")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,126}", args.host):
        parser.error("--host must be a bare TLS hostname")
    if not 2 <= len(args.ports) <= 8 or len(set(args.ports)) != len(args.ports) or any(
        not 1024 <= port <= 65535 for port in args.ports
    ):
        parser.error("--ports needs two to eight distinct ports between 1024 and 65535")
    if not 1 <= args.profile <= 8 or not 1 <= args.timeout <= 120:
        parser.error("profile must be in 1..8 and timeout in 1..120 seconds")
    if args.listen.is_unspecified or args.listen.is_multicast or args.peer.is_unspecified or args.peer.is_multicast:
        parser.error("--listen and --peer must be specific unicast IPv4 addresses")

    report = {
        "format": 1,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "profile": args.profile,
        "frame": FRAME,
        "addresses": [],
        "outcome": "failed",
    }
    try:
        image = read_image(args.image)
        with args.out.open("x") as output:
            try:
                with Gateway(args.host, args.ca) as gateway:
                    gateway.login(getpass("Gateway admin password: "))
                    run(gateway, image, args.listen, args.peer, args.ports, args.profile, args.timeout, report,
                        uplink=args.uplink)
            except (OSError, ValueError, KeyError, TypeError, HTTPException) as error:
                report.update(outcome="failed", error=type(error).__name__)
                raise
            finally:
                json.dump(report, output, indent=2, allow_nan=False)
                output.write("\n")
        print(args.out)
    except (OSError, ValueError, KeyError, TypeError, HTTPException) as error:
        print(f"TCP profile probe failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
