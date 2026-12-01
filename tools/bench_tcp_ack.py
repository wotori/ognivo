"""Verify TCP identification rejections and UART isolation on a wired Ognivo bench."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from getpass import getpass
from http.client import HTTPException
from ipaddress import IPv4Address
import json
from pathlib import Path
import re
import socket
import sys
from time import monotonic, sleep

from bench_probe import Gateway, config_hash, read_exact, read_image, snapshot
from bench_tcp_capacity import connect_server, status as verified_status
from bench_tcp_profiles import PREAMBLE, SERIAL, accept_peer, expect_quiet, milliseconds

ACK = b"\xa0\xb1\xc2"
ACK_MS = 800
REQUEST = b"\x02\x00\xff\x03\r\n"
MISMATCH = ACK[:1] + bytes([ACK[1] ^ 1]) + REQUEST
COUNTERS = ("rx_bytes", "tx_bytes", "overruns")
IDENTITY = ("device", "hw_revision", "slot", "revision", "config")


def validate_config(gateway, baseline, profile, mode, listen, ports):
    payload, _ = gateway.request("GET", "/api/v1/config", 200)
    config = payload["active_config"]
    if (payload.get("trial_job_id") is not None or payload["active_revision"] != baseline["revision"]
            or config_hash(config) != baseline["config"]):
        raise ValueError("the confirmed configuration changed before the probe")
    profiles = config.get("connections", [])
    if profile > len(profiles):
        raise ValueError("the TCP bench profile is missing")
    connection = profiles[profile - 1]
    transport = connection["transport"]
    ack = connection.get("identification_ack") or {}
    if (
        not connection["enabled"] or connection["port"] != "rs232" or connection["protocol"] != "raw"
        or connection.get("utc_hours") or connection.get("utc_windows")
        or connection.get("identification_hex", "").casefold() != PREAMBLE.hex()
        or ack.get("expected_hex", "").casefold() != ACK.hex()
        or ack.get("timeout_ms") != ACK_MS
        or transport["mode"] != mode
    ):
        raise ValueError("expected the documented transparent RS-232 profile with identification ACK")
    if mode == "client":
        if transport["addresses"] != [{"host": str(listen), "port": port} for port in ports]:
            raise ValueError("the configured client address order differs from the bench")
    elif transport["tcp_port"] != ports[0] or str(listen) not in transport["allowed_sources"]:
        raise ValueError("the server port or permitted bench source differs from the profile")
    uart = config["ports"]["rs232"]
    if uart["mode"] != "raw" or {key: uart[key] for key in SERIAL} != SERIAL:
        raise ValueError("the base RS-232 format must be 9600 8N1 in transparent mode")
    if connection.get("serial") not in (None, {"rx": SERIAL, "tx": SERIAL}):
        raise ValueError("both profile directions must use 9600 8N1")


def profile_state(status, index):
    return status["tcp_connections"][index], status["tcp_client_address_positions"][index]


def last_failure(status, index):
    failures = status.get("tcp_identification_failures", [])
    return failures[index] if len(failures) > index else None


def wait_for_status(fetch, check, message):
    deadline = monotonic() + 3
    while monotonic() < deadline:
        status = fetch()
        if check(status):
            return status
        sleep(0.025)
    raise TimeoutError(message)


def await_close(connection):
    try:
        if connection.recv(1):
            raise ValueError("unexpected bytes after a rejected identification ACK")
    except ConnectionResetError:
        return


def check_uart(status, baseline, expected, sample):
    before = baseline["ports"]["rs232"]
    after = status["ports"]["rs232"]
    changes = {key: after[key] - before[key] for key in COUNTERS}
    sample["uart_delta"] = changes
    if changes != {"rx_bytes": expected, "tx_bytes": expected, "overruns": 0}:
        raise ValueError("UART counters disagree with the bytes permitted by the handshake")


def exercise_rejected(connection, kind, position, index, fetch, baseline, sample, started):
    connection.sendall(MISMATCH if kind == "mismatch" else ACK[:1])
    await_close(connection)
    elapsed = milliseconds(monotonic() - started)
    sample["closed_ms"] = elapsed
    if kind == "timeout" and not 0.75 * ACK_MS <= elapsed <= 1.5 * ACK_MS:
        raise ValueError("the socket closed outside the expected ACK timeout window")
    wanted = {"reason": kind}
    if position is not None:
        wanted["address_position"] = position
    status = wait_for_status(
        fetch, lambda state: last_failure(state, index) == wanted
        and profile_state(state, index) != ("online", position),
        "the gateway did not report the expected ACK failure",
    )
    sample["reported_failure"] = last_failure(status, index)
    check_uart(status, baseline, 0, sample)
    return wanted


def exercise_accepted(connection, index, pending, failure, fetch, baseline, sample, started):
    connection.sendall(ACK[:1])
    status = fetch()
    if profile_state(status, index) != pending:
        raise ValueError("the profile changed state before receiving the complete ACK")
    check_uart(status, baseline, 0, sample)
    connection.sendall(ACK[1:] + REQUEST)
    if read_exact(connection, len(REQUEST)) != REQUEST:
        raise ValueError("the echoed stream lost or included bytes from the identification ACK")
    sample["echo_ms"] = milliseconds(monotonic() - started)
    sample["echo_bytes"] = len(REQUEST)
    expect_quiet(connection)
    status = wait_for_status(
        fetch, lambda state: profile_state(state, index) == ("online", pending[1]),
        "the gateway did not open the transparent channel after a correct ACK",
    )
    sample["reported_online"] = True
    sample["reported_failure"] = last_failure(status, index)
    if sample["reported_failure"] != failure:
        raise ValueError("the successful connection did not preserve the previous failure")
    check_uart(status, baseline, len(REQUEST), sample)


def run(gateway, image, mode, listen, peer, ports, profile, timeout, report):
    baseline = snapshot(gateway, image)
    report.update({key: baseline[key] for key in IDENTITY})
    report["image"] = image
    validate_config(gateway, baseline, profile, mode, listen, ports)
    index = profile - 1

    def fetch():
        return verified_status(gateway, baseline, image)

    with ExitStack() as stack:
        listeners = []
        if mode == "client":
            for port in ports:
                listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind((str(listen), port))
                listeners.append(listener)
            listeners[0].listen(4)
        previous_failure = None
        for attempt, kind in enumerate(("mismatch", "timeout", "accepted")):
            position = attempt + 1 if mode == "client" else None
            pending = ("connecting", position) if mode == "client" else ("listening", None)
            sample = {"case": kind, "address_position": position}
            report["attempts"].append(sample)
            deadline = monotonic() + timeout
            if mode == "client":
                connection = accept_peer(listeners[attempt], peer, deadline)
            else:
                connection = connect_server(gateway, baseline, image, listen, peer, index, ports[0], deadline)
            with connection:
                connection.settimeout(2)
                connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if read_exact(connection, len(PREAMBLE)) != PREAMBLE:
                    raise ValueError("received an unexpected identification preamble")
                started = monotonic()
                sample["preamble_verified"] = True
                if mode == "client":
                    listeners[attempt].close()
                    if attempt + 1 < len(listeners):
                        listeners[attempt + 1].listen(4)
                if kind == "accepted":
                    exercise_accepted(connection, index, pending, previous_failure, fetch, baseline, sample, started)
                else:
                    previous_failure = exercise_rejected(
                        connection, kind, position, index, fetch, baseline, sample, started,
                    )
        final = snapshot(gateway, image)
        if any(final[key] != baseline[key] for key in IDENTITY):
            raise ValueError("the device, slot or confirmed configuration changed")
    report["outcome"] = "passed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="gateway HTTPS name")
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--mode", choices=("client", "server"), required=True)
    parser.add_argument("--listen", type=IPv4Address, required=True, help="bench computer IPv4")
    parser.add_argument("--peer", type=IPv4Address, required=True, help="gateway Ethernet IPv4")
    parser.add_argument("--ports", type=int, nargs="+", help="three ordered client ports or the server port")
    parser.add_argument("--profile", type=int, default=1)
    parser.add_argument("--timeout", type=int, default=25, help="seconds to establish each TCP connection")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,126}", args.host):
        parser.error("--host must be a bare TLS hostname")
    ports = args.ports or ([4201, 4202, 4203] if args.mode == "client" else [4311])
    count = 3 if args.mode == "client" else 1
    if len(ports) != count or len(set(ports)) != count or not all(1024 <= port <= 65535 for port in ports):
        parser.error(f"--ports needs {count} distinct port(s) between 1024 and 65535")
    if not 1 <= args.profile <= 8 or not 1 <= args.timeout <= 120:
        parser.error("profile must be in 1..8 and timeout in 1..120 seconds")
    if any(ip.is_unspecified or ip.is_multicast for ip in (args.listen, args.peer)):
        parser.error("--listen and --peer must be specific unicast IPv4 addresses")

    report = {
        "format": 1, "recorded_at": datetime.now(timezone.utc).isoformat(),
        "mode": args.mode, "profile": args.profile, "ack_timeout_ms": ACK_MS,
        "attempts": [], "outcome": "failed",
    }
    try:
        image = read_image(args.image)
        with args.out.open("x") as output:
            try:
                with Gateway(args.host, args.ca, address=str(args.peer)) as gateway:
                    gateway.login(getpass("Gateway admin password: "))
                    run(gateway, image, args.mode, args.listen, args.peer, ports,
                        args.profile, args.timeout, report)
            except (OSError, ValueError, KeyError, IndexError, TypeError, HTTPException) as error:
                report.update(outcome="failed", error=type(error).__name__)
                raise
            finally:
                json.dump(report, output, indent=2, allow_nan=False)
                output.write("\n")
        print(args.out)
    except (OSError, ValueError, KeyError, IndexError, TypeError, HTTPException) as error:
        print(f"TCP identification probe failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
