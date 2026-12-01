"""Measure three TCP clients and two TCP servers with both UARTs and HTTPS/WSS."""

import argparse
from concurrent.futures import ThreadPoolExecutor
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

from bench_probe import Gateway, config_hash, read_exact, read_image, sht30, snapshot
from bench_soak import verify_identity
from bench_tcp_profiles import SERIAL, accept_peer, milliseconds


CLIENT_PORTS = (4211, 4212, 4213)
SERVER_PORTS = (4311, 4312)
MODES = ("client", "client", "client", "server", "server")
PROTOCOLS = ("raw", "raw_monitor", "modbus_tcp", "raw_monitor", "modbus_tcp")
POSITIONS = [1, 1, 1, None, None]
ACK = b"\xa0\xb1"
STABLE = ("device", "hw_revision", "slot", "revision", "config")
COUNTERS = ("tx_bytes", "rx_bytes", "timeouts", "crc_errors", "overruns")


def preamble(index):
    return bytes((0, 0xa1 + index))


def validate_config(gateway, baseline, listen, client_ports, server_ports):
    data, _ = gateway.request("GET", "/api/v1/config", 200)
    config = data["active_config"]
    if (data["active_revision"] != baseline["revision"] or data.get("trial_job_id")
            or config_hash(config) != baseline["config"]):
        raise ValueError("the confirmed configuration changed before the probe")
    profiles = config.get("connections", [])
    if len(profiles) != 5 or config.get("sht30_interval_seconds") != 0:
        raise ValueError("configure five TCP profiles and turn off periodic SHT30 polling")
    ports = config["ports"]
    for uart, mode in (("rs232", "raw"), ("rs485", "modbus_gateway")):
        line = ports[uart]
        if line["mode"] != mode or any(line.get(key) != expected for key, expected in SERIAL.items()):
            raise ValueError(f"invalid bench setting for {uart}")
    if 1 not in ports["rs485"].get("allowed_unit_ids", [1]):
        raise ValueError("the RS-485 access list must include the SHT30 at unit 1")

    for index, (profile, protocol, mode, tcp_port) in enumerate(
        zip(profiles, PROTOCOLS, MODES, (*client_ports, *server_ports)), 1
    ):
        uart = "rs485" if protocol == "modbus_tcp" else "rs232"
        transport = ({"mode": mode, "addresses": [{"host": str(listen), "port": tcp_port}]}
                     if mode == "client" else
                     {"mode": mode, "tcp_port": tcp_port, "allowed_sources": [str(listen)]})
        if (not profile["enabled"] or profile["protocol"] != protocol or profile["port"] != uart
                or profile.get("utc_hours") or profile.get("utc_windows")
                or profile["transport"] != transport or profile.get("serial") is not None):
            raise ValueError(f"unexpected configuration in profile {index}")
        if uart == "rs232":
            if (profile.get("identification_hex", "").lower() != preamble(index - 1).hex()
                    or profile.get("identification_ack", {}).get("expected_hex", "").lower() != ACK.hex()):
                raise ValueError(f"unexpected identification exchange in profile {index}")


def status(gateway, baseline, image):
    value, _ = gateway.request("GET", "/api/v1/status", 200)
    verify_identity(value, baseline, image)
    if value["link"] != "online" or value["time_quality"] != "trusted":
        raise ValueError("the management link lost its relay session or trusted time")
    return value


def online(value):
    return (value.get("tcp_connections") == ["online"] * 5
            and value.get("tcp_client_address_positions") == POSITIONS)


def acknowledge(connection, index):
    if read_exact(connection, 2) != preamble(index):
        raise ValueError(f"incorrect identification preamble on profile {index + 1}")
    connection.sendall(ACK)


def connect_server(gateway, baseline, image, listen, peer, index, port, deadline):
    while monotonic() < deadline:
        if status(gateway, baseline, image)["tcp_connections"][index] == "listening":
            return socket.create_connection(
                (str(peer), port), timeout=max(0.01, deadline - monotonic()),
                source_address=(str(listen), 0),
            )
        sleep(0.05)
    raise TimeoutError(f"profile {index + 1} did not start listening")


def complete_raw(connection, expected, started):
    if read_exact(connection, len(expected)) != expected:
        raise ValueError("a transparent stream returned a different byte sequence")
    return milliseconds(monotonic() - started)


def two_modbus(connections, sequence):
    # Each profile keeps its socket open. Their transactions take turns on the same RS-485 line.
    samples = []
    for index, connection in zip((2, 4), connections):
        started = monotonic()
        sht30(index * 256 + sequence, connection)
        samples.append(milliseconds(monotonic() - started))
    return samples


def sample(pool, sockets, gateway, baseline, image, sequence):
    payload = b"\x00\xff" + sequence.to_bytes(2, "big") + bytes(range(12))
    started = monotonic()
    sockets[0].sendall(payload)
    raw = {
        index + 1: pool.submit(complete_raw, sockets[index], payload, started)
        for index in (0, 1, 3)
    }
    modbus = pool.submit(two_modbus, (sockets[2], sockets[4]), sequence)
    health_started = monotonic()
    health = status(gateway, baseline, image)
    if not online(health):
        raise ValueError("a profile disconnected while the five sockets were active")
    event = {
        "round": sequence + 1,
        "https_ms": milliseconds(monotonic() - health_started),
        "free_internal_bytes": health["free_internal_bytes"],
        "minimum_internal_bytes": health["minimum_internal_bytes"],
        "relay_online": True,
    }
    event["tcp_ms"] = {profile: received.result() for profile, received in raw.items()}
    event["tcp_ms"].update(zip((3, 5), modbus.result()))
    return event


def run(gateway, image, listen, peer, client_ports, server_ports, rounds, timeout, report):
    report["phase"] = "preflight"
    before = snapshot(gateway, image)
    report.update({key: before[key] for key in STABLE})
    report.update(image=image, memory_before=before["memory"], rounds=[])
    validate_config(gateway, before, listen, client_ports, server_ports)
    report["phase"] = "connect"
    with ExitStack() as stack:
        listeners = []
        for port in client_ports:
            listener = stack.enter_context(socket.socket())
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((str(listen), port))
            listener.listen(4)
            listeners.append(listener)
        deadline = monotonic() + timeout
        sockets = []
        for index, listener in enumerate(listeners):
            connection = stack.enter_context(accept_peer(listener, peer, deadline))
            if PROTOCOLS[index] != "modbus_tcp":
                acknowledge(connection, index)
            sockets.append(connection)
        for index, port in enumerate(server_ports, 3):
            connection = connect_server(gateway, before, image, listen, peer, index, port, deadline)
            connection.settimeout(2)
            sockets.append(stack.enter_context(connection))
            if PROTOCOLS[index] != "modbus_tcp":
                acknowledge(connection, index)
        while not online(status(gateway, before, image)):
            if monotonic() >= deadline:
                raise TimeoutError("the five connected profiles did not report online together")
            sleep(0.05)
        report["connected"] = [
            {"profile": index + 1, "mode": mode, "protocol": protocol, "address_position": position}
            for index, (mode, protocol, position) in enumerate(zip(MODES, PROTOCOLS, POSITIONS))
        ]
        report["phase"] = "exchange"
        with ThreadPoolExecutor(max_workers=4) as pool:
            for sequence in range(rounds):
                report["rounds"].append(sample(pool, sockets, gateway, before, image, sequence))

        if select(sockets, [], [], 0.25)[0]:
            raise ValueError("a profile sent extra data or disconnected after the final exchange")
        report["phase"] = "counters"
        after = snapshot(gateway, image)
        if any(before[key] != after[key] for key in STABLE):
            raise ValueError("device, slot or confirmed configuration changed during measurement")
        report["memory_after"] = after["memory"]
        deltas = {
            uart: {key: after["ports"][uart][key] - before["ports"][uart][key] for key in COUNTERS}
            for uart in ("rs232", "rs485")
        }
        report["uart_delta"] = deltas
        expected = {"rs232": (16 * rounds, 16 * rounds), "rs485": (16 * rounds, 18 * rounds)}
        for uart, (transmitted, received) in expected.items():
            if deltas[uart] != dict(tx_bytes=transmitted, rx_bytes=received, timeouts=0,
                                    crc_errors=0, overruns=0):
                raise ValueError(f"{uart} counters do not match the expected wire traffic")
    report.update(phase="complete", outcome="passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="gateway TLS hostname")
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--listen", type=IPv4Address, required=True, help="bench computer IPv4")
    parser.add_argument("--peer", type=IPv4Address, required=True, help="gateway Ethernet IPv4")
    parser.add_argument("--client-ports", nargs=3, type=int, default=CLIENT_PORTS)
    parser.add_argument("--server-ports", nargs=2, type=int, default=SERVER_PORTS)
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--timeout", type=int, default=30, help="seconds allowed to open all five sockets")
    parser.add_argument("--out", type=Path, required=True, help="new JSON evidence file")
    args = parser.parse_args()
    all_ports = (*args.client_ports, *args.server_ports)
    if (not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,126}", args.host)
            or not 1 <= args.rounds <= 100 or not 1 <= args.timeout <= 120):
        parser.error("provide a TLS hostname, 1..100 rounds and 1..120 seconds")
    if (len(set(all_ports)) != 5 or any(not 1024 <= port <= 65535 for port in all_ports)
            or any(port in (1502, 4001) for port in args.server_ports)):
        parser.error("provide five distinct ports in 1024..65535, excluding reserved server ports")
    if any(address.is_unspecified or address.is_multicast or address.is_reserved
           for address in (args.listen, args.peer)):
        parser.error("provide specific unicast IPv4 addresses")
    report = {"format": 1, "recorded_at": datetime.now(timezone.utc).isoformat(), "outcome": "failed"}
    errors = (OSError, ValueError, KeyError, TypeError, HTTPException)
    try:
        image = read_image(args.image)
        with args.out.open("x") as output:
            try:
                with Gateway(args.host, args.ca, address=str(args.peer)) as gateway:
                    gateway.login(getpass("Gateway admin password: "))
                    run(gateway, image, args.listen, args.peer, args.client_ports, args.server_ports,
                        args.rounds, args.timeout, report)
            except errors as error:
                report.update(outcome="failed", error=type(error).__name__)
                raise
            finally:
                json.dump(report, output, indent=2, allow_nan=False)
                output.write("\n")
        print(args.out)
    except errors as error:
        print(f"TCP capacity probe failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
