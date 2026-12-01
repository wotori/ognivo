"""Exercise the capacity probe against five actual loopback TCP connections."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from email.message import Message
from ipaddress import IPv4Address
from pathlib import Path
import socket
import struct
import sys
from time import monotonic, sleep
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bench_tcp_capacity as probe


ADDRESS = IPv4Address("127.0.0.1")
IMAGE = {"version": "0.1.13", "build_id": "fixture", "sha256": "fixture", "bytes": 180}


def listener(stack):
    sock = stack.enter_context(socket.socket())
    sock.bind((str(ADDRESS), 0))
    sock.settimeout(3)
    return sock


class Gateway:
    def __init__(self, clients, servers, *, fault=None):
        self.clients = clients
        self.servers = servers
        self.fault = fault
        self.states = ["waiting"] * 3 + ["listening"] * 2
        self.positions = [None] * 5
        self.port_counts = {
            uart: dict.fromkeys(probe.COUNTERS, 0) for uart in ("rs232", "rs485")
        }
        self.config = {
            "ports": {
                "rs232": {"mode": "raw", **probe.SERIAL},
                "rs485": {"mode": "modbus_gateway", **probe.SERIAL},
            },
            "sht30_interval_seconds": 0,
            "connections": [],
        }
        for index, (mode, protocol, port) in enumerate(
            zip(probe.MODES, probe.PROTOCOLS, (*clients, *[sock.getsockname()[1] for sock in servers]))
        ):
            rs232 = protocol != "modbus_tcp"
            profile = {
                "enabled": True, "port": "rs232" if rs232 else "rs485", "protocol": protocol,
                "transport": {"mode": mode, "addresses": [{"host": str(ADDRESS), "port": port}]}
                if mode == "client" else {"mode": mode, "tcp_port": port,
                                          "allowed_sources": [str(ADDRESS)]},
            }
            if rs232:
                profile.update(identification_hex=probe.preamble(index).hex(),
                               identification_ack={"expected_hex": probe.ACK.hex(), "timeout_ms": 800})
            self.config["connections"].append(profile)

    def request(self, method, path, code):
        assert (method, code) == ("GET", 200)
        headers = Message()
        if path == "/api/v1/config":
            headers["ETag"] = '"3"'
            return {"active_revision": 3, "active_config": self.config}, headers
        assert path == "/api/v1/status"
        return {
            "device_id": "ebcecae0-f430-4f07-b08a-06fb294953c8",
            "hw_revision": "simulated", "fw_version": IMAGE["version"], "build_id": IMAGE["build_id"],
            "active_slot": "ota_0", "active_config_revision": 3, "time_quality": "trusted",
            "link": "offline" if self.fault == "relay" and self.states == ["online"] * 5 else "online",
            "tcp_connections": self.states[:], "tcp_client_address_positions": self.positions[:],
            "ports": {uart: counters.copy() for uart, counters in self.port_counts.items()},
            "free_internal_bytes": 10000, "minimum_internal_bytes": 9000, "free_psram_bytes": 32000,
        }, headers

    def handshake(self, sock, index):
        sock.settimeout(2)
        if probe.PROTOCOLS[index] != "modbus_tcp":
            sock.sendall(probe.preamble(index))
            if probe.read_exact(sock, len(probe.ACK)) != probe.ACK:
                raise AssertionError("unexpected identification acknowledgement")
        self.positions[index] = 1 if index < 3 else None
        self.states[index] = "online"

    def serve(self, rounds):
        with ExitStack() as stack:
            sockets = []
            for index, port in enumerate(self.clients):
                deadline = monotonic() + 3
                while True:
                    try:
                        sock = stack.enter_context(socket.create_connection((str(ADDRESS), port), timeout=1))
                        break
                    except ConnectionRefusedError:
                        if monotonic() >= deadline:
                            raise
                        sleep(0.01)
                self.handshake(sock, index)
                sockets.append(sock)
            for index, server in enumerate(self.servers, 3):
                sock = stack.enter_context(server.accept()[0])
                self.handshake(sock, index)
                sockets.append(sock)
            if self.fault == "relay":
                # Keep all the sockets open until the probe ends after seeing the bad status.
                assert sockets[0].recv(1) == b""
                return

            for iteration in range(rounds):
                data = probe.read_exact(sockets[0], 16)
                self.port_counts["rs232"]["tx_bytes"] += 16
                self.port_counts["rs232"]["rx_bytes"] += 16
                for index in (0, 1, 3):
                    value = b"\x00" * len(data) if self.fault == "mirror" and index == 3 else data
                    sock = sockets[index]
                    sock.sendall(value[:3])
                    sock.sendall(value[3:])
                for index in (2, 4):
                    sock = sockets[index]
                    request = probe.read_exact(sock, 12)
                    assert request[2:] == bytes.fromhex("00000006010400000002")
                    self.port_counts["rs485"]["tx_bytes"] += 8
                    self.port_counts["rs485"]["rx_bytes"] += 9
                    if self.fault == "overruns" and index == 4 and iteration == rounds - 1:
                        self.port_counts["rs232"]["overruns"] += 1
                    sock.sendall(request[:4] + struct.pack(">H", 7) + bytes.fromhex("01040400ed0218"))
            if self.fault == "duplicate":
                sockets[3].sendall(data)
            assert sockets[0].recv(1) == b""


class CapacityTest(unittest.TestCase):
    def exercise(self, fault=None):
        rounds = 2 if fault is None else 1
        with ExitStack() as stack, ThreadPoolExecutor(max_workers=1) as worker:
            servers = [listener(stack), listener(stack)]
            for sock in servers:
                sock.listen()
            with ExitStack() as reserved:
                clients = [listener(reserved).getsockname()[1] for _ in range(3)]
            gateway = Gateway(clients, servers, fault=fault)
            process = worker.submit(gateway.serve, rounds)
            evidence = {"outcome": "failed"}
            args = (gateway, IMAGE, ADDRESS, ADDRESS, clients,
                    [sock.getsockname()[1] for sock in servers], rounds, 3, evidence)
            if fault is None:
                probe.run(*args)
            else:
                with self.assertRaisesRegex(ValueError, {
                    "relay": "lost its relay session",
                    "mirror": "different byte sequence",
                    "overruns": "counters do not match",
                    "duplicate": "sent extra data",
                }[fault]):
                    probe.run(*args)
            process.result()
        return evidence

    def test_all_routes_exchange_data_with_one_uart_transmitter(self):
        report = self.exercise()
        self.assertEqual(report["outcome"], "passed")
        self.assertEqual([route["mode"] for route in report["connected"]], list(probe.MODES))
        self.assertEqual([set(sample["tcp_ms"]) for sample in report["rounds"]], [set(range(1, 6))] * 2)
        self.assertTrue(all(sample["relay_online"] for sample in report["rounds"]))
        self.assertEqual(report["uart_delta"]["rs232"]["tx_bytes"], 32)
        self.assertEqual(report["uart_delta"]["rs485"]["rx_bytes"], 36)

    def test_wrong_mirror_data_fails_with_partial_evidence(self):
        report = self.exercise("mirror")
        self.assertEqual(report["outcome"], "failed")
        self.assertEqual(report["phase"], "exchange")
        self.assertEqual(len(report["connected"]), 5)
        self.assertEqual(report["rounds"], [])

    def test_all_open_sockets_without_relay_do_not_pass(self):
        report = self.exercise("relay")
        self.assertEqual(report["outcome"], "failed")
        self.assertNotIn("connected", report)

    def test_complete_responses_with_an_overrun_do_not_pass(self):
        report = self.exercise("overruns")
        self.assertEqual(report["outcome"], "failed")
        self.assertEqual(report["phase"], "counters")
        self.assertEqual(len(report["rounds"]), 1)
        self.assertEqual(report["uart_delta"]["rs232"]["overruns"], 1)

    def test_a_duplicate_after_the_last_response_is_rejected(self):
        report = self.exercise("duplicate")
        self.assertEqual(report["outcome"], "failed")
        self.assertEqual(len(report["rounds"]), 1)
