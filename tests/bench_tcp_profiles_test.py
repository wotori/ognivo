from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, redirect_stderr
from email.message import Message
from io import StringIO
from ipaddress import IPv4Address
import json
from pathlib import Path
from select import select
import socket
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest
from unittest.mock import MagicMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bench_tcp_profiles as probe


LOOPBACK = IPv4Address("127.0.0.1")
IMAGE = {"version": "0.1.13", "build_id": "fixture", "sha256": "dummy", "bytes": 180}
DEVICE = "ebcecae0-f430-4f07-b08a-06fb294953c8"


class SimulatedGateway:
    def __init__(self, ports, preamble=probe.PREAMBLE, ack=b"", uplink=None):
        self.ports = ports
        self.ack = ack
        self.position = None
        self.bytes = 0
        self.preamble = preamble
        self.uplink = uplink
        self.config = {
            "network": {"ethernet": {"mode": "dhcp"}},
            "ports": {"rs232": {"mode": "raw", **probe.SERIAL}},
            "connections": [{
                "enabled": True, "port": "rs232", "protocol": "raw",
                "transport": {
                    "mode": "client",
                    "addresses": [{"host": str(LOOPBACK), "port": port} for port in ports],
                },
                "identification_hex": "00A2", "frame": probe.FRAME | {"delimiter_hex": "0D0A"},
            }],
        }
        if ack:
            self.config["connections"][0]["identification_ack"] = {
                "expected_hex": ack.hex(), "timeout_ms": 800,
            }
        if uplink:
            self.config["connections"][0]["transport"]["network"] = "ethernet_then_lte"

    def request(self, method, path, status):
        assert (method, status) == ("GET", 200)
        headers = Message()
        if path == "/api/v1/config":
            headers["ETag"] = '"1"'
            return {"active_revision": 1, "active_config": self.config}, headers
        assert path == "/api/v1/status"
        return {
            "fw_version": IMAGE["version"], "build_id": IMAGE["build_id"],
            "device_id": DEVICE, "hw_revision": "simulation", "active_slot": "ota_0",
            "link": "online", "time_quality": "trusted", "active_config_revision": 1,
            "free_internal_bytes": 10000, "minimum_internal_bytes": 9000, "free_psram_bytes": 50000,
            "ports": {"rs232": {"rx_bytes": self.bytes, "tx_bytes": self.bytes, "overruns": 0}},
            "tcp_connections": ["online" if self.position else "waiting"],
            "tcp_client_address_positions": [self.position],
            "tcp_client_uplinks": [self.uplink if self.position else None],
        }, headers

    def serve(self):
        for index, port in enumerate(self.ports, start=1):
            connection = None
            deadline = monotonic() + 4
            while connection is None and monotonic() < deadline:
                try:
                    connection = socket.create_connection((str(LOOPBACK), port), timeout=0.5)
                except ConnectionRefusedError:
                    sleep(0.005)
            if connection is None:
                return
            with connection:
                connection.settimeout(2)
                connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                connection.sendall(self.preamble[:1])
                connection.sendall(self.preamble[1:])
                if self.ack and probe.read_exact(connection, len(self.ack)) != self.ack:
                    raise ValueError("the bench did not acknowledge the preamble")
                self.position = index
                self.echo(connection)
            self.position = None

    def echo(self, connection):
        pending = bytearray()
        first = last = 0.0
        while True:
            now = monotonic()
            deadline = min(first + 0.20, last + 0.15) if pending else now + 3
            if not select([connection], [], [], max(0, deadline - now))[0]:
                if not pending:
                    return
                connection.sendall(pending)
                pending.clear()
                continue
            data = connection.recv(256)
            if not data:
                return
            self.bytes += len(data)
            sleep(len(data) * 10 / 9600)
            for byte in data:
                last = monotonic()
                if not pending:
                    first = last
                pending.append(byte)
                if len(pending) == 256 or pending.endswith(b"\r\n"):
                    connection.sendall(pending)
                    pending.clear()


def free_ports(count):
    with ExitStack() as stack:
        listeners = [stack.enter_context(socket.socket()) for _ in range(count)]
        for listener in listeners:
            listener.bind((str(LOOPBACK), 0))
        return [listener.getsockname()[1] for listener in listeners]


class TcpProfilesTest(unittest.TestCase):
    def test_online_address_on_another_uplink_does_not_pass(self):
        gateway = SimulatedGateway([4201, 4202], uplink="ethernet")
        gateway.position = 1
        with self.assertRaisesRegex(TimeoutError, "address 1 on lte"):
            probe.wait_online(gateway, {"revision": 1}, 1, 1, monotonic() + 0.01, "lte")

    def test_eight_client_destinations_run_the_production_probe(self):
        ports = free_ports(8)
        gateway = SimulatedGateway(ports, ack=b"OK", uplink="lte")
        report = {"addresses": []}
        with ThreadPoolExecutor(max_workers=1) as pool:
            simulated_gateway = pool.submit(gateway.serve)
            probe.run(gateway, IMAGE, LOOPBACK, LOOPBACK, ports, 1, 4, report, uplink="lte")
            simulated_gateway.result()
        self.assertEqual(report["outcome"], "passed")
        self.assertEqual(report["device"], probe.fingerprint(bytes.fromhex(DEVICE.replace("-", ""))))
        self.assertEqual([item["address_position"] for item in report["addresses"]], list(range(1, 9)))
        self.assertTrue(all(item["uplink"] == "lte" and item["reported_online"] and item["preamble_verified"]
                            and item["acknowledgement_bytes"] == 2 for item in report["addresses"]))
        self.assertEqual(report["framing"]["split_delimiter"]["bytes"], 3)
        self.assertEqual(report["framing"]["max_age"]["bytes"], 9)
        transferred = 255 + 256 + 3 + 6 + 9 + 8 * 5
        self.assertEqual(report["expected_uart_bytes"], transferred)
        self.assertEqual(report["uart_delta"], {"rx_bytes": transferred, "tx_bytes": transferred, "overruns": 0})

    def test_declines_mismatched_preamble_and_retains_address_evidence(self):
        ports = free_ports(2)
        gateway = SimulatedGateway(ports, preamble=b"\x01\x02")
        report = {"addresses": []}
        with ThreadPoolExecutor(max_workers=1) as pool:
            simulated_gateway = pool.submit(gateway.serve)
            with self.assertRaisesRegex(ValueError, "address 1 received a different"):
                probe.run(gateway, IMAGE, LOOPBACK, LOOPBACK, ports, 1, 2, report)
            simulated_gateway.result()
        self.assertEqual([item["address_position"] for item in report["addresses"]], [1])
        self.assertNotIn("preamble_verified", report["addresses"][0])

    def test_cli_keeps_partial_failure_evidence_without_overwriting(self):
        def fail(_gateway, _image, _address, _peer, _ports, _profile, _timeout, report, *, uplink=None):
            report["addresses"].append({"address_position": 1, "preamble_verified": True})
            raise TimeoutError("gateway did not report online")

        with TemporaryDirectory() as directory:
            out = Path(directory) / "evidence.json"
            argv = [
                "bench_tcp_profiles.py", "--host", "g1-bench.example.test", "--ca", "ca.pem",
                "--image", "test-app.bin", "--listen", "127.0.0.1", "--peer", "127.0.0.1",
                "--out", str(out),
            ]
            with (
                patch.object(sys, "argv", argv),
                patch.object(probe, "Gateway", return_value=MagicMock()),
                patch.object(probe, "read_image", return_value=IMAGE),
                patch.object(probe, "getpass", return_value="fixture-password"),
                patch.object(probe, "run", side_effect=fail) as run,
                redirect_stderr(StringIO()),
            ):
                self.assertEqual(probe.main(), 1)
                data = out.read_text()
                self.assertEqual(probe.main(), 1)
                self.assertEqual(out.read_text(), data)
            run.assert_called_once()
            evidence = json.loads(data)
            self.assertEqual(evidence["outcome"], "failed")
            self.assertEqual(evidence["error"], "TimeoutError")
            self.assertEqual(evidence["addresses"], [{"address_position": 1, "preamble_verified": True}])
            self.assertNotIn("fixture-password", data)

    def test_checks_revision_and_the_reported_address(self):
        gateway = Mock()
        gateway.request.return_value = ({"active_config_revision": 2}, None)
        with self.assertRaisesRegex(ValueError, "configuration changed"):
            probe.wait_online(gateway, {"revision": 1}, 1, 2, monotonic() + 0.1)
        gateway.request.return_value = ({
            "active_config_revision": 1, "tcp_connections": ["online"],
            "tcp_client_address_positions": [1],
        }, None)
        with self.assertRaisesRegex(TimeoutError, "address 2"):
            probe.wait_online(gateway, {"revision": 1}, 1, 2, monotonic() + 0.01)


if __name__ == "__main__":
    unittest.main()
