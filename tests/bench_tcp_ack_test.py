from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr
from io import StringIO
import json
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest
from unittest.mock import patch

from bench_tcp_profiles_test import IMAGE, LOOPBACK, SimulatedGateway, free_ports
import bench_tcp_ack as probe


class AcknowledgingGateway(SimulatedGateway):
    def __init__(self, ports, mode, fault=None):
        super().__init__(ports, ack=probe.ACK)
        self.mode = mode
        self.current = ("waiting", None)
        self.failure = None
        self.fault = fault
        if mode == "server":
            self.config["connections"][0]["transport"] = {
                "mode": "server", "tcp_port": ports[0], "allowed_sources": [str(LOOPBACK)],
            }

    def request(self, method, path, status):
        result, headers = super().request(method, path, status)
        if path == "/api/v1/status":
            state, position = self.current
            result["tcp_connections"] = [state]
            result["tcp_client_address_positions"] = [position]
            if self.failure is not None:
                result["tcp_identification_failures"] = [self.failure]
        return result, headers

    def accept_client(self, port):
        deadline = monotonic() + 3
        while monotonic() < deadline:
            try:
                return socket.create_connection((str(LOOPBACK), port), timeout=0.2)
            except ConnectionRefusedError:
                sleep(0.01)
        raise TimeoutError("bench did not open its client test listener")

    def record_failure(self, reason, position):
        self.failure = {"reason": reason}
        if position is not None:
            self.failure["address_position"] = position

    def exchange(self, connection, index, position):
        self.current = ("connecting", position) if position is not None else ("listening", None)
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        connection.settimeout(3)
        connection.sendall(probe.PREAMBLE)
        if index == 0:
            if probe.read_exact(connection, 2) != probe.MISMATCH[:2]:
                raise ValueError("expected a prefix mismatch")
            self.record_failure("mismatch", position)
            if self.fault == "leak":
                self.bytes += 1
            return
        if index == 1:
            if probe.read_exact(connection, 1) != probe.ACK[:1]:
                raise ValueError("expected a partial prefix")
            if self.fault != "early_timeout":
                factor = 1.65 if self.fault == "late_timeout" else 1
                sleep(factor * probe.ACK_MS / 1000)
            self.record_failure("timeout", position)
            return
        if probe.read_exact(connection, len(probe.ACK)) != probe.ACK:
            raise ValueError("expected a complete prefix")
        self.current = ("online", position)
        request = probe.read_exact(connection, len(probe.REQUEST))
        self.bytes += len(request)
        connection.sendall(request)
        if connection.recv(1):
            raise ValueError("unexpected payload after the echoed request")

    def serve(self):
        count = {"leak": 1, "early_timeout": 2, "late_timeout": 2}.get(self.fault, 3)
        if self.mode == "client":
            for index, port in enumerate(self.ports[:count]):
                with self.accept_client(port) as connection:
                    self.exchange(connection, index, index + 1)
        else:
            with socket.socket() as listener:
                listener.bind((str(LOOPBACK), self.ports[0]))
                listener.listen(4)
                listener.settimeout(3)
                self.current = ("listening", None)
                for index in range(count):
                    connection, _ = listener.accept()
                    with connection:
                        self.exchange(connection, index, None)


class TcpAckTest(unittest.TestCase):
    def simulate(self, mode, fault, expected_error=None):
        ports = free_ports(3 if mode == "client" else 1)
        gateway = AcknowledgingGateway(ports, mode, fault)
        report = {"attempts": []}
        args = (gateway, IMAGE, mode, LOOPBACK, LOOPBACK, ports, 1, 3, report)
        with ThreadPoolExecutor(max_workers=1) as pool:
            work = pool.submit(gateway.serve)
            if expected_error:
                with self.assertRaisesRegex(ValueError, expected_error):
                    probe.run(*args)
            else:
                probe.run(*args)
            work.result()
        return report

    def test_both_directions_keep_uart_quiet_until_ack_and_verify_failover(self):
        for mode in ("client", "server"):
            with self.subTest(mode=mode):
                report = self.simulate(mode, None)
                self.assertEqual(report["outcome"], "passed")
                bad, wait, good = report["attempts"]
                assert all(item["preamble_verified"] for item in (bad, wait, good))
                positions = [1, 2, 3] if mode == "client" else [None] * 3
                self.assertEqual([item["address_position"] for item in (bad, wait, good)], positions)
                self.assertEqual(bad["reported_failure"]["reason"], "mismatch")
                self.assertEqual(wait["reported_failure"]["reason"], "timeout")
                self.assertEqual(good["reported_failure"], wait["reported_failure"])
                self.assertEqual(wait["reported_failure"].get("address_position"), positions[1])
                self.assertTrue(good["reported_online"])
                self.assertEqual(good["echo_bytes"], len(probe.REQUEST))
                self.assertEqual(wait["uart_delta"], dict.fromkeys(probe.COUNTERS, 0))
                self.assertEqual(good["uart_delta"]["tx_bytes"], len(probe.REQUEST))

    def test_uart_leak_is_detected_even_if_peer_closes_the_connection(self):
        report = self.simulate("client", "leak", "UART counters disagree")
        self.assertEqual(report["attempts"][0]["uart_delta"]["tx_bytes"], 1)
        self.assertNotIn("outcome", report)

    def test_early_or_late_disconnect_fails_the_ack_timeout_window(self):
        for fault in ("early_timeout", "late_timeout"):
            with self.subTest(fault=fault):
                report = self.simulate("server", fault, "outside the expected ACK timeout")
                self.assertEqual([item["case"] for item in report["attempts"]], ["mismatch", "timeout"])

    def test_cli_keeps_partial_failure_evidence(self):
        with TemporaryDirectory() as folder:
            output = Path(folder) / "ack.json"
            argv = [
                "bench_tcp_ack.py", "--mode", "client", "--host", "bench.example.test",
                "--ca", "ca.pem", "--image", "app.bin", "--listen", str(LOOPBACK),
                "--peer", str(LOOPBACK), "--out", str(output),
            ]

            def fail(*args):
                args[-1]["attempts"].append({"case": "mismatch", "preamble_verified": True})
                raise TimeoutError("missing expected result")

            with (
                patch.object(sys, "argv", argv),
                patch.object(probe, "Gateway"),
                patch.object(probe, "getpass", return_value="private-password"),
                patch.object(probe, "read_image", return_value=IMAGE),
                patch.object(probe, "run", side_effect=fail) as run,
                redirect_stderr(StringIO()),
            ):
                self.assertEqual(probe.main(), 1)
                contents = output.read_text()
                self.assertEqual(probe.main(), 1)
                self.assertEqual(output.read_text(), contents)
            run.assert_called_once()
            self.assertNotIn("private-password", contents)
            evidence = json.loads(contents)
            self.assertEqual(evidence["outcome"], "failed")
            self.assertEqual(evidence["error"], "TimeoutError")
            self.assertEqual(evidence["attempts"], [{"case": "mismatch", "preamble_verified": True}])


if __name__ == "__main__":
    unittest.main()
