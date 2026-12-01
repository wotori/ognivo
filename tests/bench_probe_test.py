import copy
from email.message import Message
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bench_probe


class BenchProbeTest(unittest.TestCase):
    def test_snapshot_rejects_a_different_build_of_the_same_version(self):
        gateway = Mock()
        gateway.request.return_value = ({"fw_version": "0.1.10", "build_id": "actual"}, Message())
        with self.assertRaisesRegex(ValueError, "different application image"):
            bench_probe.snapshot(gateway, {"version": "0.1.10", "build_id": "expected"})
        gateway.request.assert_called_once_with("GET", "/api/v1/status", 200)

    def test_comparison_checks_same_board_config_and_distinct_builds(self):
        prior = {
            "format": 1,
            "device": "test-board",
            "revision": 4,
            "config": "test-config",
            "image": {"version": "0.1.10", "build_id": "baseline", "bytes": 1_000},
            "memory": {"after": {"minimum_internal_bytes": 20_000}},
            "parallel": {port: {"samples": 10, "p95_ms": 20} for port in bench_probe.PORTS},
        }
        current = copy.deepcopy(prior)
        with self.assertRaisesRegex(ValueError, "same build"):
            bench_probe.compare(current, prior)

        current["image"]["build_id"] = "candidate"
        current["image"]["bytes"] += 100
        current["memory"]["after"]["minimum_internal_bytes"] -= 500
        current["parallel"]["rs485"]["p95_ms"] += 1
        self.assertEqual(bench_probe.compare(current, prior), {
            "previous_build_id": "baseline",
            "image_bytes_delta": 100,
            "minimum_internal_bytes_delta": -500,
            "p95_ms_delta": {"rs232": 0, "rs485": 1},
        })

        current["revision"] += 1
        with self.assertRaisesRegex(ValueError, "confirmed configuration"):
            bench_probe.compare(current, prior)

    def test_rollback_checks_journal_entry_and_restored_state(self):
        before = {
            "format": 1, "device": "board", "revision": 4, "config": "settings",
            "slot": "ota_1", "image": {"build_id": "known"},
        }
        after = copy.deepcopy(before)
        job = {
            "job_id": "ota-job", "kind": "firmware_update", "state": "rolled_back",
            "active_slot": "ota_1", "reason": "previous_slot",
        }
        self.assertEqual(bench_probe.verify_rollback(after, before, job, "ota-job")["state"], "rolled_back")
        with self.assertRaisesRegex(ValueError, "did not record rollback"):
            bench_probe.verify_rollback(after, before, {**job, "state": "rebooting"}, "ota-job")
        for field, different in (("slot", "ota_0"), ("config", "other-settings"), ("image", {"build_id": "other"})):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "must be restored"):
                bench_probe.verify_rollback({**after, field: different}, before, job, "ota-job")

    def test_sht30_validates_a_fragmented_modbus_reply(self):
        socket = Mock()
        packet = struct.pack(">HHHBBBHH", 5, 0, 7, 1, 4, 4, 215, 523)
        socket.recv.side_effect = [bytes([byte]) for byte in packet]
        bench_probe.sht30(5, socket)
        socket.sendall.assert_called_once_with(struct.pack(">HHHBBHH", 5, 0, 6, 1, 4, 0, 2))

        socket.recv.side_effect = [struct.pack(">HHH", 5, 0, 3), b"\x01\x84\x0a"]
        with self.assertRaises(bench_probe.ModbusException) as result:
            bench_probe.sht30(5, socket)
        self.assertEqual(result.exception.code, 0x0a)

        socket.recv.side_effect = [struct.pack(">HHH", 6, 0, 7)]
        with self.assertRaisesRegex(ValueError, "wrong transaction"):
            bench_probe.sht30(5, socket)


if __name__ == "__main__":
    unittest.main()
