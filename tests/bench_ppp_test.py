from datetime import datetime, timedelta, timezone
from http.client import RemoteDisconnected
import json
from pathlib import Path
import ssl
import sys
from tempfile import TemporaryFile
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bench_ppp as bench


DEVICE = UUID("d229a824-870e-4f22-b0f1-e5b35c715c2e")
IMAGE = {"version": "0.1.13", "build_id": "1234567812345678"}
START = datetime(2026, 12, 1, tzinfo=timezone.utc)


def status(index, uplink, heartbeat, **changes):
    return {
        "device_id": str(DEVICE), "fw_version": IMAGE["version"], "build_id": IMAGE["build_id"],
        "hw_revision": "bench-1", "active_slot": "ota_0", "active_config_revision": 3,
        "link": "online", "uplink": uplink, "time_quality": "trusted",
        "management_session_id": str(UUID(int=index)),
        "observed_at": (START + timedelta(seconds=heartbeat)).isoformat(),
    } | changes


class Clock:
    now = 0

    def read(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class PppBenchTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.gateway = Mock()
        self.fleet = bench.Fleet(self.gateway, DEVICE, "secret", kind="network")
        self.report = TemporaryFile(mode="w+")
        self.addCleanup(self.report.close)
        for name, replacement in (("monotonic", self.clock.read), ("sleep", self.clock.sleep)):
            clock_patch = patch.object(bench, name, replacement)
            clock_patch.start()
            self.addCleanup(clock_patch.stop)

    def snapshots(self, *sequence):
        self.gateway.request.side_effect = [
            reply if isinstance(reply, Exception) else (reply, {}) for reply in sequence
        ]

    def records(self):
        self.report.seek(0)
        return [json.loads(line) for line in self.report]

    def test_failover_and_return_require_two_reports_from_distinct_sessions(self):
        self.snapshots(
            status(1, "ethernet", 0), status(1, "ethernet", 1),
            {"link": "connecting", "uplink": "none"},
            status(1, "lte", 2), status(2, "lte", 2), RemoteDisconnected(),
            status(2, "lte", 2), status(2, "lte", 2), status(2, "lte", 3),
            status(1, "ethernet", 3), status(3, "ethernet", 3), status(3, "ethernet", 4),
        )
        prompt = Mock()
        bench.run(self.fleet, IMAGE, "relay", 15, self.report, prompt)
        records = self.records()
        self.assertEqual(records[-1]["state"], "passed")
        paths = [r for r in records if r["type"] == "path_confirmed"]
        self.assertEqual([r["uplink"] for r in paths], ["ethernet", "lte", "ethernet"])
        self.assertEqual(len({r["session_sha256"] for r in paths}), 3)
        self.assertEqual(paths[1]["confirmed_ms"], 6000)
        self.assertNotIn("secret", str(records))
        self.assertEqual(prompt.call_count, 2)
        self.gateway.connection.close.assert_called_once()
        for request in self.gateway.request.call_args_list:
            self.assertEqual(request.args[:3], ("GET", f"/api/v1/devices/{DEVICE}", 200))

    def test_polling_the_same_heartbeat_cannot_pass(self):
        self.snapshots(*[status(2, "lte", 1)] * 3)
        with self.assertRaises(TimeoutError):
            bench.wait_for_path(self.fleet, IMAGE, None, set(), "lte", 3, self.report, "failover")
        self.assertEqual(self.records(), [])

    def test_changed_ota_slot_or_tls_error_fails(self):
        self.snapshots(status(2, "lte", 1, active_slot="ota_1"))
        with self.assertRaisesRegex(ValueError, "OTA slot"):
            bench.wait_for_path(self.fleet, IMAGE, ("bench-1", "ota_0", 3), set(), "lte", 3,
                                self.report, "failover")
        self.snapshots(ssl.SSLCertVerificationError())
        with self.assertRaises(ssl.SSLCertVerificationError):
            bench.wait_for_path(self.fleet, IMAGE, None, set(), "lte", 3, self.report, "failover")
