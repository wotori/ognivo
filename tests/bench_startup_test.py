from contextlib import contextmanager
import json
from pathlib import Path
import sys
from tempfile import TemporaryFile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bench_startup as bench


IMAGE = {"version": "0.1.13", "build_id": "0123456789abcdef"}
STATUS = {
    "fw_version": IMAGE["version"], "build_id": IMAGE["build_id"],
    "device_id": "2741d532-4363-4692-b832-ad1259dcf001",
    "active_slot": "ota_0", "active_config_revision": 3,
}


def report(uptime, clock=None, online=None):
    startup = {"ethernet_address_ms": 750, "discard_this": "private.test"}
    if clock is not None:
        startup["clock"] = clock
    if online is not None:
        startup["relay_online_ms"] = online
    return {"startup": startup, "diagnostics": {
        "schema_version": 1, "uptime_ms": uptime, "active_slot": "ota_0", "ethernet_up": True,
        "time_trusted": clock is not None, "relay_online": online is not None,
    }}


SIGNED = {"source": "signed", "server_position": 2, "ready_ms": 1200, "key": "private.test"}


@contextmanager
def session(replies):
    now = 0

    def sleep(seconds):
        nonlocal now
        now += seconds

    def get(_gateway, path, _password):
        if path.endswith("/status"):
            return STATUS
        result = next(replies)
        if isinstance(result, Exception):
            raise result
        return result

    with (TemporaryFile(mode="w+") as output, patch.object(bench, "get", side_effect=get),
          patch.object(bench, "monotonic", side_effect=lambda: now), patch.object(bench, "sleep", side_effect=sleep)):
        yield output


def records(output):
    output.seek(0)
    return [json.loads(line) for line in output]


class StartupBenchTest(unittest.TestCase):
    def test_recovery_measures_device_milestones_and_filters_private_fields(self):
        replies = iter([ConnectionError(), report(900), report(1700, SIGNED, 1550)])
        with session(replies) as output:
            bench.run(Mock(), "pass", IMAGE, "signed", 2, 10, 3, output)
            evidence = records(output)
        self.assertEqual([row["type"] for row in evidence],
                         ["start", "sample_unavailable", "sample", "sample", "result"])
        self.assertEqual(evidence[-1]["clock_wait_after_ethernet_ms"], 450)
        self.assertEqual(evidence[-1]["relay_wait_after_ethernet_ms"], 800)
        self.assertNotIn("private.test", json.dumps(evidence))
        self.assertNotIn(STATUS["device_id"], json.dumps(evidence))

    def test_retained_clock_can_precede_ethernet(self):
        with session(iter([report(900, {"source": "retained", "ready_ms": 22}, 800)])) as output:
            bench.run(Mock(), "pass", IMAGE, "retained", None, 10, 3, output)
            self.assertEqual(records(output)[-1]["clock_wait_after_ethernet_ms"], 0)

    def test_negative_probe_requires_a_full_interval_on_the_same_boot(self):
        with session(iter([report(1000), report(3000), report(5000)])) as output:
            bench.run(Mock(), "pass", IMAGE, "untrusted", None, 10, 4, output)
            self.assertEqual(records(output)[-1]["observed_seconds"], 4)
        with session(iter([report(1000), report(900)])) as output:
            with self.assertRaisesRegex(ValueError, "boot, configuration or gateway changed"):
                bench.run(Mock(), "pass", IMAGE, "untrusted", None, 10, 4, output)
        with session(iter([report(1000), ConnectionError()])) as output:
            with self.assertRaisesRegex(ConnectionError, "lost local HTTPS"):
                bench.run(Mock(), "pass", IMAGE, "untrusted", None, 10, 4, output)

    def test_reports_fail_for_wrong_signer_and_unexpected_trust_during_outage(self):
        with session(iter([report(1700, SIGNED)])) as output:
            with self.assertRaisesRegex(ValueError, "unexpected clock source"):
                bench.run(Mock(), "pass", IMAGE, "signed", 1, 10, 3, output)
        with session(iter([report(1000), report(1700, SIGNED, 1550)])) as output:
            with self.assertRaisesRegex(ValueError, "trusted UTC"):
                bench.run(Mock(), "pass", IMAGE, "untrusted", None, 10, 4, output)
