from datetime import timedelta
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bench_soak
from bench_probe import describe_image
from verify_bench_soak import load_outages, utc, verify


STARTED = "2026-11-30T12:00:00+00:00"


class SimulatedClock:
    now = 0

    def monotonic(self):
        return self.now

    def sleep(self, duration):
        self.now += duration


class VerificationTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.workspace = Path(folder.name)
        application = bytearray(184)
        application[0], application[12] = 0xE9, 9
        application[32:36] = b"\x32\x54\xcd\xab"
        application[48:54] = b"0.1.13"
        application[80:94] = b"ognivo-puls-g1"
        application[176:184] = bytes.fromhex("234567890abcdef1")
        self.image_file = self.workspace / "app.bin"
        self.image_file.write_bytes(application)
        self.image = describe_image(application)
        self.paths = (self.workspace / "one.jsonl", self.workspace / "two.jsonl")
        self.record(self.paths[0], "1", outage=True)
        self.record(self.paths[1], "2")
        self.plans = {1: [(utc("2026-11-30T12:00:01+00:00"), utc("2026-11-30T12:00:03+00:00"), "ethernet")], 2: []}

    def record(self, path, fingerprint_char, *, outage=False, interrupt=False):
        clock = SimulatedClock()
        baseline = {
            "device": fingerprint_char * 64, "hw_revision": "bench", "slot": "ota_0",
            "revision": 3, "config": "c" * 64,
        }

        def management(*_):
            if interrupt:
                raise KeyboardInterrupt
            if outage and clock.now == 1:
                clock.now += 2.2
                return {"error": "timeout"}
            return {
                "latency_ms": 1.5, "ethernet_up": True, "relay_online": True, "time_trusted": True,
                "relay_position": 1 if clock.now == 0 else 2, "uptime_ms": 10000 + int(clock.now * 1000),
                "minimum_internal_bytes": 28000,
            }

        with (
            path.open("w") as output,
            patch.object(bench_soak, "snapshot", return_value=baseline),
            patch.object(bench_soak, "management", side_effect=management),
            patch.object(bench_soak, "probe", return_value={"latency_ms": 3.5}),
            patch.object(bench_soak, "monotonic", clock.monotonic),
            patch.object(bench_soak, "sleep", clock.sleep),
            patch.object(bench_soak, "timestamp",
                         side_effect=lambda: (utc(STARTED) + timedelta(seconds=clock.now)).isoformat()),
        ):
            if interrupt:
                with self.assertRaises(KeyboardInterrupt):
                    bench_soak.run(Mock(), "lab.private", "secret", self.image, 4, 1, output)
            else:
                bench_soak.run(Mock(), "lab.private", "secret", self.image, 4, 1, output)

    def test_full_report_calculates_metrics_and_bounds_planned_failures(self):
        report = verify(self.paths, self.image, self.plans, 4)
        self.assertIs(report["verified"], True)
        first, second = report["boards"]
        self.assertEqual(first["log_sha256"], hashlib.sha256(self.paths[0].read_bytes()).hexdigest())
        self.assertEqual(first["outages"][0]["observations"], {"https/timeout": 1, "gap": 1})
        self.assertEqual((first["samples"], first["skipped"], second["samples"]), (3, 1, 4))
        self.assertEqual(first["paths"]["rs485"]["p95_ms"], 3.5)
        self.assertEqual(first["minimum_internal_bytes"], 28000)
        self.assertEqual(first["relay_position_changes"], 1)
        self.assertNotIn("lab.private", str(report))
        self.assertIs(verify(self.paths, self.image, self.plans, 5)["verified"], False)

    def test_unplanned_failure_and_unobserved_outage_do_not_pass(self):
        report = verify(self.paths, self.image, {1: [], 2: self.plans[1]}, 4)
        self.assertIs(report["verified"], False)
        self.assertEqual(report["boards"][0]["unexpected"], {"https/timeout": 1, "gap": 1})
        self.assertEqual(report["boards"][1]["outages"][0]["observations"], {"relay_failover": 1})
        self.assertIs(report["boards"][1]["verified"], True)
        late_window = [(utc("2026-11-30T12:00:02Z"), utc("2026-11-30T12:00:03Z"), "ethernet")]
        report = verify(self.paths, self.image, self.plans | {2: late_window}, 4)
        self.assertEqual(report["boards"][1]["outages"][0]["observations"], {})
        self.assertIs(report["boards"][1]["verified"], False)

    def test_backup_connection_can_prove_a_fast_relay_outage(self):
        relay_window = [(utc("2026-11-30T12:00:01Z"), utc("2026-11-30T12:00:02Z"), "relay")]
        report = verify(self.paths, self.image, self.plans | {2: relay_window}, 4)
        self.assertIs(report["verified"], True)
        self.assertEqual(report["boards"][1]["outages"][0]["observations"], {"relay_failover": 1})

    def test_metadata_or_evidence_mismatch_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "same gateway"):
            verify((self.paths[0], self.paths[0]), self.image, self.plans, 4)
        with self.assertRaisesRegex(ValueError, "application image"):
            verify(self.paths, self.image | {"sha256": "0" * 64}, self.plans, 4)
        original = self.paths[1].read_text()
        self.paths[1].write_text(original.replace('"samples":4', '"samples":3'))
        with self.assertRaisesRegex(ValueError, "summary disagrees"):
            verify(self.paths, self.image, self.plans, 4)
        self.paths[1].write_text(original + "{}\n")
        with self.assertRaisesRegex(ValueError, "exactly one final summary"):
            verify(self.paths, self.image, self.plans, 4)
        self.paths[1].write_text(original.replace('"index":1', '"index":2'))
        with self.assertRaisesRegex(ValueError, "missing sample index"):
            verify(self.paths, self.image, self.plans, 4)

    def test_interrupted_run_is_reported_without_passing(self):
        self.record(self.paths[1], "2", interrupt=True)
        report = verify(self.paths, self.image, self.plans, 4)
        self.assertIs(report["verified"], False)
        self.assertEqual(report["boards"][1]["outcome"], "interrupted")

    def test_cli_reads_expected_outage_schedule_and_writes_report(self):
        outages = self.workspace / "outages.json"
        begin, end, kind = self.plans[1][0]
        event = {"board": 1, "from_utc": begin.isoformat(), "to_utc": end.isoformat(), "kind": kind}
        outages.write_text(json.dumps([event]))
        output = self.workspace / "report.json"
        command = [
            sys.executable, "-B", Path(bench_soak.__file__).with_name("verify_bench_soak.py"), *self.paths,
            "--image", self.image_file, "--outages", outages, "--seconds", "4", "--out", output,
        ]
        subprocess.run(command, check=True, capture_output=True)
        self.assertTrue(json.loads(output.read_text())["verified"])
        self.assertEqual(subprocess.run(command, capture_output=True).returncode, 1)
        outages.write_text(json.dumps([event, event]))
        with self.assertRaisesRegex(ValueError, "overlap"):
            load_outages(outages)


if __name__ == "__main__":
    unittest.main()
