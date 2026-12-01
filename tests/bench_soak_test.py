import json
from pathlib import Path
import sys
from tempfile import TemporaryFile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bench_soak

IMAGE = {"version": "0.1.13", "build_id": "ef0123456789abcd", "bytes": 2000, "sha256": "0" * 64}
DEVICE_ID = "2741d532-4363-4692-b832-ad1259dcf001"
BASELINE = {
    "device": bench_soak.fingerprint(bench_soak.uuid.UUID(DEVICE_ID).bytes),
    "hw_revision": "bench-1", "slot": "ota_0", "revision": 3, "config": "config-digest",
}


class Clock:
    def __init__(self):
        self.now = 0

    def monotonic(self):
        return self.now

    def sleep(self, duration):
        self.now += duration


class BenchSoakTest(unittest.TestCase):
    def test_scheduled_gaps_and_path_failures_are_written_and_recover(self):
        clock = Clock()
        observations = iter([
            {"latency_ms": 1, "relay_online": True, "relay_position": 1, "uptime_ms": 40000,
             "minimum_internal_bytes": 30000},
            {"error": "timeout"},
            {"latency_ms": 5, "relay_online": False, "uptime_ms": 2000,
             "minimum_internal_bytes": 32000},
            {"latency_ms": 2, "relay_online": True, "relay_position": 2, "uptime_ms": 5000,
             "minimum_internal_bytes": 28000},
        ])

        def management(*_):
            result = next(observations)
            if result.get("error") == "timeout":
                clock.now += 2.5
            return result

        def probe(_, port, sample):
            if port == "rs485" and sample == 1:
                return {"error": "io"}
            return {"latency_ms": 3}

        with (
            TemporaryFile(mode="w+") as report,
            patch.object(bench_soak, "snapshot", return_value=BASELINE),
            patch.object(bench_soak, "management", side_effect=management),
            patch.object(bench_soak, "probe", side_effect=probe),
            patch.object(bench_soak, "monotonic", clock.monotonic),
            patch.object(bench_soak, "sleep", clock.sleep),
        ):
            bench_soak.run(Mock(), "internal.example", "secret-password", IMAGE, 5, 1, report)
            report.seek(0)
            records = [json.loads(line) for line in report]

        self.assertEqual([r["type"] for r in records], ["start", "sample", "sample", "gap",
                                                        "sample", "sample", "summary"])
        self.assertEqual((records[3]["first_sample"], records[3]["skipped"]), (2, 1))
        summary = records[-1]
        self.assertEqual(summary["outcome"], "recorded")
        self.assertEqual(summary["elapsed_seconds"], 5)
        self.assertEqual((summary["scheduled"], summary["samples"], summary["skipped"]), (5, 4, 1))
        self.assertEqual(summary["paths"]["rs232"]["ok"], 4)
        self.assertEqual(summary["paths"]["rs485"]["errors"], {"io": 1})
        self.assertEqual(summary["paths"]["https"], {"ok": 3, "errors": {"timeout": 1},
                                                       "p50_ms": 2, "p95_ms": 5, "max_ms": 5})
        self.assertEqual(summary["uptime_decreases"], 1)
        self.assertEqual(summary["relay_offline_samples"], 1)
        self.assertEqual(summary["relay_position_changes"], 1)
        self.assertEqual(summary["minimum_internal_bytes"], 28000)
        self.assertNotIn("internal.example", str(records))
        self.assertNotIn("secret-password", str(records))

    def test_expired_session_is_renewed_once_and_only_known_fields_are_kept(self):
        status = {
            "device_id": DEVICE_ID, "hw_revision": BASELINE["hw_revision"],
            "fw_version": IMAGE["version"], "build_id": IMAGE["build_id"],
            "active_slot": BASELINE["slot"], "active_config_revision": BASELINE["revision"],
            "serial": "site-identifier",
        }
        diag = {
            **dict.fromkeys(bench_soak.DIAGNOSTICS, 200),
            "schema_version": 1, "ethernet_up": True, "relay_online": False, "time_trusted": True,
            "effective_config_revision": BASELINE["revision"], "active_slot": BASELINE["slot"],
            **{port: dict.fromkeys(bench_soak.COUNTERS, 0) for port in bench_soak.EXCHANGES},
            "telemetry_storage": {
                "nvs_capacity": 96, "nvs_queued": 88,
                "microsd": {"state": "ready", "capacity": 32768, "queued": 5, "cid": "private-card"},
            },
            "do_not_export": "internal.example",
        }
        gateway = Mock()
        gateway.request.side_effect = [
            bench_soak.HttpStatus("GET", "/api/v1/status", 401),
            (status, {}),
            ({"diagnostics": diag, "events": [{"body": "private"}]}, {}),
        ]
        observation = bench_soak.management(gateway, "bench-password", BASELINE, IMAGE)
        gateway.login.assert_called_once_with("bench-password")
        self.assertIs(observation["relay_online"], False)
        self.assertEqual(observation["minimum_internal_bytes"], 200)
        self.assertEqual(observation["telemetry_storage"], {
            "nvs_capacity": 96, "nvs_queued": 88,
            "microsd": {"state": "ready", "capacity": 32768, "queued": 5},
        })
        self.assertNotIn("site-identifier", str(observation))
        self.assertNotIn("internal.example", str(observation))
        self.assertNotIn("private", str(observation))

        gateway.request.side_effect = iter([bench_soak.HttpStatus("GET", "/api/v1/status", 401)])
        gateway.login.side_effect = bench_soak.HttpStatus("POST", "/api/v1/session", 401)
        with self.assertRaisesRegex(bench_soak.BenchChanged, "rejected renewal"):
            bench_soak.management(gateway, "bench-password", BASELINE, IMAGE)

    def test_storage_observation_omits_inaccessible_queues_and_rejects_impossible_counts(self):
        storage = {"nvs_capacity": 96, "microsd": {"state": "invalid_journal", "capacity": 0}}
        self.assertEqual(bench_soak.storage_usage(storage), storage)
        with self.assertRaisesRegex(ValueError, "inaccessible microSD"):
            bench_soak.storage_usage(storage | {"microsd": storage["microsd"] | {"queued": 0}})
        with self.assertRaisesRegex(ValueError, "invalid NVS occupancy"):
            bench_soak.storage_usage(storage | {"nvs_queued": 97})

    def test_unexpected_application_or_config_yields_terminal_evidence(self):
        for stage in ("sample", "final"):
            with self.subTest(stage=stage):
                clock = Clock()
                changed = {"error": "timeout"}
                original, final = BASELINE, BASELINE
                if stage == "sample":
                    changed = bench_soak.BenchChanged("image changed")
                else:
                    final = BASELINE | {"config": "other-config"}
                with (
                    TemporaryFile(mode="w+") as report,
                    patch.object(bench_soak, "snapshot", side_effect=[original, final]),
                    patch.object(bench_soak, "management", side_effect=[changed]),
                    patch.object(bench_soak, "probe", return_value={"latency_ms": 2}),
                    patch.object(bench_soak, "monotonic", clock.monotonic),
                    patch.object(bench_soak, "sleep", clock.sleep),
                ):
                    with self.assertRaises(bench_soak.BenchChanged):
                        bench_soak.run(Mock(), "example.test", "secret", IMAGE, 1, 1, report)
                    report.seek(0)
                    records = [json.loads(line) for line in report]
                self.assertEqual(records[-1]["outcome"], "bench_changed")

    def test_interrupted_run_preserves_partial_report(self):
        with (
            TemporaryFile(mode="w+") as report,
            patch.object(bench_soak, "snapshot", return_value=BASELINE),
            patch.object(bench_soak, "sleep", side_effect=KeyboardInterrupt),
        ):
            with self.assertRaises(KeyboardInterrupt):
                bench_soak.run(Mock(), "example.test", "secret", IMAGE, 72 * 3600, 5, report)
            report.seek(0)
            records = [json.loads(line) for line in report]
        self.assertEqual([r["type"] for r in records], ["start", "summary"])
        self.assertEqual(records[-1]["outcome"], "interrupted")


if __name__ == "__main__":
    unittest.main()
