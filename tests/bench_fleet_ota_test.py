import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory, TemporaryFile
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bench_fleet_ota as bench


DEVICE = UUID("2741d532-4363-4692-b832-ad1259dcf001")
CURRENT = {"version": "0.1.13", "build_id": "0000000000000001", "sha256": "a" * 64, "bytes": 1200}
TARGET = {"version": "0.1.13", "build_id": "0000000000000002", "sha256": "b" * 64, "bytes": 1400}
BASELINE = {
    "image": CURRENT, "format": 1, "device": bench.fingerprint(DEVICE.bytes), "revision": 7,
    "config": bench.config_hash({"schema_version": 1}), "hw_revision": "bench-1", "slot": "ota_0",
}
JOB = "69485736-7251-483b-8dce-6be112d3da11"


class FleetOtaTest(unittest.TestCase):
    def setUp(self):
        self.fleet = Mock()
        self.fleet.device = DEVICE
        self.fleet.gateway.origin = "https://fleet.test:9443"
        self.gateway = Mock()

    def release(self):
        return {"release_id": "candidate", "model": "ognivo-puls-g1",
                "hw_revisions": ["bench-1"], "version": TARGET["version"],
                "image_size": TARGET["bytes"], "sha256": TARGET["sha256"]}

    def evidence(self, outcome):
        return {
            "fleet_origin_sha256": bench.fleet_scope(self.fleet)[0], "job_id": JOB,
            "baseline": BASELINE, "candidate": TARGET, "expected_outcome": outcome, "release_id": "candidate",
        }

    def test_start_checks_the_catalogue_before_writing(self):
        self.fleet.request.return_value = ({"items": [self.release() | {"sha256": "0" * 64}]}, {})
        with (TemporaryFile(mode="w+") as output, patch.object(bench, "snapshot", return_value=BASELINE),
              patch.object(bench, "fleet_matches", return_value=True)):
            with self.assertRaisesRegex(ValueError, "does not match the candidate"):
                bench.start(self.fleet, self.gateway, "secret", CURRENT, TARGET,
                            "candidate", "succeeded", 30, output)
        self.fleet.submit.assert_not_called()

    def test_resume_checks_both_digests_and_waits_for_the_updated_fleet_observation(self):
        terminal = {"job_id": JOB, "kind": "firmware_update", "state": "succeeded",
                    "active_slot": "ota_1", "applied_sha256": TARGET["sha256"], "applied_version": TARGET["version"]}
        self.fleet.job.side_effect = [terminal | {"state": "receiving"},
                                      terminal | {"state": "unknown_outcome"}, terminal]
        with (TemporaryDirectory() as directory,
              patch.object(bench, "monotonic", return_value=0),
              patch.object(bench, "sleep"),
              patch.object(bench, "observe_job", return_value=terminal),
              patch.object(bench, "recovered_snapshot", return_value=BASELINE | {"slot": "ota_1"}),
              patch.object(bench, "fleet_matches", side_effect=[False, True]) as matched):
            path = Path(directory) / "evidence.jsonl"
            with path.open("w") as output:
                bench.append(output, "baseline", **self.evidence("succeeded"))
            record = bench.read_evidence(path)
            with TemporaryFile(mode="w+") as output:
                bench.verify(self.fleet, self.gateway, "secret", record, 60, output)
                output.seek(0)
                rows = [json.loads(line) for line in output]
            self.assertEqual([row["state"] for row in rows[:-1]], ["receiving", "unknown_outcome", "succeeded"])
            self.assertEqual(rows[-1]["type"], "result")
            self.assertEqual(rows[-1]["applied_sha256"], TARGET["sha256"])
            self.assertEqual(matched.call_count, 2)
        self.fleet.submit.assert_not_called()

    def test_success_without_local_digest_cannot_pass(self):
        terminal = {"job_id": JOB, "kind": "firmware_update", "state": "succeeded",
                    "active_slot": "ota_1", "applied_sha256": TARGET["sha256"], "applied_version": TARGET["version"]}
        self.fleet.job.return_value = terminal
        smaller_report = {key: value for key, value in terminal.items() if key != "applied_sha256"}
        with (TemporaryFile(mode="w+") as output, patch.object(bench, "monotonic", return_value=0),
              patch.object(bench, "observe_job", return_value=smaller_report),
              patch.object(bench, "recovered_snapshot", return_value=BASELINE | {"slot": "ota_1"})):
            with self.assertRaisesRegex(ValueError, "does not match the new slot and image"):
                bench.verify(self.fleet, self.gateway, "secret", self.evidence("succeeded"), 60, output)

    def test_rollback_requires_both_jobs_to_report_the_previous_slot(self):
        terminal = {"job_id": JOB, "kind": "firmware_update", "state": "rolled_back",
                    "active_slot": "ota_0", "reason": "previous_slot"}
        self.fleet.job.return_value = terminal
        with (TemporaryFile(mode="w+") as output, patch.object(bench, "monotonic", return_value=0),
              patch.object(bench, "observe_job", return_value=terminal),
              patch.object(bench, "recovered_snapshot", return_value=BASELINE),
              patch.object(bench, "fleet_matches", return_value=True)):
            bench.verify(self.fleet, self.gateway, "secret", self.evidence("rolled_back"), 60, output)
            output.seek(0)
            last = [json.loads(line) for line in output][-1]
            self.assertEqual((last["outcome"], last["slot"]), ("rolled_back", "ota_0"))
            self.assertNotIn("applied_sha256", last)
