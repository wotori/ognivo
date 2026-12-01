import base64
from copy import deepcopy
from email.message import Message
from http.client import RemoteDisconnected
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory, TemporaryFile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bench_ota
from bench_probe import Gateway, HttpStatus, describe_image


JOB = "01234567-89ab-4cde-8f01-23456789abcd"
DEVICE = "7da53639-739f-48e4-befa-d4e8578071cb"


def image(build_id):
    data = bytearray(200)
    data[0] = 0xE9
    data[12:14] = b"\x09\x00"
    data[32:36] = b"\x32\x54\xcd\xab"
    data[48:54] = b"0.1.13"
    data[80:94] = b"ognivo-puls-g1"
    data[176:184] = bytes.fromhex(build_id)
    return bytes(data)


RUNNING = describe_image(image("0000000000000001"))
CANDIDATE_DATA = image("0000000000000002")
CANDIDATE = describe_image(CANDIDATE_DATA)


def manifest(path, candidate=CANDIDATE):
    encoded = base64.urlsafe_b64encode(json.dumps({
        "model": "ognivo-puls-g1", "hw_revisions": ["bench-1"],
        "version": candidate["version"], "image_size": candidate["bytes"],
        "sha256": candidate["sha256"],
    }).encode()).rstrip(b"=")
    path.write_bytes(b"header." + encoded + b".signature\n")
    return path


class Device:
    def __init__(self, *, rollback=False, interrupt=False, lose_create=False, lose_activate=False):
        self.rollback = rollback
        self.interrupt = interrupt
        self.lose_create = lose_create
        self.lose_activate = lose_activate
        self.require_login = False
        self.warmup = 1
        self.connection = Mock()
        self.login_count = self.uploads = self.activations = 0
        self.creates = []
        self.state = None
        self.config = {"schema_version": 1}
        self.image = RUNNING
        self.slot = "ota_0"

    def login(self, password):
        assert password == "fixture-secret"
        self.login_count += 1
        self.require_login = False

    def job(self):
        result = {"job_id": JOB, "kind": "firmware_update",
                  "state": self.state, "active_slot": self.slot}
        if self.state == "succeeded":
            result["applied_version"] = self.image["version"]
            result["applied_sha256"] = self.image["sha256"]
        if self.state == "rolled_back":
            result["reason"] = "previous_slot"
        return result

    def request(self, method, path, expected, payload=None, *, headers=None):
        if self.require_login:
            raise HttpStatus(method, path, 401)
        response_headers = Message()
        if method == "POST" and path == bench_ota.OTA_PATH:
            assert expected == 202 and headers == {"Idempotency-Key": JOB}
            self.creates.append((headers, payload))
            if self.lose_create:
                self.lose_create = False
                raise RemoteDisconnected("before creation")
            self.state = self.state or "awaiting_image"
            return self.job(), response_headers
        if method == "PUT" and path == f"{bench_ota.OTA_PATH}/{JOB}/image":
            assert expected == 200 and payload == CANDIDATE_DATA
            self.uploads += 1
            if self.interrupt:
                self.interrupt = False
                raise RemoteDisconnected("during upload")
            self.state = "staged"
            return self.job(), response_headers
        if method == "POST" and path == f"{bench_ota.OTA_PATH}/{JOB}/activate":
            assert expected == 202 and self.state == "staged" and headers["Idempotency-Key"]
            self.activations += 1
            self.state = "rebooting"
            if self.lose_activate:
                self.require_login = True
                raise RemoteDisconnected("activation response")
            return self.job(), response_headers
        assert (method, expected) == ("GET", 200)
        if path == f"/api/v1/jobs/{JOB}":
            if self.state == "rebooting":
                if self.rollback:
                    self.state = "rolled_back"
                else:
                    self.image, self.slot = CANDIDATE, "ota_1"
                    self.state = "succeeded"
            return self.job(), response_headers
        if path == "/api/v1/config":
            response_headers["ETag"] = '"3"'
            return {"active_revision": 3, "active_config": deepcopy(self.config)}, response_headers
        assert path == "/api/v1/status"
        restored = self.state != "succeeded" or self.warmup == 0
        if not restored:
            self.warmup -= 1
        return {
            "device_id": DEVICE, "hw_revision": "bench-1", "active_slot": self.slot,
            "fw_version": self.image["version"], "build_id": self.image["build_id"],
            "active_config_revision": 3,
            "link": "online" if restored else "offline",
            "time_quality": "trusted" if restored else "unknown",
            "free_internal_bytes": 10000, "minimum_internal_bytes": 9000, "free_psram_bytes": 50000,
            "ports": {},
        }, response_headers


class BenchOtaTest(unittest.TestCase):
    def run_stage(self, device, report, activate=False, expected="succeeded"):
        with TemporaryDirectory() as directory:
            token = manifest(Path(directory) / "release.jws")
            bench_ota.stage(
                device, "fixture-secret", RUNNING, CANDIDATE_DATA, token,
                JOB, activate, expected, 1, report,
            )
        report.seek(0)
        return [json.loads(line) for line in report]

    def test_resume_lost_create_and_interrupted_upload_then_verify_reboot(self):
        device = Device(interrupt=True, lose_create=True, lose_activate=True)
        with TemporaryFile(mode="w+") as report, patch.object(bench_ota, "sleep") as wait:
            events = self.run_stage(device, report, activate=True)
            report.seek(0)
            saved = report.read()
        wait.assert_called_once_with(0.5)
        self.assertEqual(device.creates[0], device.creates[1])
        self.assertEqual((device.uploads, device.activations, device.login_count), (2, 1, 1))
        self.assertEqual([event["operation"] for event in events if event["type"] == "retry"],
                         ["create", "upload"])
        self.assertEqual(events[0]["baseline"]["image"], RUNNING)
        self.assertEqual(events[0]["job_id"], JOB)
        self.assertEqual(events[-1]["outcome"], "succeeded")
        self.assertEqual(events[-1]["image"], CANDIDATE)
        self.assertEqual(events[-1]["applied_sha256"], CANDIDATE["sha256"])
        self.assertEqual(events[-1]["slot"], "ota_1")
        self.assertNotIn("fixture-secret", saved)
        self.assertNotIn(".signature", saved)

    def test_stage_only_and_verify_rollback_from_saved_evidence(self):
        device = Device(rollback=True)
        with TemporaryDirectory() as directory:
            evidence = Path(directory) / "previous.jsonl"
            with evidence.open("w+") as report:
                first = self.run_stage(device, report)
            before, candidate, job = bench_ota.load_evidence(evidence)
        self.assertEqual(first[-1]["outcome"], "staged")
        self.assertEqual(device.activations, 0)
        with TemporaryFile(mode="w+") as replay:
            self.run_stage(device, replay)
        self.assertEqual(device.uploads, 1)
        device.state = "rebooting"
        with TemporaryFile(mode="w+") as verified:
            bench_ota.verify_result(device, "fixture-secret", before, candidate, job, "rolled_back", 1, verified)
            verified.seek(0)
            event = json.loads(verified.readlines()[-1])
        self.assertEqual(event["outcome"], "rolled_back")
        self.assertEqual(event["image"], RUNNING)
        self.assertEqual(event["slot"], "ota_0")
        device.config["changed"] = True
        with TemporaryFile(mode="w+") as invalid:
            with self.assertRaisesRegex(ValueError, "confirmed configuration changed"):
                bench_ota.verify_result(device, "fixture-secret", before, candidate, job, "rolled_back", 1, invalid)

    def test_wrong_candidate_manifest_does_not_create_job(self):
        device = Device()
        with TemporaryDirectory() as directory:
            token = manifest(Path(directory) / "release.jws", RUNNING)
            with self.assertRaisesRegex(ValueError, "claims do not match"):
                bench_ota.stage(
                    device, "fixture-secret", RUNNING, CANDIDATE_DATA, token,
                    JOB, True, "succeeded", 1, StringIO(),
                )
        self.assertEqual(device.creates, [])
        self.assertEqual(device.uploads, 0)

    def test_https_client_sends_binary_image_with_csrf_and_origin(self):
        gateway = Gateway.__new__(Gateway)
        gateway.connection = Mock()
        gateway.origin = "https://g1-bench.example.test"
        gateway.cookie = "gateway_session=fixture"
        gateway.csrf = "fixture-token"
        response = gateway.connection.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"state":"staged"}'
        path = f"{bench_ota.OTA_PATH}/{JOB}/image"
        self.assertEqual(gateway.request("PUT", path, 200, CANDIDATE_DATA)[0], {"state": "staged"})
        gateway.connection.request.assert_called_once_with(
            "PUT", path, body=CANDIDATE_DATA, headers={
                "Accept": "application/json", "Cookie": "gateway_session=fixture",
                "Origin": gateway.origin, "X-CSRF-Token": "fixture-token",
                "Content-Type": "application/octet-stream",
            },
        )


if __name__ == "__main__":
    unittest.main()
