from contextlib import nullcontext
from copy import deepcopy
from http.client import RemoteDisconnected
import json
from pathlib import Path
import sys
from tempfile import TemporaryFile
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bench_fleet_config as bench
from bench_probe import HttpStatus, PinnedHttpsConnection


DEVICE = UUID("7da53639-739f-48e4-befa-d4e8578071cb")
SOURCE = "192.0.2.10"
TARGET = "192.0.2.20"
IMAGE = {"version": "0.1.13", "build_id": "1234567890abcdef"}
BASE = {"network": {"ethernet": {"mode": "dhcp"}}, "relay": {"policy": "mtls"}, "connections": []}
ETHERNET = {"mode": "static", "address": TARGET, "prefix_length": 24, "gateway": None, "dns": []}


class BenchFixture:
    def __init__(self, *, lose_reply=False, wrong_device=False, unverified=False):
        self.lose_reply = lose_reply
        self.wrong_device = wrong_device
        self.unverified = unverified
        self.candidate = self.trial = self.confirmation = self.outcome = None
        self.connection = Mock()
        self.now = 0
        self.local_addresses = []
        self.writes = []

    def config(self):
        current = self.candidate if self.outcome == "succeeded" else BASE
        report = {"active_config": current, "active_revision": 3 if self.outcome == "succeeded" else 2}
        if self.outcome:
            report["last_trial"] = {"job_id": self.trial, "config_revision": 3, "state": self.outcome}
        elif self.trial:
            report.update(trial_job_id=self.trial, trial={
                "job_id": self.trial, "config_revision": 3, "state": "awaiting_confirmation",
                "remaining_seconds": 60, "ethernet_reconnect": {"mode": "static", "address": TARGET},
            })
        return report

    def request(self, method, path, expected, payload=None, *, headers=None):
        assert headers["Authorization"] == "Bearer fleet-secret"
        route = path.removeprefix(f"/api/v1/devices/{DEVICE}")
        if method == "GET" and route == "/config":
            desired = 6 if self.trial else 5
            return {"desired_revision": desired, "desired_config": self.candidate or BASE,
                    "reported": self.config()}, {"ETag": f'"{desired}"'}
        if method == "GET":
            job = route.removeprefix("/jobs/")
            if job == self.confirmation:
                state = "succeeded"
            else:
                assert job == self.trial
                state = self.outcome or "awaiting_confirmation"
            return {"job_id": job, "kind": "config", "state": state, "config_revision": 3}, {}
        job = headers["Idempotency-Key"]
        self.writes.append(route)
        if method == "PUT" and route == "/config":
            assert expected == 202 and headers["If-Match"] == '"5"' and payload["base_revision"] == 2
            assert payload["config"] == {**BASE, "network": {"ethernet": ETHERNET}}
            self.trial = job
            self.candidate = payload["config"]
            if self.lose_reply:
                raise RemoteDisconnected()
        elif method == "POST" and route == "/commands":
            assert self.local_addresses == [SOURCE, TARGET]
            assert payload["kind"] == "config.confirm"
            assert payload["target_job_id"] == self.trial and payload["config_revision"] == 3
            self.confirmation = job
            self.outcome = "succeeded"
        else:
            raise AssertionError(route)
        return {"job_id": job, "kind": "config", "state": "queued"}, {}

    def connect(self, address):
        self.local_addresses.append(address)
        if self.unverified and address == TARGET:
            raise ConnectionError("candidate is unreachable")
        report = self.config()
        device = UUID(int=0) if self.wrong_device and address == TARGET else DEVICE
        gateway = Mock()
        gateway.request.side_effect = [
            ({"device_id": str(device), "fw_version": IMAGE["version"], "build_id": IMAGE["build_id"],
              "active_slot": "ota_0", "active_config_revision": report["active_revision"],
              "link": "online", "time_quality": "trusted"}, {}),
            (deepcopy(report), {"ETag": f'"{report["active_revision"]}"'}),
        ]
        return nullcontext(gateway)

    def sleep(self, seconds):
        self.now += seconds
        if self.trial and not self.confirmation and self.now >= 4:
            self.outcome = "rolled_back"


class FleetConfigTest(unittest.TestCase):
    def run_probe(self, fixture, outcome):
        fleet = bench.Fleet(fixture, DEVICE, "fleet-secret", kind="config")
        with TemporaryFile(mode="w+") as output, patch.object(bench, "sleep", fixture.sleep), patch.object(
            bench, "monotonic", lambda: fixture.now
        ):
            bench.run(fleet, fixture.connect, "fixture-password", IMAGE, SOURCE, ETHERNET,
                      outcome, output, timeout=10)
            output.seek(0)
            return [json.loads(line) for line in output]

    def test_confirm_recovers_from_a_lost_reply_without_reissuing_the_write(self):
        fixture = BenchFixture(lose_reply=True)
        report = self.run_probe(fixture, "confirm")
        self.assertEqual([entry["type"] for entry in report], [
            "baseline", "submission_uncertain", "candidate_verified", "confirmation_requested", "result",
        ])
        self.assertEqual(fixture.writes, ["/config", "/commands"])
        self.assertEqual(fixture.local_addresses, [SOURCE, TARGET, TARGET])
        self.assertEqual(report[-1]["active_revision"], 3)
        self.assertNotIn(TARGET, json.dumps(report))
        self.assertNotIn("fleet-secret", json.dumps(report))

    def test_rollback_never_sends_confirmation_and_checks_the_original_address(self):
        fixture = BenchFixture()
        report = self.run_probe(fixture, "rollback")
        self.assertEqual(fixture.writes, ["/config"])
        self.assertEqual(fixture.local_addresses, [SOURCE, TARGET, SOURCE])
        self.assertEqual(report[-1]["state"], "rolled_back")
        self.assertEqual(report[-1]["active_sha256"], report[0]["active_sha256"])

    def test_different_gateway_at_candidate_address_is_never_confirmed(self):
        fixture = BenchFixture(wrong_device=True)
        with self.assertRaisesRegex(ValueError, "different gateway"):
            self.run_probe(fixture, "confirm")
        self.assertEqual(fixture.writes, ["/config"])

    def test_rollback_without_observed_trial_is_not_a_pass(self):
        fixture = BenchFixture(unverified=True)
        with self.assertRaisesRegex(ValueError, "unexpected trial outcome rolled_back"):
            self.run_probe(fixture, "rollback")

    def test_fleet_rejects_unauthorized_submission_immediately(self):
        access = Mock()
        access.request.side_effect = HttpStatus("PUT", "/config", 403)
        fleet = bench.Fleet(access, DEVICE, "fleet-secret", kind="config")
        with self.assertRaises(HttpStatus):
            fleet.submit("PUT", "/config", "job", {}, None)

    def test_pinned_tls_dials_the_address_with_the_certificate_name(self):
        context = Mock()
        with patch("bench_probe.socket.create_connection") as dial:
            gateway = PinnedHttpsConnection("g1.lab.test:8443", TARGET, context, 2)
            gateway.connect()
            dial.assert_called_once_with((TARGET, 8443), 2)
            context.wrap_socket.assert_called_once_with(dial.return_value, server_hostname="g1.lab.test")
