"""Exercise staged Fleet OTA with real HTTPS and simulated mTLS gateways."""

import asyncio
import hashlib
from contextlib import AsyncExitStack
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import uuid

from fleet_e2e import jwt
from bench_identity import PEM, issue, key_bytes
from sign_release import sign
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID
from websockets.asyncio.client import connect

ROOT = Path(__file__).resolve().parents[1]
PORT = {"state": "idle", "rx_bytes": 0, "tx_bytes": 0, "timeouts": 0}
SUBPROTOCOL = "meteor.gateway.v1"


def envelope(kind, body, session=None):
    message = {"v": 1, "id": str(uuid.uuid4()), "type": kind, "body": body}
    if session:
        message["session_id"] = session
    return json.dumps(message)


class Gateway:
    def __init__(self, tmp, ca, serial, registrations, organization="bench"):
        self.id = str(uuid.uuid4())
        self.serial = serial
        key, cert = issue(serial, ca, ExtendedKeyUsageOID.CLIENT_AUTH,
                          [x509.UniformResourceIdentifier(f"urn:uuid:{self.id}")])
        cert_path, key_path = tmp / f"{serial}.pem", tmp / f"{serial}.key"
        cert_path.write_bytes(cert.public_bytes(PEM))
        key_path.write_bytes(key_bytes(key))
        self.context = ssl.create_default_context(cafile=str(tmp / "ca.pem"))
        self.context.load_cert_chain(cert_path, key_path)
        registrations.append({"device_id": self.id, "serial": serial, "organization": organization,
                              "client_certificate_sha256": [cert.fingerprint(hashes.SHA256()).hex()]})

    async def open(self, stack, url):
        self.ws = await stack.enter_async_context(connect(url, ssl=self.context, subprotocols=[SUBPROTOCOL],
                                                         proxy=None, open_timeout=3))
        await self.ws.send(envelope("hello", {
            "device_id": self.id, "serial": self.serial, "model": "ognivo-puls-g1", "fw_version": "0.1.0",
            "hw_revision": "bench-1", "boot_id": str(uuid.uuid4()), "supported_versions": [1],
            "ports": ["rs232", "rs485"], "config_revision": 0,
            "capabilities": ["durable_jobs", "ota_download_rebind"],
        }))
        self.session = (await self.receive("welcome"))["session_id"]

    async def receive(self, kind):
        message = json.loads(await asyncio.wait_for(self.ws.recv(), 3))
        assert message["type"] == kind, (kind, message)
        return message

    async def heartbeat(self, **body):
        await self.ws.send(envelope("heartbeat", body, self.session))
        await self.receive("status")

    async def observe(self, revision="bench-1"):
        await self.heartbeat(status={
            "device_id": self.id, "serial": self.serial, "fw_version": "0.1.0", "hw_revision": revision,
            "link": "online", "time_quality": "trusted", "observed_at": None,
            "ports": {"rs232": PORT, "rs485": PORT},
        })

    async def report(self, job_id, state="succeeded", **details):
        await self.heartbeat(firmware_job={"job_id": job_id, "state": state, **details})

    async def idle(self):
        try:
            extra = await asyncio.wait_for(self.ws.recv(), 0.08)
        except asyncio.TimeoutError:
            return
        raise AssertionError(f"unexpected OTA delivery: {extra}")


async def exercise(tmp, binary):
    ca = issue("Rollout test CA")
    (tmp / "ca.pem").write_bytes(ca[1].public_bytes(PEM))
    cert, key = tmp / "relay.pem", tmp / "relay.key"
    server_key, server_cert = issue("relay", ca, ExtendedKeyUsageOID.SERVER_AUTH,
                                    [x509.IPAddress(ip_address("127.0.0.1"))])
    cert.write_bytes(server_cert.public_bytes(PEM))
    key.write_bytes(key_bytes(server_key))

    registry = tmp / "registry.json"
    rows = []
    pilot, pending, busy, held = [Gateway(tmp, ca, serial, rows) for serial in ("PILOT", "SECOND", "THIRD", "HELD")]
    # The second wave is queued in UUID order. Put the busy target last to exercise rollback.
    pending, busy = sorted((pending, busy), key=lambda gateway: gateway.id)
    foreign = Gateway(tmp, ca, "FOREIGN", rows, "other")
    registry.write_text(json.dumps(rows))

    version = (ROOT / "VERSION").read_text().strip()
    image = ROOT / "dist" / f"ognivo-puls-g1-{version}-app.bin"
    release_id = f"ognivo-puls-g1-{version}"
    digest = hashlib.sha256(image.read_bytes()).hexdigest()
    release_key = ec.generate_private_key(ec.SECP256R1())
    manifest = tmp / "release.jws"
    signed_manifest = sign(image.read_bytes(), version, release_key)
    manifest.write_bytes(signed_manifest)
    release_public = tmp / "release.pem"
    release_public.write_bytes(release_key.public_key().public_bytes(PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    issuer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = tmp / "oidc.pem"
    public.write_bytes(issuer.public_key().public_bytes(PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    options = tmp / "fleet.json"
    options.write_text(json.dumps({
        "database": str(tmp / "fleet.db"), "listen": "127.0.0.1:0", "issuer": "bench", "audience": "fleet",
        "issuer_public_pem": str(public), "release_public_pem": str(release_public),
        "releases": {release_id: {"image": str(image), "manifest": str(manifest)}},
    }))
    context = ssl.create_default_context(cafile=str(tmp / "ca.pem"))
    operator = jwt(issuer, "bench", "gateway.read gateway.update gateway.diagnose")
    reader = jwt(issuer, "bench", "gateway.read")
    other = jwt(issuer, "other", "gateway.read gateway.update")

    def http(method, path, body=None, operation=None, token=operator):
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        if operation:
            headers["Idempotency-Key"] = operation
        request = urllib.request.Request(url + path, method=method, headers=headers,
                                         data=json.dumps(body).encode() if body is not None else None)
        try:
            response = urllib.request.urlopen(request, context=context, timeout=3)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.loads(response.read())

    async def start(config=options):
        server = subprocess.Popen([binary, "127.0.0.1:0", cert, key, tmp / "ca.pem", registry],
                                  stderr=subprocess.PIPE, text=True,
                                  env=os.environ | {"OGNIVO_FLEET_CONFIG": str(config), "OGNIVO_REQUIRE_CERT_PINS": "1"})
        try:
            fleet = (await asyncio.wait_for(asyncio.to_thread(server.stderr.readline), 4)).split()
            relay = (await asyncio.wait_for(asyncio.to_thread(server.stderr.readline), 4)).split()
            assert fleet[:1] == ["fleet"] and relay[:1] == ["listening"], (fleet, relay)
            return server, f"https://{fleet[1]}/api/v1", f"wss://{relay[1]}/device/v1/connect"
        except BaseException:
            server.terminate()
            server.wait(timeout=4)
            raise

    def expiry():
        return (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()

    def create(waves, operation, expected_digest=digest):
        body = {"release_id": release_id, "waves": waves, "expires_at": expires}
        if expected_digest is not None:
            body["expected_sha256"] = expected_digest
        return http("POST", "/rollouts", body, operation)

    expires = expiry()
    server, url, wss = await start()
    try:
        async with AsyncExitStack() as devices:
            for gateway in (pilot, pending, busy, held, foreign):
                await gateway.open(devices, wss)
                await gateway.observe("unsupported" if gateway is held else "bench-1")

            assert http("GET", "/rollouts", token=reader)[0] == 403
            assert create([[pilot.id], [foreign.id]], str(uuid.uuid4()))[0] == 404
            assert create([[pilot.id], [held.id]], str(uuid.uuid4()))[1]["code"] == "incompatible_rollout_device"
            assert create([[pilot.id], [pilot.id]], str(uuid.uuid4()))[1]["code"] == "invalid_rollout_waves"
            await held.observe()

            stale_id = str(uuid.uuid4())
            status, problem = create([[pilot.id], [held.id]], stale_id, expected_digest="0" * 64)
            assert (status, problem["code"]) == (409, "release_digest_mismatch")
            assert http("GET", f"/rollouts/{stale_id}")[0] == 404
            assert http("GET", f"/devices/{pilot.id}/jobs")[1]["items"] == []

            rejected_id = str(uuid.uuid4())
            assert create([[pilot.id], [held.id]], rejected_id, expected_digest=None)[0] == 202
            await pilot.heartbeat()
            rejected = await pilot.receive("ota.start")
            await pilot.report(rejected["id"], applied_version="wrong-version", active_slot="ota_1")
            assert http("GET", f"/rollouts/{rejected_id}")[1]["state"] == "blocked"
            assert http("POST", f"/rollouts/{rejected_id}/advance", {"wave": 2, "expires_at": expires}, str(uuid.uuid4()))[0] == 409
            assert http("POST", f"/rollouts/{rejected_id}/cancel", operation=str(uuid.uuid4()))[0] == 202

            wrong_image_id = str(uuid.uuid4())
            wrong_image_path = f"/rollouts/{wrong_image_id}"
            assert create([[pilot.id], [held.id]], wrong_image_id)[0] == 202
            await pilot.heartbeat()
            wrong_image_job = await pilot.receive("ota.start")
            wrong_digest = "0" * 64
            await pilot.report(wrong_image_job["id"], applied_version=version, active_slot="ota_1",
                               applied_sha256=wrong_digest)
            wrong_image = http("GET", wrong_image_path)[1]
            assert wrong_image["state"] == "blocked"
            member = wrong_image["waves"][0]["devices"][0]
            assert not member["confirmed"] and member["applied_sha256"] == wrong_digest
            assert member["state"] == "failed"
            _, failure = http("GET", f'/devices/{pilot.id}/jobs/{wrong_image_job["id"]}')
            assert failure["reason"] == "image_digest_mismatch"
            status, rejected = http("POST", wrong_image_path + "/advance",
                                    {"wave": 2, "expires_at": expires}, str(uuid.uuid4()))
            assert status == 409 and rejected["code"] == "rollout_not_ready"
            assert http("POST", wrong_image_path + "/cancel", operation=str(uuid.uuid4()))[0] == 202

            rollout_id = str(uuid.uuid4())
            path = f"/rollouts/{rollout_id}"
            waves = [[pilot.id], [pending.id, busy.id], [held.id]]
            status, view = create(waves, rollout_id)
            assert status == 202 and view["state"] == "running"
            assert view["waves"][1]["devices"][0]["job_id"] is None
            assert create(waves, rollout_id) == (202, view)
            assert http("GET", path, token=other)[0] == 404
            assert http("GET", "/rollouts", token=other)[1]["items"] == []
            operation = str(uuid.uuid4())
            second_wave = {"wave": 2, "expires_at": expires}
            assert http("POST", path + "/advance", second_wave, operation)[1]["code"] == "rollout_not_ready"
            await pilot.heartbeat()
            planned = await pilot.receive("ota.start")
            assert planned["id"] == view["waves"][0]["devices"][0]["job_id"]
            await pilot.report(planned["id"], applied_version=version, active_slot="ota_1", applied_sha256=digest)
            ready = http("GET", path)[1]
            assert ready["state"] == "awaiting_approval"
            assert ready["waves"][0]["devices"][0]["applied_sha256"] == digest
            await held.heartbeat()
            await held.idle()
            assert http("GET", "/rollouts?limit=1")[1]["items"][0]["rollout_id"] == rollout_id

        server.terminate()
        server.wait(timeout=4)
        replacement = sign(image.read_bytes(), version, release_key)
        assert replacement != signed_manifest
        manifest.write_bytes(replacement)
        server, url, wss = await start()
        assert http("GET", path)[1]["state"] == "awaiting_approval"
        assert http("POST", path + "/advance", second_wave, operation)[1]["code"] == "rollout_release_changed"

        server.terminate()
        server.wait(timeout=4)
        manifest.write_bytes(signed_manifest)
        server, url, wss = await start()
        assert http("GET", path)[1]["state"] == "awaiting_approval"

        async with AsyncExitStack() as devices:
            for gateway in (pending, busy, held):
                await gateway.open(devices, wss)
            solo = {"release_id": release_id, "expires_at": expires}
            assert http("POST", f"/devices/{busy.id}/updates", solo, str(uuid.uuid4()))[0] == 202
            assert http("POST", path + "/advance", second_wave, operation)[1]["code"] == "update_in_progress"
            assert http("GET", f"/devices/{pending.id}/jobs")[1]["items"] == []
            await busy.heartbeat()
            standalone = await busy.receive("ota.start")
            await busy.report(standalone["id"], state="failed", reason="fixture")
            status, advanced = http("POST", path + "/advance", second_wave, operation)
            assert status == 202 and advanced["active_wave"] == 2
            assert http("POST", path + "/advance", second_wave, operation) == (202, advanced)
            assert http("POST", path + "/advance", second_wave | {"wave": 3}, operation)[1]["code"] == "idempotency_conflict"
            await pending.heartbeat()
            inflight = await pending.receive("ota.start")

            cancel = str(uuid.uuid4())
            status, stopped = http("POST", path + "/cancel", operation=cancel)
            assert status == 202 and stopped["state"] == "cancelled"
            assert [audit["action"] for audit in stopped["audit"]] == ["create", "advance", "cancel"]
            assert all(audit["actor"] == "tech" for audit in stopped["audit"])
            assert [member["state"] for member in stopped["waves"][1]["devices"]] == ["applying", "cancelled"]
            assert stopped["waves"][2]["devices"][0]["job_id"] is None
            assert http("POST", path + "/cancel", operation=cancel) == (202, stopped)
            await busy.heartbeat()
            await busy.idle()
            await pending.ws.close()
            await pending.open(devices, wss)
            await pending.heartbeat()
            await pending.idle()
            await pending.report(inflight["id"], applied_version=version, active_slot="ota_1")
            assert http("GET", path)[1]["state"] == "cancelled"

            completed_id = str(uuid.uuid4())
            completed_path = f"/rollouts/{completed_id}"
            assert create([[pending.id], [held.id]], completed_id)[0] == 202
            await pending.heartbeat()
            completed_pilot = await pending.receive("ota.start")
            await pending.report(completed_pilot["id"], applied_version=version, active_slot="ota_0")
            assert http("POST", completed_path + "/advance", second_wave, str(uuid.uuid4()))[0] == 202
            await held.heartbeat()
            completed_final = await held.receive("ota.start")
            await held.report(completed_final["id"], applied_version=version, active_slot="ota_1")
            assert http("GET", completed_path)[1]["state"] == "completed"

            failed_wave_id = str(uuid.uuid4())
            failed_wave_path = f"/rollouts/{failed_wave_id}"
            assert create([[busy.id, held.id, pilot.id], [pending.id]], failed_wave_id)[0] == 202
            await pilot.open(devices, wss)
            await pilot.heartbeat()
            already_sent = await pilot.receive("ota.start")
            await busy.heartbeat()
            failing_job = await busy.receive("ota.start")
            await busy.report(failing_job["id"], state="rolled_back", reason="previous_slot")
            _, stopped_wave = http("GET", failed_wave_path)
            assert stopped_wave["state"] == "blocked" and stopped_wave["active_wave"] == 1
            waiting = next(member for member in stopped_wave["waves"][0]["devices"]
                           if member["device_id"] == held.id)
            assert waiting["state"] == "queued" and waiting["job_id"]
            assert stopped_wave["waves"][1]["devices"][0]["job_id"] is None

            # The standby reads the failure from the shared database.
            standby_options = tmp / "standby.json"
            standby_options.write_text(json.dumps(json.loads(options.read_text()) | {"relay_node": "standby"}))
            standby, _, standby_wss = await start(standby_options)
            try:
                await held.ws.close()
                await held.open(devices, standby_wss)
                await held.heartbeat()
                await held.idle()
                assert http("GET", f'/devices/{held.id}/jobs/{waiting["job_id"]}')[1]["state"] == "queued"

                diagnostic_id = str(uuid.uuid4())
                diagnostic = {"kind": "diagnostics.collect", "expires_at": expires}
                assert http("POST", f"/devices/{held.id}/commands", diagnostic, diagnostic_id)[0] == 202
                await held.heartbeat()
                diag = await held.receive("diagnostics.collect")
                assert diag["id"] == diagnostic_id
            finally:
                standby.terminate()
                standby.wait(timeout=4)

            await pilot.report(already_sent["id"], applied_version=version, active_slot="ota_1", applied_sha256=digest)
            finished_job = http("GET", f'/devices/{pilot.id}/jobs/{already_sent["id"]}')[1]
            assert finished_job["state"] == "succeeded" and finished_job["applied_sha256"] == digest
            assert http("POST", failed_wave_path + "/advance", second_wave,
                        str(uuid.uuid4()))[1]["code"] == "rollout_not_ready"
            status, cancelled_wave = http("POST", failed_wave_path + "/cancel", operation=str(uuid.uuid4()))
            assert status == 202 and cancelled_wave["state"] == "cancelled"
            assert http("GET", f'/devices/{held.id}/jobs/{waiting["job_id"]}')[1]["state"] == "cancelled"

            transferred_id = str(uuid.uuid4())
            status, transferred = create([[pending.id], [held.id]], transferred_id)
            assert status == 202
            transferred_job = transferred["waves"][0]["devices"][0]["job_id"]

        server.terminate()
        server.wait(timeout=4)
        for row in rows:
            if row["device_id"] == pending.id:
                row["organization"] = "other"
        registry.write_text(json.dumps(rows))
        server, url, wss = await start()
        assert http("GET", f"/rollouts/{transferred_id}")[0] == 404
        assert http("GET", f"/devices/{pending.id}/jobs/{transferred_job}", token=other)[0] == 404
        assert http("GET", f"/devices/{pending.id}/jobs", token=other)[1]["items"] == []
        async with AsyncExitStack() as devices:
            await pending.open(devices, wss)
            await pending.heartbeat()
            await pending.idle()
    finally:
        server.terminate()
        server.wait(timeout=4)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        asyncio.run(exercise(Path(directory), sys.argv[1]))
    print("Fleet rollout pilot gating, idempotency, tenant separation, restart, pinned release, atomic advance and cancellation passed")
