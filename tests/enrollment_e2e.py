"""Enroll an unpinned gateway on localhost and authenticate with the returned certificate."""

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import hashlib
from ipaddress import ip_address
import json
import os
from pathlib import Path
import signal
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import uuid

from fleet_e2e import jwt
from bench_identity import PEM, issue, key_bytes
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier
from websockets.asyncio.client import connect
from websockets.exceptions import InvalidHandshake


def name(common):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])


def csr(private_key, common):
    return (x509.CertificateSigningRequestBuilder().subject_name(name(common))
            .sign(private_key, hashes.SHA256()).public_bytes(PEM).decode())


def client_certificate(ca, private_key, device_id, padding=0):
    time = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(name("G1-ENROLL")).issuer_name(ca[1].subject)
            .public_key(private_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(time - timedelta(minutes=1)).not_valid_after(time + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(f"urn:uuid:{device_id}")]), False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), False))
    if padding:
        builder = builder.add_extension(x509.UnrecognizedExtension(ObjectIdentifier("1.2.3.4"), b"x" * padding), False)
    return builder.sign(ca[0], hashes.SHA256()).public_bytes(PEM).decode()


def intermediate_ca(root):
    key = ec.generate_private_key(ec.SECP256R1())
    time = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name("Enrollment issuing CA"))
                   .issuer_name(root[1].subject).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(time - timedelta(minutes=1))
                   .not_valid_after(time + timedelta(days=2))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                   .sign(root[0], hashes.SHA256()))
    return key, certificate


async def exercise(tmp, binary):
    ca = issue("Enrollment test CA")
    relay_key, relay = issue("relay", ca, ExtendedKeyUsageOID.SERVER_AUTH,
                             [x509.IPAddress(ip_address("127.0.0.1"))])
    (tmp / "ca.pem").write_bytes(ca[1].public_bytes(PEM))
    (tmp / "relay.pem").write_bytes(relay.public_bytes(PEM))
    (tmp / "relay.key").write_bytes(key_bytes(relay_key))
    device = str(uuid.uuid4())
    registry = tmp / "registry.json"
    registry.write_text(json.dumps([{"device_id": device, "serial": "G1-ENROLL", "client_certificate_sha256": []}]))

    issuer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = tmp / "operator.pem"
    public.write_bytes(issuer.public_key().public_bytes(PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    image, manifest = tmp / "fixture-app.bin", tmp / "fixture.jws"
    image.write_bytes(b"stand-in for an OTA image")
    manifest.write_text("stand-in for a manifest")
    options = tmp / "fleet.json"
    settings = {"database": str(tmp / "fleet.db"), "listen": "127.0.0.1:0", "issuer": "bench", "audience": "fleet",
                "issuer_public_pem": str(public), "enrollment_enabled": True,
                "certificate_renew_listen": "127.0.0.1:0",
                "releases": {"fixture": {"image": str(image), "manifest": str(manifest)}}}
    options.write_text(json.dumps(settings))

    async def read_log(server):
        return await asyncio.wait_for(asyncio.to_thread(server.stderr.readline), 5)

    async def expect_log(server, prefix):
        while line := await read_log(server):
            if line.startswith(prefix):
                return line.split()
        raise AssertionError(f"missing relay output: {prefix}")

    async def start(config_file=options, *, has_renewal=True):
        server = subprocess.Popen([binary, "127.0.0.1:0", tmp / "relay.pem", tmp / "relay.key", tmp / "ca.pem", registry],
                                  stderr=subprocess.PIPE, text=True,
                                  env=os.environ | {"OGNIVO_FLEET_CONFIG": str(config_file), "OGNIVO_REQUIRE_CERT_PINS": "1"})
        try:
            fleet = await expect_log(server, "fleet ")
            rotation = await expect_log(server, "certificate renewal ") if has_renewal else None
            relay = await expect_log(server, "listening ")
            return server, f"https://{fleet[1]}", f"wss://{relay[1]}/device/v1/connect", f"https://{rotation[2]}" if rotation else None
        except BaseException:
            server.terminate()
            server.wait(timeout=5)
            raise

    context = ssl.create_default_context(cafile=str(tmp / "ca.pem"))
    operator = jwt(issuer, "bench", "gateway.enroll")
    reader = jwt(issuer, "bench", "gateway.read gateway.configure")
    work_token = jwt(issuer, "bench", "gateway.diagnose gateway.serial.exchange gateway.update")
    other = jwt(issuer, "other", "gateway.enroll")

    def http(method, path, body=None, token=operator, *, origin=None, tls=None, extra=None):
        headers = {"Content-Type": "application/json", **(extra or {})}
        if token:
            headers["Authorization"] = "Bearer " + token
        request = urllib.request.Request((origin or url) + path, method=method, headers=headers,
                                         data=json.dumps(body).encode() if body is not None else None)
        try:
            response = urllib.request.urlopen(request, context=tls or context, timeout=3)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            raw = response.read()
            if response.status in (200, 201, 202) and any(
                marker in path for marker in ("/enroll", "/certificate", "/jobs/")
            ):
                assert "no-store" in response.headers["Cache-Control"]
            return response.status, json.loads(raw) if raw else None

    path = f"/api/v1/devices/{device}/enrollments"
    expire = {"expires_at": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()}
    private = ec.generate_private_key(ec.SECP256R1())
    changed = ec.generate_private_key(ec.SECP256R1())
    request = csr(private, "first")

    async def hello(peer, credential_mode=None, *, first_heartbeat=True):
        await peer.send(json.dumps({"v": 1, "type": "hello", "id": str(uuid.uuid4()),
            "body": {"device_id": device, "serial": "G1-ENROLL", "model": "ognivo-puls-g1",
                     "boot_id": str(uuid.uuid4()), "fw_version": "0.1.13", "hw_revision": "bench-1",
                     "supported_versions": [1], "ports": ["rs232", "rs485"], "capabilities": [], "config_revision": 0}}))
        welcome = json.loads(await asyncio.wait_for(peer.recv(), 3))
        assert welcome["type"] == "welcome"
        if first_heartbeat:
            await heartbeat(peer, welcome["session_id"], credential_mode)
        return welcome["session_id"]

    async def heartbeat(peer, generation, credential_mode=None):
        message_id = str(uuid.uuid4())
        body = {} if credential_mode is None else {"credential_mode": credential_mode}
        await peer.send(json.dumps({"v": 1, "type": "heartbeat", "id": message_id,
                                    "session_id": generation, "body": body}))
        ack = json.loads(await asyncio.wait_for(peer.recv(), 3))
        assert ack["type"] == "status" and ack["reply_to"] == message_id

    def renewal(method, suffix="", payload=None, tls=None):
        return http(method, "/device/v1/certificate/renew" + suffix, payload, None, origin=renew, tls=tls)

    server, url, wss, renew = await start()
    try:
        assert http("POST", path, expire, reader)[0] == 403
        assert http("POST", path, expire, other)[0] == 404
        assert http("POST", path, {"expires_at": "2020-01-01T00:00:00Z"})[0] == 422
        status, claim = http("POST", path, expire)
        assert status == 201 and len(claim["claim_token"]) == 43
        assert http("POST", path, expire)[1]["code"] == "enrollment_in_progress"
        claim_path = f"{path}/{claim['enrollment_id']}"
        post = {"device_id": device, "claim_token": claim["claim_token"], "csr_pem": request}

        with sqlite3.connect(tmp / "fleet.db") as db:
            token_digest, = db.execute("SELECT token_digest FROM enrollment_claims").fetchone()
            assert token_digest == hashlib.sha256(base64.urlsafe_b64decode(claim["claim_token"] + "=")).digest()
        assert claim["claim_token"].encode() not in (tmp / "fleet.db-wal").read_bytes()
        assert http("GET", path)[1]["items"][0]["state"] == "unclaimed"
        assert "claim_token" not in http("GET", claim_path)[1]
        assert http("POST", "/device/v1/enroll", post | {"device_id": str(uuid.uuid4())}, None)[0] == 403
        assert http("POST", "/device/v1/enroll", post | {"csr_pem": "invalid"}, None)[0] == 422
        invalid_csr = bytearray(x509.load_pem_x509_csr(request.encode()).public_bytes(serialization.Encoding.DER))
        invalid_csr[-1] ^= 1
        invalid_pem = "-----BEGIN CERTIFICATE REQUEST-----\n" + base64.encodebytes(invalid_csr).decode() + "-----END CERTIFICATE REQUEST-----\n"
        assert http("POST", "/device/v1/enroll", post | {"csr_pem": invalid_pem}, None)[0] == 422
        pending = (202, {"enrollment_id": claim["enrollment_id"], "state": "pending"})
        assert http("POST", "/device/v1/enroll", post, None) == pending
        assert http("POST", "/device/v1/enroll", post | {"csr_pem": csr(private, "same key")}, None) == pending
        assert http("POST", "/device/v1/enroll", post | {"csr_pem": csr(changed, "other key")}, None)[1]["code"] == "enrollment_key_conflict"
        assert http("GET", claim_path)[1]["csr_pem"] == request

        server.terminate()
        server.wait(timeout=5)
        server, url, wss, renew = await start()
        assert http("POST", "/device/v1/enroll", post, None) == pending
        issuing_ca = intermediate_ca(ca)
        certificate = client_certificate(issuing_ca, private, device)
        bundle = {"client_certificate_pem": certificate, "issuer_chain_pem": issuing_ca[1].public_bytes(PEM).decode()}
        issue_path = claim_path + "/certificate"
        mismatch = bundle | {"client_certificate_pem": client_certificate(issuing_ca, changed, device)}
        assert http("PUT", issue_path, mismatch)[1]["code"] == "enrollment_certificate_key_mismatch"
        bad_identity = bundle | {"client_certificate_pem": client_certificate(issuing_ca, private, uuid.uuid4())}
        assert http("PUT", issue_path, bad_identity)[0] == 422
        bad_issuer = bundle | {"client_certificate_pem": client_certificate(issue("Untrusted test CA"), private, device)}
        assert http("PUT", issue_path, bad_issuer)[0] == 422
        oversized = bundle | {"client_certificate_pem": client_certificate(issuing_ca, private, device, padding=4900)}
        assert http("PUT", issue_path, oversized)[1]["code"] == "enrollment_bundle_too_large"
        assert http("PUT", issue_path, bundle | {"issuer_chain_pem": key_bytes(private).decode()})[0] == 422
        assert http("PUT", issue_path, bundle | {"issuer_chain_pem": certificate})[0] == 422
        assert http("PUT", issue_path, bundle)[1]["code"] == "enrollment_certificate_not_pinned"

        certfile, keyfile = tmp / "client.pem", tmp / "client.key"
        certfile.write_text(certificate)
        keyfile.write_bytes(key_bytes(private))
        tool = Path(__file__).resolve().parents[1] / "tools" / "relay_credentials.py"
        subprocess.run([sys.executable, tool, registry, device, "allow", certfile], check=True, stdout=subprocess.DEVNULL)
        server.send_signal(signal.SIGHUP)
        assert (await read_log(server)).startswith("device credentials reloaded")
        issued = http("PUT", issue_path, bundle)
        assert issued[0] == 200 and issued[1]["issued_by"] == "tech" and issued[1]["state"] == "issued"
        assert http("PUT", issue_path, bundle) == issued
        assert http("POST", "/device/v1/enroll", post, None) == (200, bundle)

        server.terminate()
        server.wait(timeout=5)
        server, url, wss, renew = await start()
        assert http("POST", "/device/v1/enroll", post, None) == (200, bundle)
        client = ssl.create_default_context(cafile=str(tmp / "ca.pem"))
        chainfile = tmp / "client-chain.pem"
        chainfile.write_text(certificate + bundle["issuer_chain_pem"])
        client.load_cert_chain(chainfile, keyfile)
        rotation_path = f"/api/v1/devices/{device}/certificate-rotations"
        assert http("POST", rotation_path, expire)[1]["code"] == "rotation_session_required"
        assert renewal("GET", tls=client) == (204, None)
        try:
            renewal("GET")
        except (OSError, urllib.error.URLError):
            pass
        else:
            raise AssertionError("renewal HTTPS accepted a client without a certificate")
        async with connect(wss, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None, open_timeout=3) as peer:
            await hello(peer)
            assert http("POST", rotation_path, expire, reader)[0] == 403
            assert http("POST", rotation_path, expire, other)[0] == 404
            assert http("POST", rotation_path, {"expires_at": "2020-01-01T00:00:00Z"})[0] == 422
            abandoned = http("POST", rotation_path, expire)[1]["rotation_id"]
            assert http("DELETE", f"{rotation_path}/{abandoned}")[0] == 204
            assert renewal("GET", tls=client) == (204, None)
            code, rotation = http("POST", rotation_path, expire)
            assert code == 201 and rotation["state"] == "awaiting_csr"
            assert http("POST", rotation_path, expire)[1]["code"] == "rotation_in_progress"
            rotation_id = rotation["rotation_id"]
            rotation_item = f"{rotation_path}/{rotation_id}"
            confirm = f"/{rotation_id}/confirm"
            assert renewal("GET", tls=client)[1]["rotation_id"] == rotation_id
            assert renewal("POST", payload={"rotation_id": abandoned, "csr_pem": request},
                           tls=client)[1]["code"] == "rotation_inactive"
            assert renewal("POST", payload={"rotation_id": rotation_id, "csr_pem": request},
                           tls=client)[1]["code"] == "rotation_new_key_required"
            new_csr = csr(changed, "rotation")
            rotate = {"rotation_id": rotation_id, "csr_pem": new_csr}
            assert renewal("POST", payload=rotate, tls=client)[0] == 202
            assert renewal("POST", payload=rotate | {"csr_pem": csr(changed, "retry")}, tls=client)[0] == 202
            other_key = ec.generate_private_key(ec.SECP256R1())
            assert renewal("POST", payload=rotate | {"csr_pem": csr(other_key, "changed")},
                           tls=client)[1]["code"] == "rotation_key_conflict"
            assert http("GET", rotation_item)[1]["csr_pem"] == new_csr

            next_cert = client_certificate(issuing_ca, changed, device)
            next_bundle = bundle | {"client_certificate_pem": next_cert}
            publish = f"{rotation_item}/certificate"
            assert http("PUT", publish, next_bundle)[1]["code"] == "rotation_overlap_required"
            next_client = ssl.create_default_context(cafile=str(tmp / "ca.pem"))
            next_leaf, next_chain, next_key = tmp / "next.pem", tmp / "next-chain.pem", tmp / "next.key"
            next_leaf.write_text(next_cert)
            next_chain.write_text(next_cert + bundle["issuer_chain_pem"])
            next_key.write_bytes(key_bytes(changed))
            next_client.load_cert_chain(next_chain, next_key)
            assert renewal("GET", tls=next_client)[0] == 403
            subprocess.run([sys.executable, tool, registry, device, "allow", next_leaf], check=True, stdout=subprocess.DEVNULL)
            server.send_signal(signal.SIGHUP)
            await expect_log(server, "device credentials reloaded")
            status, published = http("PUT", publish, next_bundle)
            assert status == 200 and published["state"] == "ready"
            assert http("PUT", publish, next_bundle) == (200, published)
            code, new_response = renewal("POST", payload=rotate, tls=client)
            assert code == 200 and new_response["state"] == "ready"
            assert {key: new_response[key] for key in next_bundle} == next_bundle
            assert renewal("POST", confirm, tls=client)[0] == 403
            assert renewal("POST", confirm, tls=next_client)[1]["code"] == "rotation_session_required"

        server.terminate()
        server.wait(timeout=5)
        # Reopen the published rotation through the schema used before promotion tracking.
        with sqlite3.connect(tmp / "fleet.db") as db:
            db.execute("ALTER TABLE certificate_rotations DROP COLUMN promoted_at")
            db.execute("ALTER TABLE certificate_rotations DROP COLUMN confirmed_generation")
        server, url, wss, renew = await start()
        assert renewal("POST", payload=rotate, tls=client) == (200, new_response)
        device_path = f"/api/v1/devices/{device}"
        job_id = str(uuid.uuid4())
        status, job = http("POST", device_path + "/commands", expire | {"kind": "diagnostics.collect"},
                           work_token, extra={"Idempotency-Key": job_id})
        assert (status, job["job_id"], job["state"]) == (202, job_id, "queued")
        ota_id = str(uuid.uuid4())
        status, job = http("POST", device_path + "/updates", expire | {"release_id": "fixture"},
                           work_token, extra={"Idempotency-Key": ota_id})
        assert (status, job["job_id"], job["state"]) == (202, ota_id, "queued")

        def assert_no_operations():
            status, problem = http("POST", device_path + "/ports/rs232/exchange",
                                   {"data_b64": "AA=="}, work_token)
            assert (status, problem["code"]) == (503, "offline")
            for pending_id in (job_id, ota_id):
                assert http("GET", f"{device_path}/jobs/{pending_id}", token=reader)[1]["state"] == "queued"

        async with connect(wss, ssl=next_client, subprotocols=["meteor.gateway.v1"], proxy=None, open_timeout=3) as peer:
            generation = await hello(peer, first_heartbeat=False)
            assert_no_operations()
            # A pre-promotion fingerprint is restricted even without a mode field.
            await heartbeat(peer, generation)
            assert_no_operations()
            maintenance = http("GET", device_path, token=reader)[1]
            assert (maintenance["link"], maintenance["uplink"]) == ("maintenance", "none")
            assert "management_session_id" not in maintenance
            status, confirmed = renewal("POST", confirm, tls=next_client)
            assert status == 200 and confirmed["state"] == "confirmed"
            assert renewal("POST", confirm, tls=next_client) == (200, confirmed)
            await heartbeat(peer, generation, "trial")
            await heartbeat(peer, generation, "active")
            assert_no_operations()
            pending = http("GET", rotation_item)[1]
            assert pending["state"] == "confirmed" and pending["promoted_at"] is None
            assert http("DELETE", rotation_item)[0] == 409

        server.terminate()
        server.wait(timeout=5)
        server, url, wss, renew = await start()
        assert renewal("POST", confirm, tls=next_client) == (200, confirmed)
        async with connect(wss, ssl=next_client, subprotocols=["meteor.gateway.v1"], proxy=None, open_timeout=3) as peer:
            await hello(peer, "trial")
            assert_no_operations()
        async with connect(wss, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None, open_timeout=3) as peer:
            await hello(peer, "active")
            assert http("GET", rotation_item)[1]["promoted_at"] is None
            command = json.loads(await asyncio.wait_for(peer.recv(), 3))
            assert (command["type"], command["id"]) == ("diagnostics.collect", job_id)
            await heartbeat(peer, command["session_id"], "active")
            update = json.loads(await asyncio.wait_for(peer.recv(), 3))
            assert (update["type"], update["id"]) == ("ota.start", ota_id)
            assert uuid.UUID(update["body"]["download_token"])

        standby_options = tmp / "standby.json"
        standby_config = settings | {"relay_node": "standby", "enrollment_enabled": False}
        standby_config.pop("certificate_renew_listen")
        standby_options.write_text(json.dumps(standby_config))
        standby, _, standby_wss, _ = await start(standby_options, has_renewal=False)
        try:
            async with connect(standby_wss, ssl=next_client, subprotocols=["meteor.gateway.v1"],
                               proxy=None, open_timeout=3) as peer:
                generation = await hello(peer)
                assert http("GET", rotation_item)[1]["promoted_at"] is None
                await heartbeat(peer, generation, "active")
                promoted = http("GET", rotation_item)[1]["promoted_at"]
                assert promoted is not None
        finally:
            standby.terminate()
            standby.wait(timeout=5)

        async with connect(wss, ssl=next_client, subprotocols=["meteor.gateway.v1"], proxy=None, open_timeout=3) as peer:
            generation = await hello(peer, "active")
            await heartbeat(peer, generation, "active")
            assert http("GET", rotation_item)[1]["promoted_at"] == promoted
            subprocess.run([sys.executable, tool, registry, device, "revoke", "--certificate", certfile],
                           check=True, stdout=subprocess.DEVNULL)
            server.send_signal(signal.SIGHUP)
            await expect_log(server, "device credentials reloaded")
            assert renewal("GET", tls=client)[0] == 403
            await heartbeat(peer, generation)
            try:
                async with connect(wss, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None, open_timeout=3):
                    raise AssertionError("WSS admitted the revoked certificate")
            except InvalidHandshake:
                pass
            assert renewal("POST", confirm, tls=next_client) == (200, confirmed)
            assert http("GET", claim_path)[1]["state"] == "issued"
            assert http("POST", "/device/v1/enroll", post, None)[0] == 403
            assert http("DELETE", claim_path)[0] == 204
            assert http("POST", "/device/v1/enroll", post, None)[0] == 403
            assert http("GET", claim_path)[1]["state"] == "revoked"
        server.terminate()
        server.wait(timeout=5)
        server, url, wss, renew = await start()
        assert renewal("POST", confirm, tls=next_client) == (200, confirmed)
        assert http("GET", rotation_item)[1]["promoted_at"] == promoted
        server.terminate()
        server.wait(timeout=5)
        settings["enrollment_enabled"] = False
        settings.pop("certificate_renew_listen")
        options.write_text(json.dumps(settings))
        server, url, _, _ = await start(has_renewal=False)
        assert http("POST", "/device/v1/enroll", post, None)[0] == 404
        assert http("GET", path)[0] == 404
    finally:
        server.terminate()
        server.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        asyncio.run(exercise(Path(directory), sys.argv[1]))
    print("Fleet enrollment and rotation passed, including key binding, mTLS, WSS confirmation, restart recovery and revocation")
