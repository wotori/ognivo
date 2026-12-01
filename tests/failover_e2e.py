"""Exercise two distinct relay processes with one local Fleet database."""

import asyncio
from contextlib import ExitStack, asynccontextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import ssl
import subprocess
import sys
import tempfile
from urllib.error import HTTPError
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed

from fleet_e2e import build, jwt
from bench_vpn import private_address


def stop(process):
    if process.poll() is None:
        process.terminate()
        process.wait(timeout=5)


async def scenario(root, binary):
    board = root / "gateway"
    vpn_ip = os.environ.get("OGNIVO_TEST_VPN_IP")
    ip = private_address(vpn_ip) if vpn_ip else "127.0.0.1"
    device, serial = build(board, ip, 8443)
    if vpn_ip:
        registry_path = board / "registry.json"
        units = json.loads(registry_path.read_text())
        units[0]["vpn_sources"] = [ip]
        registry_path.write_text(json.dumps(units))
    signing = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer = root / "operator.pem"
    issuer.write_bytes(signing.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    # This test exercises transport rebinding. Image validation and signature
    # verification use the built device artifact in manifest_e2e.py.
    image = root / "image.bin"
    image.write_bytes(bytes(range(256)) * 128)
    manifest = root / "test.jws"
    manifest.write_text("host.fixture.manifest")
    database = root / "fleet.db"
    settings = {
        "database": str(database), "listen": f"{ip}:0", "issuer": "bench",
        "audience": "fleet", "issuer_public_pem": str(issuer),
        "certificate_renew_listen": f"{ip}:0",
        "releases": {"fixture": {"image": str(image), "manifest": str(manifest)}},
    }
    token = jwt(signing, "bench", "gateway.read gateway.configure gateway.update gateway.diagnose gateway.enroll")
    client = ssl.create_default_context(cafile=str(board / "ca.pem"))
    client.load_cert_chain(board / "device.pem", board / "device.key")
    tls = ssl.create_default_context(cafile=str(board / "ca.pem"))
    opener = build_opener(ProxyHandler({}), HTTPSHandler(context=tls))
    expiry = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
    boot = str(uuid4())
    measurement = {
        "record_id": str(uuid4()), "boot_id": boot, "profile_id": "sht30", "unit_id": 1,
        "monotonic_ms": 410, "utc_epoch": None, "quality": "good",
        "temperature_c": 21.9, "humidity_percent": 53,
    }
    config = {
        "schema_version": 1, "network": {"ethernet": {"mode": "dhcp"}},
        "relay": {"policy": "vpn_required" if vpn_ip else "mtls",
                  "endpoints": [f"wss://{ip}/device/v1/connect"]},
        "ports": {port: {"mode": "raw" if port == "rs232" else "modbus_gateway", "baud_rate": 9600,
                         "data_bits": 8, "parity": "none", "stop_bits": 1} for port in ("rs232", "rs485")},
    }
    connections = [
        {"enabled": True, "port": "rs485", "protocol": "modbus_tcp",
         "transport": {"mode": "client", "addresses": [
             {"host": f"primary-{index}.test", "port": 4201},
             {"host": f"reserve-{index}.test", "port": 4202},
         ]}}
        for index in range(1, 9)
    ]
    connections[0] |= {
        "port": "rs232", "protocol": "raw",
        "frame": {"idle_ms": 150, "max_bytes": 256, "max_wait_ms": 1500, "delimiter_hex": "0d0a"},
        "identification_hex": "01a2",
        "identification_ack": {"expected_hex": "a0b1c2", "timeout_ms": 800},
        "serial": {
            "rx": {"baud_rate": 9600, "data_bits": 8, "parity": "none", "stop_bits": 1},
            "tx": {"baud_rate": 19200, "data_bits": 7, "parity": "even", "stop_bits": 2},
        },
    }
    connections[0]["transport"]["network"] = "ethernet_then_lte"
    connections[-1] |= {"port": "rs232", "protocol": "raw_monitor", "identification_hex": "01a2"}
    config["connections"] = [connections[0]]
    candidate = config | {"sht30_interval_seconds": 42, "connections": connections}
    status = {"device_id": device, "serial": serial, "hw_revision": "bench-1", "fw_version": "0.1.13",
              "link": "online", "time_quality": "trusted", "uplink": "ethernet",
              "tcp_connections": ["online"], "tcp_client_address_positions": [2], "tcp_client_uplinks": ["lte"],
              "ports": {
                  port: {"state": "idle", "rx_bytes": 0, "tx_bytes": 0, "timeouts": 0}
                  for port in ("rs232", "rs485")
              }}
    operator = f"/api/v1/devices/{device}"
    claims = {"Authorization": f"Bearer {token}"}

    def http(node, method, path, body=None, headers=None):
        request = Request(node[1] + path, method=method, headers=(claims | (headers or {})) | {
            "Content-Type": "application/json",
        }, data=None if body is None else json.dumps(body).encode())
        try:
            response = opener.open(request, timeout=4)
        except HTTPError as error:
            response = error
        with response:
            raw = response.read()
            return response.status, json.loads(raw) if raw and "json" in response.headers.get("Content-Type", "") else raw

    def job(node, key):
        code, payload = http(node, "GET", f"{operator}/jobs/{key}")
        assert code == 200, payload
        return payload

    def image_fetch(node, job):
        return http(node, "GET", "/device/v1/releases/fixture/image", headers={
            "Authorization": f"Bearer {job['body']['download_token']}",
        })

    def packet(kind, body, session=None, reply=None):
        result = {"v": 1, "type": kind, "id": str(uuid4()), "body": body}
        if session:
            result["session_id"] = session
        if reply:
            result["reply_to"] = reply
        return result

    async def receive(ws):
        return json.loads(await asyncio.wait_for(ws.recv(), 4))

    async def heartbeat(ws, session, body):
        message = packet("heartbeat", body, session)
        await ws.send(json.dumps(message))
        ack = await receive(ws)
        assert ack["type"] == "status" and ack["reply_to"] == message["id"]

    def stored_measurements():
        with sqlite3.connect(database, timeout=1) as db:
            rows = db.execute("SELECT payload FROM measurements WHERE device=? ORDER BY record", (device,))
            return [json.loads(payload) for (payload,) in rows]

    async def expect_stored_sample():
        while not stored_measurements():
            await asyncio.sleep(0.025)
        assert stored_measurements() == [measurement]

    @asynccontextmanager
    async def connect_device(node, capabilities):
        async with connect(node[2], ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None, open_timeout=4) as ws:
            hello = packet("hello", {
                "device_id": device, "serial": serial, "model": "ognivo-puls-g1",
                "hw_revision": "bench-1", "fw_version": "0.1.13", "config_revision": 0,
                "boot_id": boot, "ports": ["rs232", "rs485"], "supported_versions": [1],
                "capabilities": [*capabilities, "router_vpn"] if vpn_ip else capabilities,
            })
            await ws.send(json.dumps(hello))
            welcome = await receive(ws)
            assert welcome["type"] == "welcome" and welcome["reply_to"] == hello["id"]
            assert welcome["body"].get("router_vpn", False) == bool(vpn_ip)
            yield ws, welcome["session_id"]

    class Journal:
        """The simulated gateway returns its recorded outcome for a replayed ID."""
        def __init__(self):
            self.results = {}
            self.executions = {}

        def apply(self, message, result):
            key = message["id"]
            stable = dict(message["body"])
            if stable.get("download_session_bound"):
                stable.pop("download_token", None)
                stable.pop("https_port", None)
            if key in self.results:
                previous, recorded = self.results[key]
                assert previous == stable
                return recorded
            self.executions[key] = self.executions.get(key, 0) + 1
            self.results[key] = (stable, result)
            return result

    journal = Journal()
    modern = ["durable_jobs", "ota_download_rebind"]

    async def start(name, stack, **overrides):
        path = root / f"{name}.json"
        path.write_text(json.dumps(settings | overrides | {"relay_node": name}))
        proc = subprocess.Popen(
            [binary, f"{ip}:0", board / "relay.pem", board / "relay.key", board / "ca.pem", board / "registry.json"],
            env=os.environ | {"OGNIVO_FLEET_CONFIG": str(path), "OGNIVO_VPN_INGRESS": str(int(bool(vpn_ip)))},
            stderr=subprocess.PIPE, text=True,
        )
        stack.callback(stop, proc)
        fleet = (await asyncio.wait_for(asyncio.to_thread(proc.stderr.readline), 5)).strip().split()
        renewal = (await asyncio.wait_for(asyncio.to_thread(proc.stderr.readline), 5)).strip().split()
        wss = (await asyncio.wait_for(asyncio.to_thread(proc.stderr.readline), 5)).strip().split()
        assert fleet[:1] == ["fleet"] and renewal[:2] == ["certificate", "renewal"] and wss[:1] == ["listening"]
        return proc, f"https://{fleet[1]}", f"wss://{wss[1]}/device/v1/connect"

    initial = {"status": status, "config": {"active_revision": 0, "active_config": config}}
    with ExitStack() as stack:
        primary = await start("primary", stack)
        config_id, ota_id = str(uuid4()), str(uuid4())
        async with connect_device(primary, modern) as (old_ws, old_sid):
            await heartbeat(old_ws, old_sid, initial)
            backup = await start("backup", stack)
            reported_status = http(backup, "GET", operator)[1]
            assert reported_status["link"] == "online"
            assert reported_status["uplink"] == "ethernet"
            assert reported_status["management_session_id"] == old_sid
            # An mTLS and WebSocket probe closes before sending hello, leaving the owner in place.
            async with connect(backup[2], ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None,
                               open_timeout=4) as probe:
                assert probe.subprotocol == "meteor.gateway.v1"
                assert http(backup, "GET", operator)[1]["management_session_id"] == old_sid
            await heartbeat(old_ws, old_sid, initial)
            assert reported_status["tcp_connections"] == ["online"]
            assert reported_status["tcp_client_address_positions"] == [2]
            assert reported_status["tcp_client_uplinks"] == ["lte"]
            assert http(backup, "GET", f"{operator}/config")[1]["desired_revision"] == 0
            rotation_path = f"{operator}/certificate-rotations"
            code, rotation = http(backup, "POST", rotation_path, {"expires_at": expiry})
            assert code == 201 and rotation["state"] == "awaiting_csr"
            assert http(primary, "DELETE", f"{rotation_path}/{rotation['rotation_id']}")[0] == 204
            config_request = {"base_revision": 0, "config": candidate, "expires_at": expiry}
            if vpn_ip:
                for changes, reason in [
                    ({"policy": "mtls"}, "unsupported_policy"),
                    ({"endpoints": [f"wss://{ip}/device/v1/connect", "wss://public.example/device/v1/connect"]}, "invalid_config"),
                ]:
                    incompatible = config_request | {
                        "config": candidate | {"relay": candidate["relay"] | changes},
                    }
                    code, error = http(primary, "PUT", f"{operator}/config", incompatible,
                                       {"Idempotency-Key": str(uuid4()), "If-Match": '"0"'})
                    assert (code, error["code"]) == (422, reason)
            oversized_profiles = [
                profile | {"transport": {"mode": "client", "addresses": [
                    {"host": f"meter-{index}-{replica}." + "standby-subnet." * 8 + "factory.test", "port": 4201}
                    for replica in range(8)
                ]}}
                for index, profile in enumerate(connections)
            ]
            oversized = config_request | {"config": candidate | {"connections": oversized_profiles}}
            code, error = http(primary, "PUT", f"{operator}/config", oversized,
                               {"Idempotency-Key": str(uuid4()), "If-Match": '"0"'})
            assert code == 413 and error["code"] == "config_too_large"
            submissions = await asyncio.gather(*[
                asyncio.to_thread(http, node, "PUT", f"{operator}/config", config_request,
                                  {"Idempotency-Key": config_id, "If-Match": '"0"'})
                for node in (primary, backup)
            ])
            assert all(code == 202 and value["job_id"] == config_id for code, value in submissions)
            await heartbeat(old_ws, old_sid, initial)
            original = await receive(old_ws)
            assert original["id"] == config_id and original["type"] == "config.apply"
            assert original["body"]["config"]["connections"] == connections
            applied = journal.apply(original, {"job_id": config_id, "state": "awaiting_confirmation",
                                               "kind": "config", "config_revision": 1})
            # Keep the old process running; the new connection takes over ownership
            # and must repeat the same job even when the old socket is still open.
            async with connect_device(backup, modern) as (new_ws, new_sid):
                assert new_sid != old_sid
                pending = http(primary, "GET", operator)[1]
                assert (pending["link"], pending["uplink"]) == ("connecting", "none")
                assert "management_session_id" not in pending
                reserve = initial | {"status": status | {"uplink": "lte"}}
                try:
                    await old_ws.send(json.dumps(packet("job.result", applied | {"state": "failed"}, old_sid, config_id)))
                except ConnectionClosed:
                    pass
                await heartbeat(new_ws, new_sid, reserve)
                replay = await receive(new_ws)
                assert replay["session_id"] == new_sid and replay["body"] == original["body"]
                assert journal.apply(replay, applied) == applied
                await new_ws.send(json.dumps(packet("job.result", applied, new_sid, config_id)))
                await asyncio.wait_for(old_ws.wait_closed(), 4)
                await heartbeat(new_ws, new_sid, reserve)
                assert job(primary, config_id)["state"] == "awaiting_confirmation"
                reported_status = http(primary, "GET", operator)[1]
                assert reported_status["link"] == "online"
                assert reported_status["uplink"] == "lte"
                assert reported_status["management_session_id"] == new_sid
                assert reported_status["tcp_client_address_positions"] == [2]
                assert journal.executions[config_id] == 1
                # The previous process can restart while the backup's session remains live.
                stop(primary[0])
                primary = await start("primary", stack)
                assert http(primary, "GET", operator)[1]["link"] == "online"
                assert job(primary, config_id)["state"] == "awaiting_confirmation"
                code, queued = http(primary, "POST", f"{operator}/updates",
                                    {"release_id": "fixture", "expires_at": expiry}, {"Idempotency-Key": ota_id})
                assert code == 202 and queued["job_id"] == ota_id
                await heartbeat(new_ws, new_sid, reserve)
                update = await receive(new_ws)
                assert update["id"] == ota_id and update["type"] == "ota.start"
                assert image_fetch(backup, update) == (200, image.read_bytes())
                assert image_fetch(primary, update)[0] == 403
                # Let the relay commit telemetry without the gateway handling its ACK.
                unacknowledged = packet("telemetry.batch", {"records": [measurement]}, new_sid)
                await new_ws.send(json.dumps(unacknowledged))
                await asyncio.wait_for(expect_stored_sample(), 4)
                # Simulate a relay crash after the OTA action and before its result.
                completed = journal.apply(update, {"job_id": ota_id, "kind": "firmware_update", "state": "succeeded"})
                backup[0].kill()
                backup[0].wait(timeout=5)
                await asyncio.wait_for(new_ws.wait_closed(), 4)

        changed_image = root / "changed-image.bin"
        changed_image.write_bytes(image.read_bytes()[::-1])
        changed_manifest = root / "changed.jws"
        changed_manifest.write_text("host.changed.manifest")
        for name, catalogue_image, catalogue_manifest in (
            ("changed-image", changed_image, manifest),
            ("changed-manifest", image, changed_manifest),
        ):
            changed = await start(name, stack, releases={
                "fixture": {"image": str(catalogue_image), "manifest": str(catalogue_manifest)},
            })
            async with connect_device(changed, modern) as (ws, sid):
                await heartbeat(ws, sid, initial)
                unsuitable = await receive(ws)
                assert unsuitable["id"] == ota_id
                code, problem = image_fetch(changed, unsuitable)
                assert (code, problem["code"]) == (409, "release_artifact_changed")

        async with connect_device(primary, modern) as (ws, sid):
            await heartbeat(ws, sid, initial)
            restored = http(primary, "GET", operator)[1]
            assert restored["uplink"] == "ethernet"
            assert restored["management_session_id"] == sid and sid not in (old_sid, new_sid)
            replay = await receive(ws)
            assert replay["id"] == ota_id and replay["session_id"] == sid
            assert replay["body"]["download_token"] != update["body"]["download_token"]
            assert replay["body"]["https_port"] != update["body"]["https_port"]
            assert image_fetch(primary, update)[0] == 403
            assert image_fetch(primary, replay) == (200, image.read_bytes())
            assert journal.apply(replay, completed) == completed and journal.executions[ota_id] == 1
            retried = packet("telemetry.batch", {"records": [measurement]}, sid)
            assert retried["id"] != unacknowledged["id"]
            await ws.send(json.dumps(retried))
            ack = await receive(ws)
            assert ack["type"] == "telemetry.ack" and ack["reply_to"] == retried["id"]
            assert ack["body"]["record_ids"] == [measurement["record_id"]]
            assert stored_measurements() == [measurement]
            await ws.send(json.dumps(packet("job.result", completed, sid, ota_id)))
            await heartbeat(ws, sid, initial)
            assert job(primary, ota_id)["state"] == "succeeded"
            try:
                unexpected = await asyncio.wait_for(ws.recv(), 0.2)
            except asyncio.TimeoutError:
                pass
            else:
                raise AssertionError(f"Completed work was sent again: {unexpected}")

            # A client without the wake capability must not receive the new command.
            wake_id = str(uuid4())
            request = {
                "kind": "connection.wake", "profile": 8, "config_revision": 1,
                "expires_at": (datetime.now(timezone.utc) + timedelta(seconds=120)).isoformat(),
            }
            code, wake = http(primary, "POST", f"{operator}/commands", request,
                              {"Idempotency-Key": wake_id})
            assert code == 202 and wake["kind"] == "connection"
            await heartbeat(ws, sid, initial)
            assert job(primary, wake_id)["state"] == "queued"
            async with connect_device(primary, [*modern, "connection_wake"]) as (updated, updated_sid):
                await heartbeat(updated, updated_sid, initial)
                dispatch = await receive(updated)
                assert dispatch["id"] == wake_id and dispatch["type"] == "connection.wake"
                assert all(dispatch["body"][key] == request[key] for key in request)
                await updated.send(json.dumps(packet("job.result", {
                    "job_id": wake_id, "state": "succeeded",
                }, updated_sid, wake_id)))
                await heartbeat(updated, updated_sid, initial)
                assert job(primary, wake_id)["state"] == "succeeded"

        async with connect_device(primary, modern) as (ws, sid):
            await heartbeat(ws, sid, initial)
            # Reusing an ID with changed data rolls back all inserts in that batch.
            conflict = [
                measurement | {"record_id": str(uuid4())},
                measurement | {"temperature_c": 90},
            ]
            await ws.send(json.dumps(packet("telemetry.batch", {"records": conflict}, sid)))
            await asyncio.wait_for(ws.wait_closed(), 4)
            assert stored_measurements() == [measurement]


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temporary:
        asyncio.run(scenario(Path(temporary), sys.argv[1]))
    print("Relay failover preserved config and OTA jobs and deduplicated telemetry after a lost ACK")
