"""Exercise HTTPS fleet and device WSS against the same relay executable and SQLite store."""
import asyncio
import base64
from datetime import datetime,timezone,timedelta
import json
import os
from pathlib import Path
import signal
import ssl
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosedError, InvalidStatus
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from bench_fleet import Fleet, https_host
from bench_fleet_ota import start as start_bench_ota
from bench_identity import build
from bench_probe import Gateway, read_image
from meteor_exchange import crc16,exchange_rtu
from sign_release import sign


def segment(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")

def jwt(key,org,scope,expiry=300):
    header=segment(b'{"alg":"RS256","typ":"JWT"}')
    claims=segment(json.dumps({"iss":"bench","aud":"fleet","sub":"tech","exp":int(time.time())+expiry,
                              "organization":org,"scope":scope}).encode())
    msg=header+b"."+claims
    return (msg+b"."+segment(key.sign(msg,padding.PKCS1v15(),hashes.SHA256()))).decode()

async def exercise_raw_stream(url, device, context, issuer, simulator, session_id, envelope):
    stream_base = url.replace("https://", "wss://", 1) + f"/{device}/ports"

    def stream(token=None, port="rs232"):
        headers = {"Authorization": "Bearer " + token} if token else None
        return connect(f"{stream_base}/{port}/stream", ssl=context, additional_headers=headers,
                       proxy=None, open_timeout=5)

    for token, status in [
        (None, 401),
        (jwt(issuer, "bench", "gateway.meter.read"), 403),
        (jwt(issuer, "other", "gateway.serial.raw"), 404),
    ]:
        try:
            async with stream(token):
                raise AssertionError(f"Unauthorized raw stream connected, expected HTTP {status}")
        except InvalidStatus as error:
            assert error.response.status_code == status, error.response

    to_device = [bytes(range(256)), b"\x00\xff\x00"]
    from_device = [b"\xfe\x00\x81\r\n", b"\x00\x03\x80"]

    async def fleet_exchange():
        async with stream(jwt(issuer, "bench", "gateway.serial.raw")) as socket:
            for data in to_device:
                await socket.send(data)
            for expected in from_device:
                assert await asyncio.wait_for(socket.recv(), 5) == expected

    async def expect_operation(kind):
        message = json.loads(await asyncio.wait_for(simulator.recv(), 5))
        assert message["type"] == kind and message["session_id"] == session_id, message
        return message

    async def send(kind, body, replies_to=None):
        message = envelope(kind, body) | {"session_id": session_id}
        if replies_to:
            message["reply_to"] = replies_to["id"]
        await simulator.send(json.dumps(message))

    fleet_client = asyncio.create_task(fleet_exchange())
    try:
        opened = await expect_operation("serial.open")
        channel = opened["body"]["channel_id"]
        uuid.UUID(channel)
        assert opened["body"]["port_id"] == "rs232" and opened["body"]["mode"] == "raw"
        assert 0 < opened["body"]["lease_ms"] <= 60000
        await send("serial.opened", {"channel_id": channel}, opened)

        for sequence, expected in enumerate(to_device):
            write = await expect_operation("serial.data")
            assert write["body"]["channel_id"] == channel and write["body"]["seq"] == sequence
            assert base64.b64decode(write["body"]["data_b64"], validate=True) == expected
            await send("serial.result", {"channel_id": channel, "status": "ok"}, write)

        await send("serial.data", {"channel_id": str(uuid.uuid4()), "seq": 0, "data_b64": "AA=="})
        for sequence, data in enumerate(from_device):
            await send("serial.data", {
                "channel_id": channel,
                "seq": sequence,
                "data_b64": base64.b64encode(data).decode(),
            })

        closed = await expect_operation("serial.close")
        assert closed["body"]["channel_id"] == channel
        await send("serial.closed", {"channel_id": channel}, closed)
        await asyncio.wait_for(fleet_client, 5)
    finally:
        if not fleet_client.done():
            fleet_client.cancel()
        await asyncio.gather(fleet_client, return_exceptions=True)

    async def interrupted_port():
        async with stream(jwt(issuer, "bench", "gateway.serial.raw")) as socket:
            try:
                await asyncio.wait_for(socket.recv(), 5)
                raise AssertionError("UART fault was delivered as data")
            except ConnectionClosedError as error:
                assert error.rcvd and (error.rcvd.code, error.rcvd.reason) == (1011, "uart_read_failed")

    async def unaffected_port():
        async with stream(jwt(issuer, "bench", "gateway.serial.raw"), "rs485") as socket:
            assert await asyncio.wait_for(socket.recv(), 5) == b"\x00\xcc"

    faulted = asyncio.create_task(interrupted_port())
    healthy = None
    try:
        opened = await expect_operation("serial.open")
        assert opened["body"]["port_id"] == "rs232"
        faulted_channel = opened["body"]["channel_id"]
        await send("serial.opened", {"channel_id": faulted_channel}, opened)
        healthy = asyncio.create_task(unaffected_port())
        opened = await expect_operation("serial.open")
        assert opened["body"]["port_id"] == "rs485"
        healthy_channel = opened["body"]["channel_id"]
        await send("serial.opened", {"channel_id": healthy_channel}, opened)

        await send("serial.interrupted", {"channel_id": faulted_channel})
        await asyncio.wait_for(faulted, 5)
        await send("serial.data", {"channel_id": healthy_channel, "seq": 0, "data_b64": "AMw="})
        closed = await expect_operation("serial.close")
        assert closed["body"]["channel_id"] == healthy_channel
        await send("serial.closed", {"channel_id": healthy_channel}, closed)
        await asyncio.wait_for(healthy, 5)
    finally:
        clients = [task for task in (faulted, healthy) if task is not None]
        for task in clients:
            task.cancel()
        await asyncio.gather(*clients, return_exceptions=True)

async def exercise(tmp):
    d=tmp/"unit";device,serial=build(d,"127.0.0.1",8443)
    issuer=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    public=tmp/"oidc.pem";public.write_bytes(issuer.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))
    version=(Path(__file__).resolve().parents[1]/"VERSION").read_text().strip()
    image=Path(__file__).resolve().parents[1]/"dist"/f"ognivo-puls-g1-{version}-app.bin"
    release_id=f"ognivo-puls-g1-{version}";manifest=tmp/"release.jws"
    release_key = serialization.load_pem_private_key((d/"release.key").read_bytes(), password=None)
    release_public = tmp/"release-public.pem"
    release_public.write_bytes(release_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    token = sign(image.read_bytes(), version, release_key)
    manifest.write_bytes(token)
    header, payload, _ = token.split(b".")
    metadata = json.loads(base64.urlsafe_b64decode(payload + b"=="))

    def alternative_release(id, signing_key, **changed_metadata):
        claims = metadata | {"release_id": id} | changed_metadata
        message = header + b"." + segment(json.dumps(claims, separators=(",", ":")).encode())
        r, s = decode_dss_signature(signing_key.sign(message, ec.ECDSA(hashes.SHA256())))
        manifest_path = tmp/f"{id}.jws"
        manifest_path.write_bytes(message + b"." + segment(r.to_bytes(32, "big") + s.to_bytes(32, "big")))
        return {"image": str(image), "manifest": str(manifest_path)}
    # Start from the deployed jobs schema to exercise its additive migration.
    with sqlite3.connect(tmp / "fleet.db") as db:
        db.execute("""CREATE TABLE jobs(device TEXT NOT NULL,id TEXT NOT NULL,wire TEXT,
            kind TEXT,actor TEXT,original TEXT,request TEXT,state TEXT,expires INTEGER,
            result TEXT,PRIMARY KEY(device,id))""")
    options=tmp/"fleet.json"
    fleet_options = {"database": str(tmp/"fleet.db"), "listen": "127.0.0.1:0", "issuer": "bench",
                     "audience": "fleet", "issuer_public_pem": str(public), "release_public_pem": str(release_public),
                     "releases": {
                         release_id: {"image": str(image), "manifest": str(manifest)},
                         "bad-sig": alternative_release("bad-sig", ec.generate_private_key(ec.SECP256R1())),
                         "bad-digest": alternative_release("bad-digest", release_key, sha256="0" * 64),
                     }}
    options.write_text(json.dumps(fleet_options))
    cmd=[sys.argv[1],"127.0.0.1:0",d/"relay.pem",d/"relay.key",d/"ca.pem",d/"registry.json"]
    def start():
        p=subprocess.Popen(cmd,stderr=subprocess.PIPE,text=True,env=os.environ|{"OGNIVO_FLEET_CONFIG":str(options)})
        line = p.stderr.readline()
        while line.startswith("release "):
            line = p.stderr.readline()
        fleet=line.strip().split();wss=p.stderr.readline().strip().split()
        assert fleet[:1]==["fleet"] and wss[:1]==["listening"],(fleet,wss)
        return p,"https://"+fleet[1]+"/api/v1/devices","wss://"+wss[1]+"/device/v1/connect"
    p,url,wsurl=start()
    user=jwt(issuer,"bench","gateway.read gateway.configure gateway.diagnose")
    context=ssl.create_default_context(cafile=str(d/"ca.pem"))
    def http(method,path,body=None,token=user,extra=None):
        req=urllib.request.Request(url+path,method=method,data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"}|(extra or {}))
        try:
            r=urllib.request.urlopen(req,context=context,timeout=4)
        except urllib.error.HTTPError as e:
            r=e
        with r:return r.status,json.loads(r.read())
    def fetch_image(token, artifact_id=release_id):
        route = url.removesuffix("/api/v1/devices") + f"/device/v1/releases/{artifact_id}/image"
        req = urllib.request.Request(route, headers={"Authorization": "Bearer " + token})
        try:
            response = urllib.request.urlopen(req, context=context, timeout=4)
        except urllib.error.HTTPError as error:
            return error.code
        with response:
            assert int(response.headers["Content-Length"]) == image.stat().st_size
            assert response.read() == image.read_bytes()
            return response.status
    try:
        assert http("GET","")[0]==200 and len(http("GET","")[1]["items"])==1
        assert http("GET","",token=jwt(issuer,"other","gateway.read"))[1]["items"]==[]
        assert http("GET","/"+device,token=jwt(issuer,"other","gateway.read"))[0]==404
        assert http("GET","",token=jwt(issuer,"bench","gateway.read",-60))[0]==401
        release_path = f"/{device}/releases"
        update_token = jwt(issuer, "bench", "gateway.update")
        assert http("GET", release_path)[0] == 403
        assert http("GET", release_path, token=jwt(issuer, "other", "gateway.update"))[0] == 404
        assert http("GET", release_path, token=update_token) == (200, {"items": []})
        config={"schema_version":1,"network":{"ethernet":{"mode":"dhcp"}},"relay":{"policy":"mtls","endpoints":["wss://relay.test/device/v1/connect"]},
                "ports":{p:{"mode":m,"baud_rate":9600,"data_bits":8,"parity":"none","stop_bits":1} for p,m in [("rs232","raw"),("rs485","modbus_gateway")]}}
        config["relay"].update(
            endpoints=[f"wss://relay{i}.test/device/v1/connect" for i in range(3)],
            identification_hex="01a500", serial_chunk_bytes=256)
        config["connections"] = [
            {"enabled": True, "port": "rs232", "protocol": "raw",
             "transport": {"mode": "client", "addresses": [
                 {"host": "collector.test", "port": 4201}, {"host": "backup.test", "port": 4201}
             ]}, "identification_hex": "0002", "frame": {"idle_ms": 150, "max_bytes": 256}},
            {"enabled": True, "port": "rs485", "protocol": "modbus_tcp",
             "transport": {"mode": "server", "tcp_port": 4502, "allowed_sources": ["192.0.2.9"]}},
        ]
        key=str(uuid.uuid4());hdr={"If-Match":'"0"',"Idempotency-Key":key}
        body={"expires_at":(datetime.now(timezone.utc)+timedelta(minutes=2)).isoformat(),"base_revision":0,"config":config}
        path="/"+device+"/config"
        assert http("PUT",path,body,jwt(issuer,"bench","gateway.read"),hdr)[0]==403
        assert http("PUT",path,body,extra=hdr)[0]==202
        assert http("PUT",path,body,extra=hdr)[1]["job_id"]==key
        assert http("PUT",path,body|{"base_revision":1},extra=hdr)[0]==409
        assert http("PUT",path,body,extra=hdr|{"Idempotency-Key":str(uuid.uuid4())})[0]==412
        client=ssl.create_default_context(cafile=str(d/"ca.pem"));client.load_cert_chain(d/"device.pem",d/"device.key")
        async with connect(wsurl,ssl=client,subprotocols=["meteor.gateway.v1"],proxy=None) as ws:
            env=lambda kind,b:{"type":kind,"id":str(uuid.uuid4()),"v":1,"body":b}
            hello=env("hello",{"device_id":device,"serial":serial,"model":"ognivo-puls-g1","hw_revision":"bench-1","fw_version":"0.1.0",
                "boot_id":str(uuid.uuid4()),"supported_versions":[1],"capabilities":["remote_config"],"config_revision":0,"ports":["rs232","rs485"]})
            hello["body"].update(identification_hex="01a500", serial_chunk_bytes=256)
            await ws.send(json.dumps(hello))
            welcome = json.loads(await ws.recv())
            assert welcome["body"]["max_data_chunk_bytes"] == 256
            assert welcome["body"]["serial_interruptions"] is True
            sid = welcome["session_id"]
            tcp_failures = [{"reason": "mismatch", "address_position": 1}, {"reason": "timeout"}]
            reported = http("GET", "/" + device)[1] | {
                "hw_revision": "bench-1",
                "uplink": "lte",
                "tcp_connections": ["online", "listening"],
                "tcp_client_address_positions": [2, None],
                "tcp_identification_failures": tcp_failures,
            }
            await ws.send(json.dumps(env("heartbeat",{"status":reported,"config":{"active_revision":0,"active_config":config}})|{"session_id":sid}))
            assert json.loads(await ws.recv())["type"]=="status"
            assert http("GET", "/" + device)[1]["tcp_identification_failures"] == tcp_failures
            status = http("GET", "/" + device)[1]
            assert status["uplink"] == "lte" and status["management_session_id"] == sid
            command=json.loads(await asyncio.wait_for(ws.recv(),4));assert command["id"]==key and command["body"]["desired_revision"]==1
            assert command["body"]["config"]["connections"] == config["connections"]
            assert command["body"]["config"]["relay"] == config["relay"]
            await ws.send(json.dumps(env("job.result",{"job_id":key,"state":"awaiting_confirmation","config_revision":1})|{"session_id":sid,"reply_to":key}))
            for _ in range(20):
                if http("GET","/"+device+"/jobs/"+key)[1]["state"]=="awaiting_confirmation":break
                await asyncio.sleep(.025)
            assert http("GET","/"+device+"/jobs/"+key)[1]["state"]=="awaiting_confirmation"
            wire=bytes.fromhex("01040000000271cb")
            payload=bytes.fromhex("01040400ed0218")
            expected=payload+crc16(payload)
            future=asyncio.create_task(asyncio.to_thread(exchange_rtu,url.removesuffix("/api/v1/devices"),device,wire,jwt(issuer,"bench","gateway.meter.read"),context))
            for kind,answer in [("serial.open","serial.opened"),("serial.exchange","serial.result"),("serial.close","serial.closed")]:
                message=json.loads(await asyncio.wait_for(ws.recv(),5))
                assert message["type"]==kind and message["session_id"]==sid
                result={"channel_id":message["body"]["channel_id"]}
                if kind=="serial.exchange":
                    assert base64.b64decode(message["body"]["data_b64"])==wire
                    result.update(status="ok",data_b64=base64.b64encode(expected).decode())
                await ws.send(json.dumps(env(answer,result)|{"reply_to":message["id"],"session_id":sid}))
            assert await future==expected
            await exercise_raw_stream(url, device, context, issuer, ws, sid, env)
            record={"record_id":str(uuid.uuid4()),"boot_id":hello["body"]["boot_id"],"profile_id":"sht30","unit_id":1,"quality":"good","monotonic_ms":250,"utc_epoch":None,"temperature_c":23.7,"humidity_percent":54}
            for humidity in (54, 54.0):
                packet=env("telemetry.batch",{"records":[record | {"humidity_percent": humidity}]})|{"session_id":sid}
                await ws.send(json.dumps(packet));ack=json.loads(await ws.recv())
                assert ack["type"]=="telemetry.ack" and ack["reply_to"]==packet["id"] and ack["body"]["record_ids"]==[record["record_id"]]
            with sqlite3.connect(tmp/"fleet.db") as db:assert db.execute("SELECT COUNT(*) FROM measurements").fetchone()[0]==1
            assert http("GET", release_path, token=update_token) == (200, {"items": [metadata]})
            await ws.send(json.dumps(env("heartbeat", {"status": reported | {"hw_revision": "unknown"}})
                                     | {"session_id": sid}))
            assert json.loads(await ws.recv())["type"] == "status"
            assert http("GET", release_path, token=update_token) == (200, {"items": []})
            update=str(uuid.uuid4());up={"Idempotency-Key":update}
            update_body={"release_id":release_id,"expires_at":body["expires_at"]}
            guarded_update = update_body | {"expected_sha256": metadata["sha256"].upper()}
            for changes, expected in [
                ({"expected_sha256": "0" * 64}, (409, "release_digest_mismatch")),
                ({"expected_sha256": "short"}, (422, "invalid_release_digest")),
                ({"release_id": "bad-digest"}, (422, "unverified_release")),
            ]:
                rejected = str(uuid.uuid4())
                status, problem = http("POST", f"/{device}/updates", guarded_update | changes,
                                       update_token, {"Idempotency-Key": rejected})
                assert (status, problem["code"]) == expected
                assert http("GET", f"/{device}/jobs/{rejected}")[0] == 404
            assert http("POST","/"+device+"/updates",update_body,extra=up)[0]==403
            assert http("POST","/"+device+"/updates",guarded_update,jwt(issuer,"bench","gateway.update"),up)[0]==202
            update_token = jwt(issuer, "bench", "gateway.update")
            assert http("POST", f"/{device}/updates", guarded_update, update_token, up)[1]["job_id"] == update
            assert http("POST", f"/{device}/updates", update_body, update_token, up)[1]["code"] == "idempotency_conflict"
            conflict, problem = http(
                "POST", f"/{device}/updates", update_body, update_token,
                {"Idempotency-Key": str(uuid.uuid4())},
            )
            assert conflict == 409 and problem["code"] == "update_in_progress"
            await ws.send(json.dumps(env("heartbeat",{"status":reported})|{"session_id":sid}))
            assert json.loads(await ws.recv())["type"]=="status"
            job=json.loads(await ws.recv());assert job["type"]=="ota.start" and job["id"]==update
            assert "expected_sha256" not in job["body"]
            assert fetch_image(str(uuid.uuid4())) == 403
            legacy_download = job["body"]["download_token"]
            assert fetch_image(legacy_download) == 200
            async def report_ota(job_id, **status):
                report = {"job_id": job_id, **status}
                await ws.send(json.dumps(env("heartbeat", {"firmware_job": report}) | {"session_id": sid}))
                assert json.loads(await ws.recv())["type"] == "status"
                return http("GET", f"/{device}/jobs/{job_id}")

            assert await report_ota(update, state="receiving", progress_percent=37, active_slot="ota_0") == (
                200, {"job_id": update, "kind": "firmware_update", "state": "receiving",
                      "progress_percent": 37, "active_slot": "ota_0"})
            success = {"state": "succeeded", "progress_percent": 100,
                       "active_slot": "ota_1", "applied_version": version}
            completed = 200, {"job_id": update, "kind": "firmware_update", **success}
            assert await report_ota(update, **success) == completed
            assert fetch_image(legacy_download) == 403
            assert await report_ota(update, state="receiving", progress_percent=82) == completed

            failed_update = str(uuid.uuid4())
            assert http("POST", f"/{device}/updates", update_body,
                        jwt(issuer, "bench", "gateway.update"),
                        {"Idempotency-Key": failed_update})[0] == 202
            await ws.send(json.dumps(env("heartbeat", {}) | {"session_id": sid}))
            assert json.loads(await ws.recv())["type"] == "status"
            assert json.loads(await ws.recv())["id"] == failed_update
            assert await report_ota(failed_update, state="rolled_back", reason="previous_slot", active_slot="ota_0") == (
                200, {"job_id": failed_update, "kind": "firmware_update", "state": "rolled_back",
                      "reason": "previous_slot", "active_slot": "ota_0"})

            diagnose = {"kind": "diagnostics.collect", "expires_at": body["expires_at"]}
            diagnostic_job = str(uuid.uuid4())
            assert http("POST", f"/{device}/commands", diagnose,
                        extra={"Idempotency-Key": diagnostic_job})[0] == 202
            await ws.send(json.dumps(env("heartbeat", {}) | {"session_id": sid}))
            assert json.loads(await ws.recv())["type"] == "status"
            assert json.loads(await ws.recv())["id"] == diagnostic_job
            support = json.loads((Path(__file__).parent / "fixtures" / "support-report.json").read_text())
            events = support["events"]
            storage = support["diagnostics"]["telemetry_storage"]
            diagnostic = support["diagnostics"] | {
                "hostname": "private.test",
                "telemetry_storage": storage | {"microsd": storage["microsd"] | {"cid": "private-card"}},
            }
            result = env("job.result", {"job_id": diagnostic_job, "state": "succeeded",
                "diagnostics": diagnostic,
                "events": events + [{"code": "private.test", "level": "info", "monotonic_ms": 300}]})
            await ws.send(json.dumps(result | {"session_id": sid, "reply_to": diagnostic_job}))
            await ws.send(json.dumps(env("heartbeat", {}) | {"session_id": sid}))
            assert json.loads(await ws.recv())["type"] == "status"
            job_path = f"/{device}/jobs/{diagnostic_job}"
            reported_job = {"job_id": diagnostic_job, "kind": "diagnostics", "state": "succeeded"}
            assert http("GET", job_path) == (200, reported_job | support)
            assert http("GET", job_path, token=jwt(issuer, "bench", "gateway.read")) == (
                200, reported_job)

            jobs_path = f"/{device}/jobs"
            read_token = jwt(issuer, "bench", "gateway.read")
            assert http("GET", jobs_path, token=jwt(issuer, "other", "gateway.read"))[0] == 404
            assert http("GET", jobs_path, token=jwt(issuer, "bench", "gateway.diagnose"))[0] == 403
            assert http("GET", f"{jobs_path}?limit=101")[0] == 400
            assert http("GET", f"{jobs_path}?cursor={uuid.uuid4()}")[0] == 400
            status, page = http("GET", f"{jobs_path}?limit=2")
            assert status == 200 and page["next_cursor"] == failed_update
            assert [item["job_id"] for item in page["items"]] == [diagnostic_job, failed_update]
            assert page["items"][0]["events"] == events
            assert page["items"][0]["diagnostics"] == support["diagnostics"]
            status, page = http("GET", f"{jobs_path}?limit=2", token=read_token)
            assert status == 200 and not {"events", "diagnostics"}.intersection(page["items"][0])
            status, page = http("GET", f"{jobs_path}?limit=2&cursor={failed_update}")
            assert status == 200 and page["next_cursor"] is None
            assert [item["job_id"] for item in page["items"]] == [update, key]
            assert all("download_token" not in item and "request" not in item for item in page["items"])

            legacy_job = str(uuid.uuid4())
            assert http("POST", f"/{device}/commands", diagnose,
                        extra={"Idempotency-Key": legacy_job})[0] == 202
            await ws.send(json.dumps(env("heartbeat", {}) | {"session_id": sid}))
            assert json.loads(await ws.recv())["type"] == "status"
            assert json.loads(await ws.recv())["id"] == legacy_job

        async def ready(ws, durable, trial_report=False, ota_rebind=False, ota_proof=False):
            capabilities = ["remote_config", "durable_jobs"] if durable else ["remote_config"]
            if trial_report:
                capabilities.append("config_trial_report")
            if ota_rebind:
                capabilities.append("ota_download_rebind")
            if ota_proof:
                capabilities.append("ota_applied_sha256")
            handshake = hello | {"id": str(uuid.uuid4()),
                                 "body": hello["body"] | {"capabilities": capabilities}}
            await ws.send(json.dumps(handshake))
            session = json.loads(await ws.recv())["session_id"]
            await ws.send(json.dumps(env("heartbeat", {}) | {"session_id": session}))
            assert json.loads(await ws.recv())["type"] == "status"
            return session

        async def expect_idle(ws):
            try:
                note = await asyncio.wait_for(ws.recv(), .2)
            except asyncio.TimeoutError:
                return
            raise AssertionError(f"Unexpected replay: {note}")

        async with connect(wsurl, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None) as proof_session:
            proof_sid = await ready(proof_session, durable=True, ota_rebind=True, ota_proof=True)
            for via_result, fields, reason in (
                (False, {}, "image_digest_missing"),
                (True, {"applied_sha256": "0" * 64}, "image_digest_mismatch"),
                (False, {"applied_sha256": metadata["sha256"], "active_slot": "factory"},
                 "image_metadata_mismatch"),
                (True, {"applied_sha256": metadata["sha256"]}, None),
            ):
                proven_job = str(uuid.uuid4())
                assert http("POST", f"/{device}/updates", update_body, update_token,
                            {"Idempotency-Key": proven_job})[0] == 202
                await proof_session.send(json.dumps(env("heartbeat", {}) | {"session_id": proof_sid}))
                assert json.loads(await proof_session.recv())["type"] == "status"
                delivery = json.loads(await proof_session.recv())
                assert delivery["id"] == proven_job and delivery["type"] == "ota.start"
                result = {"job_id": proven_job, **success, **fields}
                if via_result:
                    await proof_session.send(json.dumps(env("job.result", result) |
                        {"session_id": proof_sid, "reply_to": proven_job}))
                heartbeat = {} if via_result else {"firmware_job": result}
                await proof_session.send(json.dumps(env("heartbeat", heartbeat) | {"session_id": proof_sid}))
                assert json.loads(await proof_session.recv())["type"] == "status"
                status, final = http("GET", f"/{device}/jobs/{proven_job}")
                assert status == 200
                assert (final["state"], final.get("reason")) == (
                    ("failed", reason) if reason else ("succeeded", None)
                )
                assert final.get("applied_sha256") == fields.get("applied_sha256")
                assert fetch_image(delivery["body"]["download_token"]) == 403

        # Use the bench workflow against real Fleet HTTPS and a simulated physical gateway.
        destination = read_image(image)
        running = destination | {"build_id": "0011223344556677", "sha256": "1" * 64}
        device_config = {"active_revision": 0, "active_config": config}
        before = reported | {
            "fw_version": running["version"], "build_id": running["build_id"], "active_slot": "ota_0",
            "active_config_revision": 0, "link": "online", "time_quality": "trusted",
            "free_internal_bytes": 50000, "minimum_internal_bytes": 45000, "free_psram_bytes": 90000,
        }

        class LocalGateway:
            status = before
            result = None

            def login(self, password):
                assert password == "bench-only"

            def request(self, method, path, status):
                assert method == "GET" and status == 200
                if path == "/api/v1/status":
                    return self.status, {}
                if path == "/api/v1/config":
                    return device_config, {"ETag": '"0"'}
                assert self.result and path == f"/api/v1/jobs/{self.result['job_id']}"
                return self.result | {"kind": "firmware_update"}, {}

        local = LocalGateway()
        ota_evidence = tmp / "fleet-ota.jsonl"
        bench_access = jwt(issuer, "bench", "gateway.read gateway.update")

        def run_ota_bench():
            with Gateway(https_host(url.removesuffix("/api/v1/devices")), d/"ca.pem") as gateway:
                fleet = Fleet(gateway, uuid.UUID(device), bench_access, kind="firmware_update")
                with ota_evidence.open("x") as evidence:
                    start_bench_ota(fleet, local, "bench-only", running, destination,
                                    release_id, "succeeded", 12, evidence)

        async with connect(wsurl, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None) as device_ws:
            sid = await ready(device_ws, durable=True, ota_rebind=True, ota_proof=True)
            await device_ws.send(json.dumps(env("heartbeat", {
                "status": before, "config": device_config,
            }) | {"session_id": sid}))
            assert json.loads(await device_ws.recv())["type"] == "status"
            bench_task = asyncio.create_task(asyncio.to_thread(run_ota_bench))
            for _ in range(100):
                if bench_task.done():
                    await bench_task
                lines = ota_evidence.read_text().splitlines() if ota_evidence.exists() else []
                if lines:
                    bench_job = json.loads(lines[0])["job_id"]
                    if http("GET", f"/{device}/jobs/{bench_job}")[0] == 200:
                        break
                await asyncio.sleep(.025)
            else:
                raise AssertionError("bench did not queue the verified release")
            await device_ws.send(json.dumps(env("heartbeat", {}) | {"session_id": sid}))
            assert json.loads(await device_ws.recv())["type"] == "status"
            command = json.loads(await asyncio.wait_for(device_ws.recv(), 4))
            assert command["type"] == "ota.start" and command["id"] == bench_job
            assert fetch_image(command["body"]["download_token"]) == 200
            await device_ws.send(json.dumps(env("heartbeat", {"firmware_job": {
                "job_id": bench_job, "state": "rebooting",
            }}) | {"session_id": sid}))
            assert json.loads(await device_ws.recv())["type"] == "status"

        async with connect(wsurl, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None) as rebooted:
            local.status = before | {
                "fw_version": destination["version"], "build_id": destination["build_id"], "active_slot": "ota_1",
            }
            local.result = {"job_id": bench_job, "state": "succeeded", "active_slot": "ota_1",
                            "applied_sha256": destination["sha256"], "applied_version": destination["version"]}
            packet = hello | {"id": str(uuid.uuid4()), "body": hello["body"] | {
                "boot_id": str(uuid.uuid4()), "fw_version": destination["version"],
                "build_id": destination["build_id"], "capabilities": [
                    "remote_config", "durable_jobs", "ota_download_rebind", "ota_applied_sha256",
                ],
            }}
            await rebooted.send(json.dumps(packet))
            sid = json.loads(await rebooted.recv())["session_id"]
            await rebooted.send(json.dumps(env("heartbeat", {
                "status": local.status, "config": device_config, "firmware_job": local.result,
            }) | {"session_id": sid}))
            assert json.loads(await rebooted.recv())["type"] == "status"
            await asyncio.wait_for(bench_task, 8)
        result = json.loads(ota_evidence.read_text().splitlines()[-1])
        assert result["type"] == "result" and result["applied_sha256"] == destination["sha256"]
        assert result["slot"] == "ota_1" and result["revision"] == 0

        p.terminate();p.wait(4);p,url,wsurl=start()
        assert http("GET","/"+device+"/jobs/"+key)[1]["state"]=="awaiting_confirmation"
        assert http("GET",path)[1]["desired_revision"]==1
        assert http("GET", f"/{device}/jobs/{update}") == completed
        assert http("GET", job_path) == (200, reported_job | support)
        assert http("GET", f"/{device}/jobs/{legacy_job}")[1]["state"] == "unknown_outcome"

        durable_job = str(uuid.uuid4())
        assert http("POST", f"/{device}/commands", diagnose,
                    extra={"Idempotency-Key": durable_job})[0] == 202
        async with connect(wsurl, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None) as ws:
            await ready(ws, True)
            original = json.loads(await asyncio.wait_for(ws.recv(), 4))
            assert original["id"] == durable_job

        p.terminate();p.wait(4);p,url,wsurl=start()
        async with connect(wsurl, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None) as ws:
            await ready(ws, False)
            await expect_idle(ws)

        async with connect(wsurl, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None) as ws:
            sid = await ready(ws, True)
            retry = json.loads(await asyncio.wait_for(ws.recv(), 4))
            assert retry == original | {"session_id": sid}
            result = env("job.result", {"job_id": durable_job, "state": "unknown_outcome",
                                        "reason": "interrupted_command"})
            await ws.send(json.dumps(result | {"session_id": sid, "reply_to": durable_job}))
            for _ in range(20):
                if http("GET", f"/{device}/jobs/{durable_job}")[1].get("reason") == "interrupted_command":
                    break
                await asyncio.sleep(.025)
            assert http("GET", f"/{device}/jobs/{durable_job}")[1].get("reason") == "interrupted_command"

        async with connect(wsurl, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None) as ws:
            await ready(ws, True)
            await expect_idle(ws)

        async with connect(wsurl, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None) as ws:
            sid = await ready(ws, True, trial_report=True)
            fleet_host = https_host(url.removesuffix("/api/v1/devices"))

            async def observe(revision=0, active_config=None, **metadata):
                config_report = {"active_revision": revision, "active_config": active_config or config, **metadata}
                packet = env("heartbeat", {"status": reported, "config": config_report})
                await ws.send(json.dumps(packet | {"session_id": sid}))
                assert json.loads(await ws.recv())["type"] == "status"

            def job(id):
                with Gateway(fleet_host, d/"ca.pem") as gateway:
                    return Fleet(gateway, uuid.UUID(device), user, kind="config").job(id)

            async def start_config(revision, active_config, candidate):
                trial = str(uuid.uuid4())
                with Gateway(fleet_host, d/"ca.pem") as gateway, tempfile.TemporaryFile(mode="w+") as evidence:
                    fleet = Fleet(gateway, uuid.UUID(device), user, kind="config")
                    fleet_config, headers = fleet.config()
                    assert headers["ETag"] == f'"{fleet_config["desired_revision"]}"'
                    fleet.submit("PUT", "/config", trial, body | {"base_revision": revision, "config": candidate},
                                 evidence, **{"If-Match": headers["ETag"]})
                await observe(revision, active_config)
                command = json.loads(await ws.recv())
                assert command["type"] == "config.apply" and command["id"] == trial
                assert command["body"]["config"] == candidate
                return trial

            async def reply(id, state, revision):
                packet = env("job.result", {"job_id": id, "state": state, "config_revision": revision})
                await ws.send(json.dumps(packet | {"session_id": sid, "reply_to": id}))

            candidate = config | {"sht30_interval_seconds": 30, "network": {"ethernet": {
                "mode": "static", "address": "192.0.2.20", "prefix_length": 24,
            }}, "ports": config["ports"] | {
                "rs232": config["ports"]["rs232"] | {"baud_rate": 19200}},
                "connections": [config["connections"][0] | {
                    "utc_windows": [{"start_minute": 1410, "end_minute": 60}],
                }, config["connections"][1]],
            }
            trial = await start_config(0, config, candidate)
            pending = {
                "job_id": trial, "config_revision": 1, "state": "applying", "remaining_seconds": 90,
                "ethernet_reconnect": {"mode": "static", "address": "192.0.2.20"},
            }
            await reply(trial, "awaiting_confirmation", 1)
            await observe(trial_job_id=trial, trial=pending)
            assert job(trial)["state"] == "applying"

            applied = pending | {"state": "awaiting_confirmation", "remaining_seconds": 60}
            await observe(trial_job_id=trial, trial=applied | {"config_revision": 2})
            assert job(trial)["state"] == "applying"
            await observe(trial_job_id=trial, trial=applied)
            assert job(trial)["state"] == "awaiting_confirmation"
            assert http("GET", path)[1]["reported"]["trial"] == applied

            confirm = str(uuid.uuid4())
            confirmation = {"kind": "config.confirm", "target_job_id": trial,
                            "config_revision": 1, "expires_at": body["expires_at"]}
            with Gateway(fleet_host, d/"ca.pem") as gateway, tempfile.TemporaryFile(mode="w+") as evidence:
                Fleet(gateway, uuid.UUID(device), user, kind="config").submit(
                    "POST", "/commands", confirm, confirmation, evidence)
            await observe(trial_job_id=trial, trial=applied)
            assert json.loads(await ws.recv())["id"] == confirm
            await reply(confirm, "succeeded", 1)
            outcome = {"job_id": trial, "config_revision": 1, "state": "succeeded"}
            await observe(last_trial=outcome)
            assert job(confirm)["state"] == "succeeded"
            assert job(trial)["state"] == "awaiting_confirmation"
            await observe(1, candidate, last_trial=outcome)
            assert job(trial) == {"job_id": trial, "kind": "config", "state": "succeeded", "config_revision": 1}

            another = config | {"ports": config["ports"] | {
                "rs232": config["ports"]["rs232"] | {"baud_rate": 38400}}}
            local_trial = await start_config(1, candidate, another)
            local_success = {"job_id": local_trial, "config_revision": 2, "state": "succeeded"}
            await reply(local_trial, "succeeded", 2)
            await observe(1, candidate, last_trial=local_success)
            assert job(local_trial)["state"] == "applying"
            await observe(2, another, last_trial=local_success)
            assert job(local_trial)["state"] == "succeeded"

            for state in ("rolled_back", "cancelled"):
                reverted = await start_config(2, another, config)
                result = {"job_id": reverted, "config_revision": 3, "state": state}
                await observe(3, another, last_trial=result | {"config_revision": 4})
                await observe(2, another, last_trial=result | {"job_id": durable_job})
                assert job(reverted)["state"] == "applying"
                assert http("GET", f"/{device}/jobs/{durable_job}")[1]["state"] == "unknown_outcome"
                await observe(2, another, last_trial=result)
                await reply(reverted, "failed", 3)
                await observe(2, another, last_trial=result)
                assert job(reverted) == {"job_id": reverted, "kind": "config", "state": state, "config_revision": 3}

        # During overlap both signed releases remain available, even with the same image digest.
        next_key = ec.generate_private_key(ec.SECP256R1())
        next_public = tmp/"next-release-public.pem"
        next_public.write_bytes(next_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        next_release = "next-key-release"
        next_manifest = tmp/"next-release.jws"
        next_manifest.write_bytes(sign(image.read_bytes(), version, next_key, release_id=next_release))
        fleet_options["releases"][next_release] = {"image": str(image), "manifest": str(next_manifest)}
        fleet_options["release_next_public_pem"] = str(next_public)
        p.terminate();p.wait(4)
        options.write_text(json.dumps(fleet_options))
        p,url,wsurl=start()

        def catalogue_ids():
            code, catalogue = http("GET", release_path, token=update_token)
            assert code == 200
            return {item["release_id"] for item in catalogue["items"]}

        assert catalogue_ids() == {release_id, next_release}
        old_job = str(uuid.uuid4())
        assert http("POST", f"/{device}/updates", update_body, update_token,
                    {"Idempotency-Key": old_job})[0] == 202
        async with connect(wsurl, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None) as ws:
            await ready(ws, durable=True, ota_rebind=True)
            dispatch = json.loads(await ws.recv())
            assert dispatch["id"] == old_job and fetch_image(dispatch["body"]["download_token"]) == 200

        # The old manifest cannot be queued by ID or downloaded for an existing job after retirement.
        fleet_options["release_public_pem"] = fleet_options.pop("release_next_public_pem")
        p.terminate();p.wait(4)
        options.write_text(json.dumps(fleet_options))
        p,url,wsurl=start()
        assert catalogue_ids() == {next_release}
        status, problem = http("POST", f"/{device}/updates", update_body, update_token,
                               {"Idempotency-Key": str(uuid.uuid4())})
        assert (status, problem["code"]) == (422, "unverified_release")
        async with connect(wsurl, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None) as ws:
            sid = await ready(ws, durable=True, ota_rebind=True)
            dispatch = json.loads(await ws.recv())
            assert dispatch["id"] == old_job and fetch_image(dispatch["body"]["download_token"]) == 422
            result = {"job_id": old_job, "state": "failed", "reason": "unverified_release"}
            await ws.send(json.dumps(env("job.result", result) | {"session_id": sid, "reply_to": old_job}))
            await ws.send(json.dumps(env("heartbeat", {}) | {"session_id": sid}))
            assert json.loads(await ws.recv())["type"] == "status"
            active = str(uuid.uuid4())
            assert http("POST", f"/{device}/updates", update_body | {"release_id": next_release}, update_token,
                        {"Idempotency-Key": active})[0] == 202
            await ws.send(json.dumps(env("heartbeat", {}) | {"session_id": sid}))
            assert json.loads(await ws.recv())["type"] == "status"
            dispatch = json.loads(await ws.recv())
            assert dispatch["id"] == active
            assert fetch_image(dispatch["body"]["download_token"], next_release) == 200
            await ws.send(json.dumps(env("job.result", {"job_id": active, "state": "failed"})
                                     | {"session_id": sid, "reply_to": active}))
            await ws.send(json.dumps(env("heartbeat", {}) | {"session_id": sid}))
            assert json.loads(await ws.recv())["type"] == "status"

        # Existing deployments without the catalogue key can still request a known release by ID.
        p.terminate();p.wait(4)
        fleet_options.pop("release_public_pem")
        options.write_text(json.dumps(fleet_options))
        p,url,wsurl=start()
        assert http("GET", release_path, token=update_token) == (200, {"items": []})
        revoked_update = str(uuid.uuid4())
        assert http("POST", f"/{device}/updates", update_body, update_token,
                    {"Idempotency-Key": revoked_update})[0] == 202

        async with connect(wsurl, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None) as current:
            await ready(current, durable=True, ota_rebind=True)
            first = json.loads(await current.recv())
            assert first["type"] == "ota.start" and first["id"] == revoked_update
            assert first["body"]["download_session_bound"] is True
            old_token = first["body"]["download_token"]
            assert fetch_image(old_token) == 200

            # A downgraded client cannot receive or reauthorize this update.
            async with connect(wsurl, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None) as legacy:
                await ready(legacy, durable=True)
                await asyncio.wait_for(current.wait_closed(), 3)
                await expect_idle(legacy)
                assert fetch_image(old_token) == 403

        async with connect(wsurl, ssl=client, subprotocols=["meteor.gateway.v1"], proxy=None) as ws:
            sid = await ready(ws, durable=True, ota_rebind=True)
            redelivered = json.loads(await ws.recv())
            new_token = redelivered["body"]["download_token"]
            assert new_token != old_token
            assert redelivered == first | {
                "session_id": sid, "body": first["body"] | {"download_token": new_token},
            }
            assert fetch_image(old_token) == 403
            assert fetch_image(new_token) == 200
            await ws.send(json.dumps(env("heartbeat", {"status": reported}) | {"session_id": sid}))
            assert json.loads(await ws.recv())["type"] == "status"
            assert http("GET", f"/{device}")[1]["link"] == "online"
            registry = d / "registry.json"
            entries = json.loads(registry.read_text())
            entries[0]["client_certificate_sha256"] = []
            candidate = registry.with_suffix(".new")
            candidate.write_text(json.dumps(entries))
            candidate.replace(registry)
            p.send_signal(signal.SIGHUP)
            await asyncio.wait_for(ws.wait_closed(), 3)
            assert fetch_image(new_token) == 403
            for _ in range(20):
                status = http("GET", f"/{device}")[1]
                if status["link"] == "offline":
                    assert status["uplink"] == "none" and "management_session_id" not in status
                    break
                await asyncio.sleep(0.05)
            else:
                raise AssertionError("Fleet still shows the revoked session as online")
    finally:
        p.terminate();p.wait(4)

if __name__=="__main__":
    with tempfile.TemporaryDirectory() as d:asyncio.run(exercise(Path(d)))
    print("Fleet HTTPS/WSS, JWT, tenant permissions, raw stream, config trials, session-bound OTA, diagnostics, job history, release catalogue and durable replay passed")
