"""Run against the real compiled relay with disposable device credentials."""
import asyncio
from ipaddress import ip_address
import json
import os
from pathlib import Path
import signal
import ssl
import subprocess
import sys
import tempfile
import uuid

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from websockets.asyncio.client import connect
from websockets.exceptions import WebSocketException
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from bench_identity import PEM, build, issue, key_bytes


async def exercise(directory):
    identity,serial=build(directory,"127.0.0.1",8443)
    registry = directory / "registry.json"
    # Bench material exposes the leaf keys only. Issue a separate test CA so
    # both tested leaf certificates are peers under the same trusted root.
    issuer = issue("Credential rotation test CA")
    (directory / "ca.pem").write_bytes(issuer[1].public_bytes(PEM))
    relay = issue("relay", issuer, ExtendedKeyUsageOID.SERVER_AUTH,
                  [x509.IPAddress(ip_address("127.0.0.1"))])
    (directory / "relay.pem").write_bytes(relay[1].public_bytes(PEM))
    (directory / "relay.key").write_bytes(key_bytes(relay[0]))
    registry_tool = Path(__file__).resolve().parents[1] / "tools" / "relay_credentials.py"

    def change(*args):
        subprocess.run([sys.executable, registry_tool, registry, identity, *args], check=True,
                       stdout=subprocess.DEVNULL)

    def client(name):
        cert_file = directory / f"{name}.pem"
        key_file = directory / f"{name}.key"
        key, cert = issue(serial, issuer, ExtendedKeyUsageOID.CLIENT_AUTH,
                          [x509.UniformResourceIdentifier(f"urn:uuid:{identity}")])
        cert_file.write_bytes(cert.public_bytes(PEM))
        key_file.write_bytes(key_bytes(key))
        context = ssl.create_default_context(cafile=str(directory / "ca.pem"))
        context.load_cert_chain(cert_file, key_file)
        return cert_file, context

    original_cert, ctx = client("original")
    next_cert, next_ctx = client("rotated")
    change("revoke", "--all")
    change("allow", original_cert)
    server=subprocess.Popen([sys.argv[1],"127.0.0.1:0",directory/"relay.pem",directory/"relay.key",
                            directory/"ca.pem",registry],stderr=subprocess.PIPE,text=True,
                            env=os.environ | {"OGNIVO_REQUIRE_CERT_PINS": "1"})
    try:
        line=await asyncio.wait_for(asyncio.to_thread(server.stderr.readline),5)
        assert line.startswith("listening "),line
        url="wss://"+line.split()[1]+"/device/v1/connect"
        def ws(ctx=ctx):
            return connect(url,ssl=ctx,subprotocols=["meteor.gateway.v1"],proxy=None,open_timeout=3)
        async def hello(conn,dev=identity):
            request=str(uuid.uuid4())
            msg={"v":1,"type":"hello","id":request,"body":{"device_id":dev,"serial":serial,"model":"ognivo-puls-g1",
                 "hw_revision":"bench-1","fw_version":"0.1.0","boot_id":str(uuid.uuid4()),"supported_versions":[1],
                 "ports":["rs232","rs485"],"capabilities":["raw"],"config_revision":0}}
            await conn.send(json.dumps(msg))
            answer=json.loads(await asyncio.wait_for(conn.recv(),3))
            assert answer["type"]=="welcome" and answer["reply_to"]==request
            return answer["session_id"]

        async def heartbeat(conn, session):
            await conn.send(json.dumps({"v": 1, "id": str(uuid.uuid4()), "type": "heartbeat",
                                        "session_id": session, "body": {}}))
            assert json.loads(await asyncio.wait_for(conn.recv(), 3))["session_id"] == session

        async def rejected(context, device=identity):
            try:
                async with ws(context) as conn:
                    await hello(conn, device)
            except (WebSocketException, OSError):
                return
            raise AssertionError("relay accepted unauthorized peer")

        async def reload(expected):
            server.send_signal(signal.SIGHUP)
            while True:
                line = await asyncio.wait_for(asyncio.to_thread(server.stderr.readline), 5)
                assert line, "relay exited during credential reload"
                if line.startswith(expected):
                    return

        async with ws() as a:
            s1=await hello(a)
            async with ws() as b:
                s2=await hello(b)
                assert s1!=s2
                await asyncio.wait_for(a.wait_closed(),4)
                await heartbeat(b, s2)
        await rejected(ctx, str(uuid.uuid4()))
        await rejected(ssl.create_default_context(cafile=str(directory / "ca.pem")))
        await rejected(next_ctx)

        change("allow", next_cert)
        change("allow", next_cert)
        await reload("device credentials reloaded; closed 0")
        async with ws(next_ctx) as rotated:
            await heartbeat(rotated, await hello(rotated))

        async with ws() as original, ws() as negotiating:
            active = await hello(original)
            original_registry = registry.read_text()
            invalid = json.loads(original_registry)
            invalid[0]["client_certificate_sha256"] = None
            registry.write_text(json.dumps(invalid))
            await reload("device credential reload rejected:")
            await heartbeat(original, active)
            registry.write_text(original_registry)
            change("revoke", "--certificate", original_cert)
            await reload("device credentials reloaded; closed 1")
            await asyncio.wait_for(original.wait_closed(), 3)
            try:
                await hello(negotiating)
            except WebSocketException:
                pass
            else:
                raise AssertionError("a revoked in-progress handshake was accepted")
        await rejected(ctx)
        async with ws(next_ctx) as rotated:
            await heartbeat(rotated, await hello(rotated))
            change("revoke", "--all")
            await reload("device credentials reloaded; closed 1")
            await asyncio.wait_for(rotated.wait_closed(), 3)
        await rejected(next_ctx)
    finally:
        server.terminate()
        server.wait(timeout=5)

if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(exercise(Path(tmp)/"unit"))
    print("mTLS, SAN and certificate binding, session replacement, credential rotation and live revocation passed")
