"""Run against the real compiled relay with disposable device credentials."""
import asyncio
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import uuid

from websockets.asyncio.client import connect
from websockets.exceptions import WebSocketException
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from bench_identity import build


async def exercise(directory):
    identity,serial=build(directory,"127.0.0.1",8443)
    server=subprocess.Popen([sys.argv[1],"127.0.0.1:0",directory/"relay.pem",directory/"relay.key",
                            directory/"ca.pem",directory/"registry.json"],stderr=subprocess.PIPE,text=True)
    try:
        line=await asyncio.wait_for(asyncio.to_thread(server.stderr.readline),5)
        assert line.startswith("listening "),line
        url="wss://"+line.split()[1]+"/device/v1/connect"
        ctx=ssl.create_default_context(cafile=str(directory/"ca.pem"))
        ctx.load_cert_chain(str(directory/"device.pem"),str(directory/"device.key"))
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
        async with ws() as a:
            s1=await hello(a)
            async with ws() as b:
                s2=await hello(b)
                assert s1!=s2
                await asyncio.wait_for(a.wait_closed(),4)
                await b.send(json.dumps({"v":1,"id":str(uuid.uuid4()),"type":"heartbeat","session_id":s2,"body":{}}))
                assert json.loads(await b.recv())["session_id"]==s2
        for valid_cert in [True,False]:
            try:
                context=ctx if valid_cert else ssl.create_default_context(cafile=str(directory/"ca.pem"))
                async with ws(context) as conn:
                    await hello(conn,str(uuid.uuid4()))
            except (WebSocketException, OSError):
                continue
            raise AssertionError("relay accepted unauthorized peer")
    finally:
        server.terminate()
        server.wait(timeout=5)

if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        asyncio.run(exercise(Path(tmp)/"unit"))
    print("mTLS, SAN binding, handshake, heartbeat and session replacement passed")
