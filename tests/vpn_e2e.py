"""Exercise relay ingress using a private address assigned to this test host."""

import argparse
import asyncio
from contextlib import asynccontextmanager
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import signal
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from websockets.asyncio.client import connect
from websockets.exceptions import WebSocketException

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from bench_identity import build
from bench_vpn import private_address


@asynccontextmanager
async def relay(binary, material, ip, vpn):
    args = [binary, f"{ip}:0", *(material / name for name in (
        "relay.pem", "relay.key", "ca.pem", "registry.json",
    ))]
    env = os.environ | {"OGNIVO_VPN_INGRESS": str(int(vpn)), "OGNIVO_REQUIRE_CERT_PINS": "1"}
    env.pop("OGNIVO_FLEET_CONFIG", None)
    proc = subprocess.Popen(args, stderr=subprocess.PIPE, text=True, env=env)
    try:
        line = await asyncio.wait_for(asyncio.to_thread(proc.stderr.readline), 5)
        assert line.startswith("listening "), line
        yield proc, f"wss://{line.split()[1]}/device/v1/connect"
    finally:
        proc.terminate()
        proc.wait(timeout=5)


async def welcome(socket, device, serial, vpn):
    call = str(uuid4())
    await socket.send(json.dumps({
        "v": 1, "id": call, "type": "hello",
        "body": {
            "device_id": device, "serial": serial, "model": "ognivo-puls-g1",
            "hw_revision": "bench-1", "fw_version": "0.1.13", "boot_id": str(uuid4()),
            "config_revision": 0, "ports": ["rs232", "rs485"], "supported_versions": [1],
            "capabilities": ["router_vpn"] if vpn else [],
        },
    }))
    reply = json.loads(await asyncio.wait_for(socket.recv(), 4))
    assert reply["type"] == "welcome" and reply["reply_to"] == call
    return reply


async def exercise(binary, private_ip, directory):
    device, serial = build(directory, private_ip, 8443)
    registry = directory / "registry.json"
    rows = json.loads(registry.read_text())
    rows[0]["vpn_sources"] = [private_ip]
    registry.write_text(json.dumps(rows))
    context = ssl.create_default_context(cafile=str(directory / "ca.pem"))
    context.load_cert_chain(directory / "device.pem", directory / "device.key")

    def socket(url):
        return connect(url, ssl=context, subprotocols=["meteor.gateway.v1"], proxy=None,
                       open_timeout=4, local_addr=(private_ip, 0))

    async def denied(url, vpn):
        try:
            async with socket(url) as connection:
                await welcome(connection, device, serial, vpn)
        except (WebSocketException, OSError):
            return
        raise AssertionError("relay accepted the wrong ingress, source or transport policy")

    async with relay(binary, directory, private_ip, vpn=False) as (_, direct):
        await denied(direct, False)
        await denied(direct, True)
    async with relay(binary, directory, private_ip, vpn=True) as (server, secured):
        await denied(secured, False)
        async with socket(secured) as active:
            reply = await welcome(active, device, serial, True)
            assert reply["body"]["router_vpn"] is True

            disallowed = str(IPv4Address("10.244.0.47"))
            if disallowed == private_ip:
                disallowed = "10.244.0.48"
            rows[0]["vpn_sources"] = [disallowed]
            update = directory / "registry.next"
            update.write_text(json.dumps(rows))
            update.replace(registry)
            server.send_signal(signal.SIGHUP)
            await asyncio.wait_for(active.wait_closed(), 5)
        await denied(secured, True)
    print("VPN relay enforced private ingress, negotiated policy, source ACL and live revocation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("relay", type=Path)
    parser.add_argument("--private-ip", type=private_address, required=True)
    args = parser.parse_args()
    with TemporaryDirectory(prefix="ognivo-vpn-") as temp:
        asyncio.run(exercise(args.relay, args.private_ip, Path(temp) / "device"))


if __name__ == "__main__":
    main()
