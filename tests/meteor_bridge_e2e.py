"""Локальная проверка Ognivo с реальными классами отправителей METEOR terminal."""

import argparse
import asyncio
import base64
from collections import defaultdict, deque
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from websockets.asyncio.client import connect

from fleet_e2e import build, jwt
from meteor_exchange import ExchangeError, RelayConnection, _request, crc16
from meteor_terminal import RelayRoutes


async def scenario(root, binary, terminal):
    sys.path.insert(0, str(terminal))
    from common.enums.enums import DataType, SurveyStatus
    from common.protocols.irequest import IRequest
    from common.protocols.modbus.driver.driver import ModbusDriver
    from common.protocols.modbus.request.rtu.read_input_registers_request import ReadInputRegistersRequest
    from common.register.register import Register
    from common.register.register_group import RegisterGroup
    from common.request_sender.sender import RequestSender
    from ipc.ext import get_register_from_schema
    from ipc.rabbit_mq.router_slave import rmq_message_decoder
    from services.survey_service import survey_service as survey

    class RawFixture(IRequest):
        @staticmethod
        def checksum(payload):
            return b""

        def get_request(self):
            return b"bench-read\r"

    bench = root / "board"
    device, serial = build(bench, "127.0.0.1", 8443)
    issuer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = root / "issuer.pem"
    public.write_bytes(issuer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    imei, rs232_id, rs485_id = "900000000123456", "bench-232", "00000000000000000"
    binding = {"organization": "bench", "device_imei": imei, "is_server_mode": False, "device_id": device}
    settings = root / "fleet.json"
    settings.write_text(json.dumps({
        "database": str(root / "fleet.sqlite"), "listen": "127.0.0.1:0", "issuer": "bench",
        "audience": "fleet", "issuer_public_pem": str(public),
        "meteor_lines": [
            binding | {"port": "rs232", "custom_id": rs232_id},
            binding | {"port": "rs485", "custom_id": rs485_id, "unit_id": 9},
        ],
    }))
    process = subprocess.Popen(
        [binary, "127.0.0.1:0", bench / "relay.pem", bench / "relay.key", bench / "ca.pem", bench / "registry.json"],
        stderr=subprocess.PIPE, text=True, env=os.environ | {"OGNIVO_FLEET_CONFIG": str(settings)},
    )
    modbus = ReadInputRegistersRequest(9, 0, 2)
    report = {
        "device_id": device, "serial": serial, "link": "online", "fw_version": "0.1.13",
        "hw_revision": "bench-1", "observed_at": None, "time_quality": "trusted",
        "ports": {port: {"state": "idle", "rx_bytes": 0, "tx_bytes": 0, "timeouts": 0}
                  for port in ("rs232", "rs485")},
    }
    telegram = bytes.fromhex("09040400eb0218")
    expected = {
        "rs232": deque([(RawFixture().get_request(), b"bench-value\r"), (RawFixture().get_request(), None)]),
        "rs485": deque([(modbus.get_request(), telegram + crc16(telegram))] * 2
                       + [(modbus.get_request(), None)] * 3),
    }

    async def receive(ws):
        return json.loads(await asyncio.wait_for(ws.recv(), 4))

    def packet(kind, body, session=None, reply=None):
        message = {"v": 1, "type": kind, "id": str(uuid4()), "body": body}
        if session:
            message["session_id"] = session
        if reply:
            message["reply_to"] = reply
        return json.dumps(message)

    async def simulator(ws, sid):
        channels, active = {}, defaultdict(int)
        async for raw in ws:
            message = json.loads(raw)
            assert message["session_id"] == sid
            body, kind = message["body"], message["type"]
            channel = body["channel_id"]
            if kind == "serial.open":
                port = body["port_id"]
                assert not active[port] and body["mode"] == "exchange"
                channels[channel] = port
                active[port] += 1
                response, data = "serial.opened", {"channel_id": channel}
            elif kind == "serial.exchange":
                port = channels[channel]
                assert body["seq"] == 0 and body["profile_id"] == {"rs232": "rs232.idle", "rs485": "modbus.read"}[port]
                request, reply = expected[port].popleft()
                assert base64.b64decode(body["data_b64"], validate=True) == request
                response, data = "serial.result", {"channel_id": channel, "status": "ok" if reply else "unknown_outcome"}
                if reply:
                    data["data_b64"] = base64.b64encode(reply).decode()
            elif kind == "serial.close":
                port = channels.pop(channel)
                active[port] -= 1
                response, data = "serial.closed", {"channel_id": channel}
            else:
                raise AssertionError(kind)
            await ws.send(packet(response, data, sid, message["id"]))

    try:
        fleet = (await asyncio.wait_for(asyncio.to_thread(process.stderr.readline), 5)).split()
        relay = (await asyncio.wait_for(asyncio.to_thread(process.stderr.readline), 5)).split()
        assert fleet[:1] == ["fleet"] and relay[:1] == ["listening"], (fleet, relay)
        origin = f"https://{fleet[1]}"
        client = ssl.create_default_context(cafile=bench / "ca.pem")
        client.load_cert_chain(bench / "device.pem", bench / "device.key")
        tls = ssl.create_default_context(cafile=bench / "ca.pem")
        read = jwt(issuer, "bench", "gateway.meteor.modbus.read")
        raw = jwt(issuer, "bench", "gateway.meteor.serial.exchange")
        for filename, token in (("modbus.token", read), ("raw.token", raw)):
            descriptor = os.open(root / filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w") as handle:
                handle.write(token)
        terminal_routes = root / "terminal-routes.json"
        terminal_routes.write_text(json.dumps({
            "origin": origin, "ca_file": "board/ca.pem",
            "routes": [
                {"device_imei": imei, "gateway_id": device, "port": "rs485", "unit_id": 9,
                 "token_file": "modbus.token"},
                {"device_imei": imei, "gateway_id": device, "custom_id": rs232_id, "port": "rs232",
                 "token_file": "raw.token"},
            ],
        }))
        routes = RelayRoutes.load(terminal_routes)
        telemetry = {
            "device_imei": imei, "slave_id": 9, "protocol": "modbus rtu",
            "contour_sid": str(uuid4()), "firmware_sid": str(uuid4()),
            "registers": [
                {"register_sid": str(uuid4()), "address": str(index), "value_type": "UNSIGNED_SHORT",
                 "command": 4, "multiplier": 0.1, "is_swap": False}
                for index in range(2)
            ],
        }
        job = await rmq_message_decoder(SimpleNamespace(
            body=json.dumps(telemetry).encode(), message_id=str(uuid4()),
        ))

        async def fallback(_):
            raise AssertionError("привязанный маршрут не должен использовать резервный транспорт")

        async def resolve(request):
            return await routes.resolve(request, fallback)

        def denied(path, token, expected_code, payload=None, **options):
            try:
                _request(origin, path, token, tls, payload, **options)
            except ExchangeError as error:
                assert str(error) == expected_code
            else:
                raise AssertionError(expected_code)

        line485 = f"/api/v1/meteor/lines/{imei}/{rs485_id}"
        denied(line485, jwt(issuer, "other", "gateway.meteor.modbus.read"), "unknown_meteor_line")
        denied(line485, raw, "insufficient_scope")
        denied(f"/api/v1/devices/{device}/ports/rs232/exchange", raw, "insufficient_scope", b"bench-read\r")
        denied(line485 + "?is_server_mode=true", read, "unknown_meteor_line")
        denied(line485 + "/exchange", read, "unit_not_permitted", ReadInputRegistersRequest(1, 0, 2).get_request())
        write_like = bytes.fromhex("090600000001")
        denied(line485 + "/exchange", read, "invalid_read_request", write_like + crc16(write_like))
        for changes in ({"gateway_id": str(uuid4())}, {"port": "rs232"}, {"unit_id": 1}):
            pinned = {"gateway_id": device, "port": "rs485", "unit_id": 9} | changes
            denied(line485 + "/exchange", read, "meteor_line_changed", modbus.get_request(),
                   expected_line=pinned)

        async with connect(f"wss://{relay[1]}/device/v1/connect", ssl=client,
                           subprotocols=["meteor.gateway.v1"], proxy=None, open_timeout=4) as ws:
            await ws.send(packet("hello", {
                "device_id": device, "serial": serial, "model": "ognivo-puls-g1", "boot_id": str(uuid4()),
                "hw_revision": "bench-1", "fw_version": "0.1.13", "supported_versions": [1],
                "ports": ["rs232", "rs485"], "capabilities": [], "config_revision": 0,
            }))
            sid = (await receive(ws))["session_id"]
            await ws.send(packet("heartbeat", {"status": report}, sid))
            assert (await receive(ws))["type"] == "status"
            sim = asyncio.create_task(simulator(ws, sid))
            try:
                modbus_line, transparent_line = await asyncio.gather(
                    RelayConnection.connect(origin, imei, None, read, tls),
                    resolve(SimpleNamespace(device_imei=imei, custom_id=rs232_id, is_server_mode=False)),
                )
                assert modbus_line.key == f"{imei}-{rs485_id}"
                assert modbus_line.gateway["unit_id"] == 9 and modbus_line.gateway["gateway_link"] == "online"
                assert transparent_line.gateway["unit_id"] is None
                registers = RegisterGroup()
                registers.append(Register(0, DataType.UNSIGNED_SHORT, 4, "bench-temp", multiplier=0.1))
                registers.append(Register(1, DataType.UNSIGNED_SHORT, 4, "bench-rh", multiplier=0.1))
                driver, sender = ModbusDriver(), RequestSender(transparent_line)
                (values, code), response = await asyncio.gather(
                    driver.read(modbus_line, 9, [registers]), sender.send(RawFixture()),
                )
                assert code is SurveyStatus.SUCCESS and [value.value for value in values] == [23.5, 53.6], (values, code)
                assert response == b"bench-value\r"
                with patch.object(survey, "get_connection", resolve):
                    values, code = await survey.survey_service.controller_survey(
                        job, (get_register_from_schema(register, request=job) for register in job.registers),
                    )
                assert code is SurveyStatus.SUCCESS and [value.value for value in values] == [23.5, 53.6]
                try:
                    await sender.send(RawFixture())
                except ExchangeError as error:
                    assert str(error) == "unknown_outcome"
                else:
                    raise AssertionError("ожидался неподтверждённый результат RS-232")
                assert transparent_line.last_outcome == "unknown_outcome"
                assert (await transparent_line.status())["gateway_link"] == "online"
                missing = await asyncio.wait_for(driver.read(modbus_line, 9, [registers]), 20)
                assert missing == ([], SurveyStatus.CONTROLLER_NOT_ONLINE), missing
                assert (await modbus_line.status())["gateway_link"] == "online"
            finally:
                sim.cancel()
                try:
                    await sim
                except asyncio.CancelledError:
                    pass
                finally:
                    await ws.close()
        for _ in range(20):
            if (await modbus_line.status())["gateway_link"] == "offline":
                break
            await asyncio.sleep(0.05)
        assert not modbus_line.is_alive()
        assert await resolve(job) is None
        assert await driver.read(modbus_line, 9, [registers]) == ([], SurveyStatus.MODEM_NOT_ONLINE)
        assert not any(expected.values())
    finally:
        process.terminate()
        process.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("relay", type=Path)
    parser.add_argument("--terminal-root", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        asyncio.run(scenario(Path(folder), args.relay.resolve(), args.terminal_root.resolve()))
    print("METEOR terminal: decoded polling task, RTU registers, RS-232, route policies and offline checks passed")
