"""Транспорт для send/recv METEOR terminal через HTTPS relay."""
import asyncio
import base64
import json
import re
import secrets
import ssl
import struct
import urllib.error
import urllib.parse
import urllib.request
import uuid


def crc16(data):
    crc=0xffff
    for byte in data:
        crc^=byte
        for _ in range(8):
            crc=(crc>>1)^0xa001 if crc&1 else crc>>1
    return crc.to_bytes(2,"little")


def exchange_rtu(base_url,device_id,rtu,token,ssl_context):
    if not base_url.startswith("https://") or len(rtu)!=8 or rtu[0]!=1 or rtu[1] not in (1,2,3,4) or crc16(rtu[:-2])!=rtu[-2:]:
        raise ValueError("invalid RTU read or relay")
    tid=secrets.randbelow(65536)
    payload=struct.pack(">HHH",tid,0,6)+rtu[:-2]
    path=f"/api/v1/devices/{uuid.UUID(device_id)}/ports/rs485/exchange"
    result=_request(base_url,path,token,ssl_context,payload)
    reply=base64.b64decode(result["data_b64"],validate=True)
    if len(reply)<9 or reply[:4]!=payload[:4] or int.from_bytes(reply[4:6],"big")!=len(reply)-6 or reply[6]!=rtu[0] or reply[7] not in (rtu[1],rtu[1]|128):
        raise ValueError("unmatched Modbus response")
    return reply[6:]+crc16(reply[6:])


class ExchangeError(RuntimeError):
    """Обмен завершился без подтверждённого результата прибора."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def validate_origin(base_url, context):
    parts = urllib.parse.urlsplit(base_url)
    if (parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.port == 0
            or parts.path not in {"", "/"} or parts.query or parts.fragment
            or not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED):
        raise ValueError("relay requires an HTTPS origin and verified TLS")


DEFAULT_CUSTOM_ID = "00000000000000000"


def registered_route(device_imei, custom_id):
    line = DEFAULT_CUSTOM_ID if custom_id is None else custom_id
    for value, maximum in ((device_imei, 32), (line, 64)):
        if (not isinstance(value, str) or value in {".", ".."}
                or not re.fullmatch(rf"[A-Za-z0-9_.-]{{1,{maximum}}}", value)):
            raise ValueError("invalid registered METEOR route")
    return device_imei, line


def _request(base_url, path, token, context, data=None, *, expected_line=None):
    validate_origin(base_url, context)
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
        body = {"data_b64": base64.b64encode(data).decode("ascii")}
        if expected_line is not None:
            body["expected_line"] = expected_line
        data = json.dumps(body).encode()
    request = urllib.request.Request(base_url.rstrip("/") + path, data=data, headers=headers)
    opener = urllib.request.build_opener(_NoRedirect(), urllib.request.HTTPSHandler(context=context))
    try:
        with opener.open(request, timeout=15) as response:
            body = response.read(4097)
    except urllib.error.HTTPError as error:
        with error:
            try:
                problem = json.loads(error.read(4096))
                code = problem.get("code") if isinstance(problem, dict) else None
            except (ValueError, UnicodeError):
                code = None
        if isinstance(code, str) and code in {"offline", "session_closed"}:
            raise ConnectionError(code) from None
        raise ExchangeError(code if isinstance(code, str) else f"relay HTTP {error.code}") from None
    except (OSError, urllib.error.URLError) as error:
        raise ConnectionError("relay is unreachable") from error
    if len(body) > 4096:
        raise ExchangeError("relay response exceeds limit")
    try:
        result = json.loads(body)
    except (ValueError, UnicodeError) as error:
        raise ExchangeError("invalid relay response") from error
    if not isinstance(result, dict):
        raise ExchangeError("invalid relay response")
    return result


class RelayConnection:
    """Подключение с контрактом IConnection для одного задания terminal."""

    def __init__(self, base_url, device_imei, custom_id, token, ssl_context, *,
                 is_server_mode=False, expected_line=None):
        self.imei, self.custom_id = registered_route(device_imei, custom_id)
        self.key = f"{self.imei}-{self.custom_id}"
        self.signal_strength = None
        self.modem_status_fields = {}
        route = "/".join(urllib.parse.quote(field, safe="") for field in (self.imei, self.custom_id))
        self._path = f"/api/v1/meteor/lines/{route}"
        self._query = f"?is_server_mode={'true' if is_server_mode else 'false'}"
        self._base_url = base_url
        self._token = token
        self._context = ssl_context
        self._expected_line = dict(expected_line) if expected_line is not None else None
        self._pending = None
        self._data = b""
        self._closed = False
        self.gateway = None
        self.last_outcome = None

    @classmethod
    async def connect(cls, *args, **kwargs):
        connection = cls(*args, **kwargs)
        await connection.status()
        return connection

    async def status(self):
        line = await asyncio.to_thread(
            _request, self._base_url, self._path + self._query, self._token, self._context,
        )
        if self._expected_line is not None and any(
            key not in line or line[key] != value for key, value in self._expected_line.items()
        ):
            await self.close()
            raise ExchangeError("meteor_line_changed")
        self.gateway = line
        return line

    def is_alive(self):
        return not self._closed and self.gateway is not None and self.gateway.get("gateway_link") == "online"

    async def send(self, data):
        if not self.is_alive():
            raise ConnectionError("gateway is offline")
        if self._pending is not None or self._data:
            raise ExchangeError("previous response has not been consumed")
        if not 1 <= len(data) <= 256:
            raise ValueError("serial frame must contain 1 to 256 bytes")
        self.last_outcome = None
        self._pending = asyncio.create_task(asyncio.to_thread(
            _request, self._base_url, self._path + "/exchange" + self._query,
            self._token, self._context, bytes(data), expected_line=self._expected_line,
        ))

    async def recv(self, buffsize):
        if buffsize < 1:
            raise ValueError("positive receive size required")
        if self._pending is not None:
            try:
                reply = await self._pending
            except asyncio.CancelledError:
                # После отмены исходная HTTP-операция может ещё выполняться.
                self._closed = True
                self.last_outcome = "unknown_outcome"
                raise
            except ConnectionError:
                self._closed = True
                self.last_outcome = "connection_error"
                raise
            except ExchangeError:
                self.last_outcome = "relay_error"
                raise
            finally:
                self._pending = None
            outcome = reply.get("outcome")
            payload = reply.get("data_b64")
            if outcome == "unknown_outcome" and payload is None:
                self.last_outcome = outcome
                if self.gateway["port"] == "rs232":
                    # Повтор прозрачной команды может повторить действие прибора.
                    raise ExchangeError(outcome)
                return b""
            if outcome != "reply" or not isinstance(payload, str):
                raise ExchangeError("invalid relay exchange result")
            try:
                self._data = base64.b64decode(payload, validate=True)
            except ValueError as error:
                raise ExchangeError("invalid reply encoding") from error
            if not 1 <= len(self._data) <= 256:
                self._data = b""
                raise ExchangeError("invalid reply length")
            self.last_outcome = outcome
        chunk, self._data = self._data[:buffsize], self._data[buffsize:]
        return chunk

    async def close(self, *args, **kwargs):
        self._closed = True
        self._data = b""
        if self._pending is not None:
            self._pending.cancel()
            await asyncio.gather(self._pending, return_exceptions=True)
            self._pending = None
