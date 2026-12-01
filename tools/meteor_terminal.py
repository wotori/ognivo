"""Разрешение явно привязанных маршрутов terminal через Ognivo relay."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import json
from pathlib import Path
import ssl
from uuid import UUID

from meteor_exchange import ExchangeError, RelayConnection, registered_route, validate_origin


@dataclass(frozen=True)
class RelayRoute:
    imei: str
    custom_id: str
    server_mode: bool
    gateway_id: str
    port: str
    unit_id: int | None
    token_file: Path

    @classmethod
    def load(cls, fields, directory):
        imei, custom_id = registered_route(fields["device_imei"], fields.get("custom_id"))
        server_mode = fields.get("is_server_mode", False)
        port, unit = fields["port"], fields.get("unit_id")
        if type(server_mode) is not bool or port not in ("rs232", "rs485"):
            raise ValueError("invalid Ognivo route mode or UART")
        if ((port == "rs232" and unit is not None)
                or (port == "rs485" and (type(unit) is not int or not 1 <= unit <= 247))):
            raise ValueError("invalid Ognivo route unit ID")
        gateway_id = str(UUID(fields["gateway_id"]))
        return cls(imei, custom_id, server_mode, gateway_id, port, unit, directory / fields["token_file"])


def read_token(path):
    with path.open("rb") as source:
        data = source.read(8193)
    if len(data) > 8192:
        raise ValueError("oversized relay bearer token")
    token = data.strip().decode("ascii")
    if not token or any(not 33 <= ord(char) <= 126 for char in token):
        raise ValueError("invalid relay bearer token")
    return token


class RelayRoutes:
    """Выбор HTTPS-маршрута перед штатным поиском TCP-соединения."""

    def __init__(self, origin, context, routes):
        validate_origin(origin, context)
        self.origin = origin
        self.context = context
        self.routes = {}
        for route in routes:
            key = (route.imei, route.custom_id, route.server_mode)
            if key in self.routes:
                raise ValueError("duplicate Ognivo route")
            self.routes[key] = route

    @classmethod
    def load(cls, path):
        with path.open(encoding="utf-8") as source:
            config = json.load(source)
        context = ssl.create_default_context(cafile=str(path.parent / config["ca_file"]))
        return cls(config["origin"], context, (
            RelayRoute.load(fields, path.parent) for fields in config["routes"]
        ))

    async def resolve(self, request, fallback):
        try:
            imei, custom_id = registered_route(request.device_imei, request.custom_id)
        except ValueError:
            return await fallback(request)
        route = self.routes.get((imei, custom_id, request.is_server_mode))
        if route is None:
            return await fallback(request)
        if route.unit_id is not None and str(request.slave_id) != str(route.unit_id):
            raise ExchangeError("unit_not_permitted")
        token = await asyncio.to_thread(read_token, route.token_file)
        try:
            connection = await RelayConnection.connect(
                self.origin, route.imei, route.custom_id, token, self.context,
                is_server_mode=route.server_mode,
                expected_line={"gateway_id": route.gateway_id, "port": route.port, "unit_id": route.unit_id},
            )
        except ConnectionError:
            return None
        return connection if connection.is_alive() else None
