"""Проверка выбора маршрута terminal перед обращением к relay."""

from pathlib import Path
import ssl
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from meteor_exchange import ExchangeError
from meteor_terminal import RelayRoute, RelayRoutes


DEVICE = "e7d5931d-46ea-451a-be17-159db328a404"
IMEI = "900000000123456"


class TerminalRouteTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "token").write_text("test.jwt.token\n")
        self.fields = {
            "device_imei": IMEI, "gateway_id": DEVICE, "port": "rs485",
            "unit_id": 9, "token_file": "token",
        }
        self.context = ssl.create_default_context()
        self.route = RelayRoute.load(self.fields, self.root)
        self.routes = RelayRoutes("https://relay.test", self.context, [self.route])
        self.fallback = AsyncMock()
        self.request = SimpleNamespace(
            device_imei=IMEI, custom_id=None, is_server_mode=False, slave_id=9,
        )

    async def test_exact_route_carries_pin_and_uses_the_token_file(self):
        connection = SimpleNamespace(is_alive=lambda: True)
        with patch("meteor_terminal.RelayConnection.connect", return_value=connection) as connect:
            self.assertIs(await self.routes.resolve(self.request, self.fallback), connection)
            connect.assert_awaited_once_with(
                "https://relay.test", IMEI, "00000000000000000", "test.jwt.token", self.context,
                is_server_mode=False, expected_line={"gateway_id": DEVICE, "port": "rs485", "unit_id": 9},
            )
        self.fallback.assert_not_called()

    async def test_unmatched_mode_and_custom_id_preserve_legacy_routing(self):
        for key, value in (("custom_id", "another-line"), ("is_server_mode", True)):
            request = SimpleNamespace(**(vars(self.request) | {key: value}))
            result = await self.routes.resolve(request, self.fallback)
            self.assertEqual(result, self.fallback.return_value)
            self.fallback.assert_awaited_with(request)

    async def test_bound_route_stays_unavailable_without_falling_back(self):
        with patch("meteor_terminal.RelayConnection.connect", side_effect=ConnectionError):
            self.assertIsNone(await self.routes.resolve(self.request, self.fallback))
        with patch("meteor_terminal.RelayConnection.connect", side_effect=ExchangeError("meteor_line_changed")):
            with self.assertRaisesRegex(ExchangeError, "meteor_line_changed"):
                await self.routes.resolve(self.request, self.fallback)
        self.fallback.assert_not_called()

    async def test_wrong_unit_is_rejected_before_network_access(self):
        self.request.slave_id = 1
        with patch("meteor_terminal.RelayConnection.connect") as connect:
            with self.assertRaisesRegex(ExchangeError, "unit_not_permitted"):
                await self.routes.resolve(self.request, self.fallback)
            connect.assert_not_called()
        self.fallback.assert_not_called()

    def test_duplicate_paths_and_invalid_tls_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            RelayRoutes("https://relay.test", self.context, [self.route, self.route])
        with self.assertRaisesRegex(ValueError, "verified TLS"):
            RelayRoutes("http://relay.test", self.context, [self.route])
        with self.assertRaisesRegex(ValueError, "unit ID"):
            RelayRoute.load(self.fields | {"port": "rs232"}, self.root)
