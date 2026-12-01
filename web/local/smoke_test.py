"""Exercise the production React assets under the device CSP with a simulated HTTPS API."""
import json
import os
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import sync_playwright

ASSETS = Path(__file__).resolve().parents[1] / "dist-local"
SUPPORT = json.loads((ASSETS.parents[1] / "tests" / "fixtures" / "support-report.json").read_text())
SUPPORT["startup"] = {"ethernet_address_ms": 750, "clock": {
    "ready_ms": 1020, "source": "signed", "server_position": 2}, "relay_online_ms": 1470}
FILES = {"index.html", "app.js", "style.css"}
CSP = "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
PORT = {"state": "idle", "rx_bytes": 8, "tx_bytes": 9, "timeouts": 0}
CONFIG = {
    "schema_version": 1,
    "network": {"ethernet": {"mode": "dhcp"}},
    "relay": {"policy": "mtls", "endpoints": ["wss://relay.test/device/v1/connect"]},
    "ports": {
        port: {"mode": mode, "baud_rate": 9600, "data_bits": 8, "parity": "none",
               "stop_bits": 1, "allowed_unit_ids": [3, 6]}
        for port, mode in [("rs232", "raw"), ("rs485", "modbus_gateway")]
    },
}
LINE_OVERRIDE = {
    "rx": {"baud_rate": 9600, "data_bits": 8, "parity": "none", "stop_bits": 1},
    "tx": {"baud_rate": 19200, "data_bits": 7, "parity": "even", "stop_bits": 2},
}
SERIAL_NUMBER = 0xFEDCBA98
CUSTOM_ID = "AABBCCDDEEFF00112233445566778899"
SERIAL_PREAMBLE = SERIAL_NUMBER.to_bytes(4, "little").hex() + CUSTOM_ID + "00" * 16
RESERVE_PROFILES = [
    {"enabled": False, "port": "rs485", "protocol": "modbus_tcp",
     "transport": {"mode": "client", "addresses": [{"host": f"reserve-{index}.test", "port": 4201}]}}
    for index in range(2, 9)
]
RESERVE_PROFILES[-1].update(port="rs232", protocol="raw_monitor", identification_hex="01a2")
STATUS = {
    "serial": "G1-REACT", "fw_version": "0.1.12", "active_slot": "ota_0",
    "link": "online", "time_quality": "trusted", "ports": {"rs232": PORT, "rs485": PORT},
    "tcp_connections": ["online", "listening", "connecting"],
    "uplink": "ethernet",
    "tcp_client_address_positions": [2, None, 1], "tcp_wake_supported": True,
    "tcp_client_uplinks": ["lte", None, "ethernet"],
    "tcp_identification_failures": [{"reason": "mismatch", "address_position": 1}, {"reason": "timeout"}, None],
}


class Handler(SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header("Content-Security-Policy", CSP)
        super().end_headers()

    def log_message(self, *_args):
        pass


def main():
    assert {file.name for file in ASSETS.iterdir()} == FILES, "Build the local React application first"
    state = {"role": None, "config": CONFIG, "revision": 0, "trial": None, "last_trial": None, "job": None}

    def mock(route):
        req = route.request
        path = req.url.split("/api/v1/")[1]

        def reply(payload=None, code=200):
            if code == 204:
                route.fulfill(status=code)
            else:
                route.fulfill(status=code, content_type="application/json", body=json.dumps(payload))

        if path == "session":
            if req.method == "POST":
                assert req.post_data_json["password"] == "bench-only"
                state["role"] = req.post_data_json["username"]
            elif req.method == "DELETE":
                assert req.headers["x-csrf-token"] == "fixture"
                state["role"] = None
                reply(code=204)
                return
            if state["role"]:
                reply({"role": state["role"], "csrf_token": "fixture",
                       "password_change_required": state.get("factory", False)})
            else:
                reply({"code": "login_required"}, 401)
            return

        assert state["role"], path
        if req.method != "GET":
            assert state["role"] == "admin" and req.headers["x-csrf-token"] == "fixture"

        if path == "admin/password":
            assert state["factory"] and req.method == "PUT"
            assert req.post_data_json == {"password": "bench new password"}
            state["role"] = None
            state["factory"] = False
            reply({"code": "login_required"}, 401)
        elif path == "status":
            reply(STATUS)
        elif path == "connections/wake":
            assert req.method == "POST" and state["role"] == "admin" and req.headers["x-csrf-token"]
            assert req.post_data_json["profile"] == 1
            assert req.post_data_json["config_revision"] == state["revision"]
            assert req.post_data_json["expires_at"]
            reply(code=204)
        elif path == "enrollment":
            if req.method == "POST":
                assert req.post_data_json == {"claim_token": "dUXn_lK-H69X6d8_QflFos5I3hNAN-Qi7dpzA8yVrJ0"}
                state["enrollment"] = "restart_required" if state.get("published") else "pending"
            reply({"state": state.get("enrollment", "required")}, 202 if req.method == "POST" else 200)
        elif path == "enrollment/restart":
            assert req.method == "POST" and state["enrollment"] == "restart_required"
            state["enrollment"] = "enrolled"
            state["role"] = None
            reply(code=204)
        elif path == "config":
            if state.get("offline"):
                route.abort()
                return
            reply({
                "active_revision": state["revision"], "active_config": state["config"],
                "trial_job_id": state["trial"]["job_id"] if state["trial"] else None,
                "trial": state["trial"], "last_trial": state["last_trial"],
            })
        elif path == "config/trials":
            assert req.headers["if-match"] == '"0"'
            state["candidate"] = req.post_data_json["config"]
            assert state["candidate"]["ports"]["rs232"]["allowed_unit_ids"] == [3, 6]
            assert state["candidate"]["ports"]["rs232"]["baud_rate"] == 19200
            assert state["candidate"]["sht30_interval_seconds"] == 30
            assert state["candidate"]["relay"]["endpoints"][-1] == "wss://backup.test/device/v1/connect"
            assert state["candidate"]["connections"][0] == {
                "enabled": True, "port": "rs232", "protocol": "raw",
                "transport": {"mode": "client", "network": "ethernet_then_lte",
                              "addresses": [{"host": "meter.test", "port": 4002}]},
                "frame": {"idle_ms": 150, "max_bytes": 256, "max_wait_ms": 1500, "delimiter_hex": "0d0a"},
                "utc_windows": [{"start_minute": 555, "end_minute": 630}],
                "identification_hex": SERIAL_PREAMBLE, "serial": LINE_OVERRIDE,
                "identification_ack": {"expected_hex": "a0b1c2", "timeout_ms": 800},
            }
            assert state["candidate"]["connections"][1:] == RESERVE_PROFILES
            state["trial"] = {
                "job_id": req.headers["idempotency-key"], "config_revision": 1,
                "state": "applying", "remaining_seconds": 90,
                "ethernet_reconnect": {"mode": "static", "address": "192.0.2.20"},
            }
            state["offline"] = True
            reply({"job_id": state["trial"]["job_id"], "state": "applying"}, 202)
        elif path == f"config/trials/{state['trial']['job_id'] if state['trial'] else ''}/confirm":
            assert state["trial"]["state"] == "awaiting_confirmation"
            state["last_trial"] = {
                "job_id": state["trial"]["job_id"], "config_revision": 1, "state": "succeeded",
            }
            state.update(config=state["candidate"], trial=None, revision=1)
            reply(state["last_trial"], 202)
        elif path == "firmware/jobs/current":
            reply(state["job"], 200 if state["job"] else 204)
        elif path == "firmware/jobs":
            assert req.post_data_json["manifest_jws"] == "signed.fixture"
            state["job"] = {
                "job_id": req.headers["idempotency-key"], "kind": "firmware_update", "state": "awaiting_image",
            }
            reply(state["job"], 202)
        elif path.endswith("/image"):
            assert state["job"]["job_id"] in path
            assert req.headers["content-type"] == "application/octet-stream"
            assert req.post_data_buffer == b"fixture-image"
            state["job"].update(state="staged", progress_percent=100)
            reply(state["job"])
        elif path.endswith("/activate"):
            assert state["job"]["job_id"] in path
            state["job"].update(state="rebooting")
            reply(state["job"], 202)
        elif path == "diagnostics":
            reply(SUPPORT["events"])
        elif path == "diagnostics/report":
            assert req.method == "GET"
            reply(SUPPORT)
        else:
            raise AssertionError(path)

    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=ASSETS))
    Thread(target=server.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{server.server_port}"
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=os.environ.get("CHROME_BIN"))
            page = browser.new_page(viewport={"width": 390, "height": 844})
            page.route("**/api/v1/**", mock)
            page.on("dialog", lambda dialog: dialog.accept())
            errors, external_requests = [], []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on("request", lambda request: external_requests.append(request.url) if not request.url.startswith(origin) else None)
            page.goto(origin)

            def submit_login(role):
                page.get_by_label("Пользователь").fill(role)
                page.get_by_label("Пароль", exact=True).fill("bench-only")
                page.get_by_role("button", name="Войти").click()

            def login(role):
                submit_login(role)
                page.get_by_text("G1-REACT").wait_for()

            state["factory"] = True
            submit_login("admin")
            page.get_by_label("Новый пароль").fill("bench new password")
            page.get_by_role("button", name="Сохранить пароль").click()
            page.get_by_text("Сеанс завершён. Войдите снова.").wait_for()
            page.get_by_role("heading", name="Вход в шлюз").wait_for()
            login("admin")
            code = page.get_by_label("Код регистрации")
            code.fill("dUXn_lK-H69X6d8_QflFos5I3hNAN-Qi7dpzA8yVrJ0")
            page.get_by_role("button", name="Зарегистрировать").click()
            page.get_by_role("button", name="Проверить сертификат").wait_for()
            state["published"] = True
            page.get_by_role("button", name="Проверить сертификат").click()
            page.get_by_role("button", name="Перезапустить шлюз").click()
            page.get_by_text("Шлюз перезапускается.", exact=False).wait_for()
            login("admin")
            assert not page.get_by_label("Код регистрации").count()
            page.get_by_role("button", name="Включить TCP 1 на 2 минуты").click()
            page.get_by_text("Временное включение TCP 1 запрошено.").wait_for()
            assert page.locator("tbody tr").count() == 2
            page.get_by_text("Подключено · Резервный адрес 2", exact=False).wait_for()
            page.get_by_text("Подключение · Основной адрес", exact=False).wait_for()
            page.get_by_text("Последний отказ · Адрес 1 · Неверное подтверждение").wait_for()
            page.get_by_text("Последний отказ · Тайм-аут подтверждения").wait_for()
            page.get_by_role("region", name="Состояние шлюза").get_by_text("Ethernet", exact=True).wait_for()
            page.get_by_role("button", name="Диагностика", exact=True).click()
            page.get_by_role("button", name="Показать журнал").click()
            page.get_by_text("Прошлая загрузка", exact=False).wait_for()
            inputs = page.get_by_role("list", name="Дискретные входы")
            inputs.get_by_text("Вход 1 · Замкнут · Переходов 1").wait_for()
            inputs.get_by_text("Вход 2 · Разомкнут · Переходов 0").wait_for()
            inputs.get_by_text("Вход 3 · Состояние неизвестно · Переходов 2").wait_for()
            with page.expect_download() as download:
                page.get_by_role("button", name="Скачать отчёт").click()
            assert download.value.suggested_filename == "ognivo-diagnostics.json"
            assert json.loads(download.value.path().read_text()) == SUPPORT
            page.get_by_role("button", name="Настройки", exact=True).click()
            page.locator('[name="ethernet.mode"]').select_option("static")
            page.locator('[name="ethernet.address"]').fill("192.0.2.20")
            page.locator('textarea[name="relay.backups"]').fill("wss://backup.test/device/v1/connect")
            page.locator('[name="rs232.baud_rate"]').fill("19200")
            page.locator('[name="sht30_interval_seconds"]').fill("30")
            page.get_by_text("Профили TCP для приборов").click()
            page.locator('[name="tcp0.mode"]').select_option("client")
            page.locator('[name="tcp0.addresses"]').fill("meter.test:4002")
            page.locator('[name="tcp0.hours"]').fill("09:15-10:30")
            page.locator('[name="tcp0.identity"]').select_option(label="Серийный номер и HEX")
            page.locator('[name="tcp0.serial_number"]').fill(str(SERIAL_NUMBER))
            page.locator('[name="tcp0.custom_id_hex"]').fill(CUSTOM_ID)
            page.locator('[name="tcp0.ack_hex"]').fill("a0b1c2")
            page.locator('[name="tcp0.ack_timeout_ms"]').fill("800")
            page.locator('[name="tcp0.max_wait_ms"]').fill("1500")
            page.locator('[name="tcp0.delimiter_hex"]').fill("0d0a")
            page.locator('[name="tcp0.network"]').select_option("ethernet_then_lte")
            page.locator('[name="tcp0.serial"]').check()
            page.locator('[name="tcp0.tx.baud_rate"]').fill("19200")
            page.locator('[name="tcp0.tx.data_bits"]').select_option("7")
            page.locator('[name="tcp0.tx.parity"]').select_option("even")
            page.locator('[name="tcp0.tx.stop_bits"]').select_option("2")
            add = page.get_by_role("button", name="Добавить профиль")
            for _ in range(5):
                add.click()
            assert add.is_hidden()
            for index in range(1, 8):
                page.locator(f'[name="tcp{index}.mode"]').select_option("client")
                page.locator(f'[name="tcp{index}.protocol"]').select_option("modbus_tcp")
                page.locator(f'[name="tcp{index}.enabled"]').uncheck()
                page.locator(f'[name="tcp{index}.addresses"]').fill(f"reserve-{index + 1}.test:4201")
            page.locator('[name="tcp7.protocol"]').select_option("raw_monitor")
            page.locator('[name="tcp7.port"]').select_option("rs232")
            page.locator('[name="tcp7.identity"]').select_option("hex")
            page.locator('[name="tcp7.identification_hex"]').fill("01a2")
            assert page.locator('[name="tcp7.max_bytes"]').is_hidden()
            with page.expect_download() as download:
                page.get_by_role("button", name="Скачать активные настройки").click()
            assert download.value.suggested_filename == "ognivo-config-r0.json"
            assert json.loads(download.value.path().read_text()) == CONFIG
            page.get_by_role("button", name="Править JSON").click()
            draft = page.get_by_label("Полная конфигурация").input_value()
            config_file = page.get_by_label("Импорт настроек из JSON")
            for data, error in (
                (b"{", "Проверьте синтаксис JSON-файла."),
                (b'{"schema_version": 2}', "Нужна полная конфигурация Ognivo с версией схемы 1."),
                (b" " * (64 * 1024 + 1), "JSON-файл должен занимать до 64 КиБ."),
                (json.dumps(CONFIG | {"connections": ["x" * 8192]}).encode(),
                 "Конфигурация превышает 8 КиБ в компактном JSON."),
            ):
                config_file.set_input_files({"name": "invalid.json", "mimeType": "application/json", "buffer": data})
                page.get_by_text(error, exact=True).wait_for()
                assert page.get_by_label("Полная конфигурация").input_value() == draft
            config_file.set_input_files({"name": "other-gateway.json", "mimeType": "application/json",
                                         "buffer": draft.encode()})
            page.get_by_text("Файл «other-gateway.json» открыт как черновик.", exact=False).wait_for()
            assert state["trial"] is None
            assert page.get_by_label("Полная конфигурация").input_value() == draft
            page.get_by_role("button", name="Применить на 90 секунд").click()
            page.get_by_text("IPv4 кандидата 192.0.2.20.", exact=False).wait_for()
            state["offline"] = False
            page.get_by_text("Шлюз применяет конфигурацию.").wait_for()
            assert page.get_by_role("button", name="Подтвердить настройки").is_disabled()
            state["trial"].update(state="awaiting_confirmation", remaining_seconds=82)
            page.reload()
            page.get_by_role("button", name="Настройки", exact=True).click()
            page.get_by_text("Осталось 82 с · кандидат 1").wait_for()
            page.get_by_text("IPv4 кандидата 192.0.2.20.", exact=False).wait_for()
            page.get_by_role("button", name="Подтвердить настройки").click()
            page.get_by_text("Настройки подтверждены.").wait_for()
            assert page.locator('[name="rs232.baud_rate"]').input_value() == "19200"
            assert page.locator('[name="sht30_interval_seconds"]').input_value() == "30"
            assert page.locator('[name="tcp0.max_wait_ms"]').input_value() == "1500"
            assert page.locator('[name="tcp0.hours"]').input_value() == "09:15–10:30"
            assert page.locator('[name="tcp0.delimiter_hex"]').input_value() == "0d0a"
            assert page.locator('[name="tcp0.network"]').input_value() == "ethernet_then_lte"
            assert page.locator('[name="tcp0.identity"]').input_value() == "serial_hex"
            assert page.locator('[name="tcp0.serial_number"]').input_value() == str(SERIAL_NUMBER)
            assert page.locator('[name="tcp0.custom_id_hex"]').input_value() == CUSTOM_ID
            assert page.locator('[name="tcp0.ack_hex"]').input_value() == "a0b1c2"
            assert page.locator('[name="tcp0.ack_timeout_ms"]').input_value() == "800"
            assert page.locator('[name="tcp0.tx.baud_rate"]').input_value() == "19200"
            assert page.locator('[name="tcp0.tx.parity"]').input_value() == "even"
            assert page.locator('[name="tcp7.addresses"]').input_value() == "reserve-8.test:4201"
            assert not page.locator('[name="tcp7.enabled"]').is_checked()
            assert page.locator('[name="tcp7.protocol"]').input_value() == "raw_monitor"
            assert page.locator('[name="tcp7.identification_hex"]').input_value() == "01a2"

            page.get_by_role("button", name="Прошивка", exact=True).click()
            page.locator('input[name="manifest"]').set_input_files({
                "name": "fixture.jws", "mimeType": "text/plain", "buffer": b"signed.fixture",
            })
            page.locator('input[name="image"]').set_input_files({
                "name": "fixture.bin", "mimeType": "application/octet-stream", "buffer": b"fixture-image",
            })
            page.get_by_role("button", name="Проверить и загрузить").click()
            page.get_by_text("Образ проверен и готов к активации").wait_for()
            page.reload()
            page.get_by_text("G1-REACT").wait_for()
            page.get_by_role("button", name="Прошивка", exact=True).click()
            page.get_by_role("button", name="Активировать и перезагрузить").click()
            page.get_by_text("Шлюз перезагружается").wait_for()
            state["job"].update(state="succeeded", applied_version="0.1.13", active_slot="ota_1")
            page.get_by_text("Версия 0.1.13 · ota_1").wait_for()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert page.evaluate("localStorage.length === 0 && sessionStorage.length === 0")
            page.get_by_role("button", name="Выйти").click()
            login("viewer")
            page.get_by_role("button", name="Настройки", exact=True).click()
            assert page.get_by_label("Импорт настроек из JSON").count() == 0
            assert page.get_by_role("button", name="Применить на 90 секунд").count() == 0
            page.get_by_role("button", name="Прошивка", exact=True).click()
            assert page.locator('input[type="file"]').count() == 0
            assert not errors, errors
            assert not external_requests, external_requests
            browser.close()
    finally:
        server.shutdown()
        server.server_close()
    print("Chromium: device CSP, configuration backup and import, trials, OTA recovery and viewer role passed")


if __name__ == "__main__":
    main()
