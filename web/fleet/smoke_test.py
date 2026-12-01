"""Run the production Fleet bundle with same-origin simulated BFF/Fleet endpoints."""
import json
import os
from datetime import datetime, timezone
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit
from uuid import UUID

from playwright.sync_api import sync_playwright

ASSETS = Path(__file__).resolve().parents[1] / "dist-fleet"
SUPPORT = json.loads((ASSETS.parents[1] / "tests" / "fixtures" / "support-report.json").read_text())
ID = "12345678-0000-4000-8000-000000000001"
SECOND_ID = "12345678-0000-4000-8000-000000000002"
OLD_ID = "12345678-0000-4000-8000-000000000003"
SCOPES = ["gateway.read", "gateway.configure", "gateway.update", "gateway.diagnose"]
PORT = {"state": "idle", "rx_bytes": 8, "tx_bytes": 9, "timeouts": 0}
CONFIG = {
    "schema_version": 1,
    "network": {"ethernet": {"mode": "dhcp"}},
    "relay": {"policy": "mtls", "endpoints": ["wss://relay.test/device/v1/connect"]},
    "ports": {
        port: {"mode": mode, "baud_rate": 9600, "data_bits": 8, "parity": "none", "stop_bits": 1}
        for port, mode in [("rs232", "raw"), ("rs485", "modbus_gateway")]
    },
}


class Handler(SimpleHTTPRequestHandler):
    def translate_path(self, path):
        return super().translate_path(path.removeprefix("/console"))

    def end_headers(self):
        self.send_header("Content-Security-Policy", "default-src 'self'; object-src 'none'; script-src 'self'; style-src 'self'")
        super().end_headers()

    def log_message(self, *_args):
        pass


def main():
    assert {asset.name for asset in ASSETS.iterdir()} == {"index.html", "app.js", "style.css"}
    state = {
        "scopes": None, "active": 2, "desired": 5, "online": True,
        "config": CONFIG, "candidate": CONFIG, "trial": None, "last_trial": None,
    }
    jobs = []
    writes = []

    def status(device_id=ID):
        return {
            "device_id": device_id, "serial": "G1-PLANT" if device_id == ID else "G1-WAREHOUSE",
            "fw_version": "0.1.12", "hw_revision": "s3-eth-m", "active_slot": "ota_0",
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "link": "online" if state["online"] else "offline",
            "time_quality": "trusted", "ports": {"rs232": PORT, "rs485": PORT},
        }

    def mock(route):
        request = route.request
        parsed = urlsplit(request.url)
        path = parsed.path.removeprefix("/api/v1/")
        cursor = parse_qs(parsed.query).get("cursor", [None])[0]

        def reply(payload=None, code=200, headers=None):
            if code == 204:
                route.fulfill(status=204)
            else:
                route.fulfill(status=code, content_type="application/json", body=json.dumps(payload), headers=headers)

        if path == "console/session":
            if state["scopes"] is None:
                reply({"code": "login_required"}, 401)
            else:
                reply({
                    "display_name": "Оператор", "organization": "Стенд",
                    "scopes": state["scopes"], "csrf_token": "fixture",
                })
            return

        assert state["scopes"] is not None
        if request.method != "GET":
            assert request.headers["x-csrf-token"] == "fixture"
        if path == "console/logout":
            state["scopes"] = None
            reply(code=204)
            return

        if path == "devices":
            reply({"items": [status(SECOND_ID) if cursor else status()], "next_cursor": None if cursor else ID})
            return

        path = path.removeprefix(f"devices/{ID}")
        if path == "":
            reply(status())
        elif path == "/config" and request.method == "GET":
            trial = state["trial"]
            reply({
                "desired_revision": state["desired"], "desired_config": state["candidate"],
                "reported": {
                    "active_revision": state["active"], "active_config": state["config"],
                    "trial_job_id": trial["job_id"] if trial else None,
                    "trial": trial, "last_trial": state["last_trial"],
                },
            }, headers={"etag": f'"{state["desired"]}"'})
        elif path == "/config":
            assert "gateway.configure" in state["scopes"]
            assert request.headers["if-match"] == '"5"'
            key = request.headers["idempotency-key"]
            UUID(key)
            body = request.post_data_json
            assert body["base_revision"] == 2
            assert body["config"]["ports"]["rs232"]["baud_rate"] == 19200
            writes.append((key, request.post_data))
            if len(writes) == 1:
                reply({"code": "busy"}, 503)
                return
            assert writes[-1] == writes[0]
            state["candidate"] = body["config"]
            state["desired"] = 6
            state["trial"] = {
                "job_id": key, "config_revision": 3, "state": "applying", "remaining_seconds": 90,
            }
            job = {"job_id": key, "kind": "config", "state": "applying"}
            jobs.insert(0, job)
            reply(job, 202)
        elif path == "/commands":
            body = request.post_data_json
            if body["kind"] == "diagnostics.collect":
                assert "gateway.diagnose" in state["scopes"]
                job = {"job_id": request.headers["idempotency-key"], "kind": "diagnostics", "state": "succeeded"}
                jobs.insert(0, job | SUPPORT)
                reply(job, 202)
                return
            assert "gateway.configure" in state["scopes"]
            assert state["online"] and state["trial"]["state"] == "awaiting_confirmation"
            assert body["kind"] == "config.confirm"
            assert body["target_job_id"] == state["trial"]["job_id"]
            assert body["config_revision"] == 3
            state.update(config=state["candidate"], active=3, last_trial={
                **state["trial"], "state": "succeeded",
            }, trial=None)
            jobs[0].update(state="succeeded")
            job = {"job_id": request.headers["idempotency-key"], "kind": "config", "state": "succeeded"}
            jobs.insert(0, job)
            reply(job, 202)
        elif path == "/releases":
            assert "gateway.update" in state["scopes"]
            reply({"items": [{
                "release_id": "pilot-013", "version": "0.1.13", "model": "ognivo",
                "hw_revisions": ["s3-eth-m"], "channel": "pilot", "image_size": 123456,
            }]})
        elif path == "/updates":
            assert "gateway.update" in state["scopes"]
            assert request.post_data_json["release_id"] == "pilot-013"
            UUID(request.headers["idempotency-key"])
            job = {"job_id": request.headers["idempotency-key"], "kind": "firmware_update", "state": "queued"}
            jobs.insert(0, job)
            reply(job, 202)
        elif path == "/jobs":
            old = [{"job_id": OLD_ID, "kind": "diagnostics", "state": "succeeded"}]
            reply({"items": old if cursor else jobs, "next_cursor": None if cursor else OLD_ID})
        elif path.startswith("/jobs/"):
            key = path.rsplit("/", 1)[1]
            reply(next(job for job in jobs if job["job_id"] == key))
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
            errors, requests = [], []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.on("request", lambda req: requests.append(req.url))
            page.goto(f"{origin}/console/")
            assert page.get_by_role("link", name="Войти").get_attribute("href") == "/console/auth/login"
            state["scopes"] = SCOPES
            page.reload()
            page.get_by_role("button", name="Ещё устройства").click()
            page.get_by_label("Найти среди загруженных").fill("WAREHOUSE")
            page.get_by_text("G1-WAREHOUSE").wait_for()
            assert page.get_by_text("G1-PLANT").count() == 0
            page.get_by_label("Найти среди загруженных").fill("")
            page.get_by_role("link", name="G1-PLANT", exact=False).click()
            page.get_by_role("button", name="Настройки", exact=True).click()
            page.locator('[name="rs232.baud_rate"]').fill("19200")
            apply = page.get_by_role("button", name="Применить на 90 секунд")
            apply.click()
            page.get_by_text("Устройство уже выполняет работу. Повторите позже.").wait_for()
            apply.click()

            confirm = page.get_by_role("button", name="Подтвердить настройки")
            page.get_by_text("Шлюз применяет настройки.").wait_for()
            assert confirm.is_disabled()
            state["online"] = False
            state["trial"]["state"] = "awaiting_confirmation"
            page.get_by_text("Для изменения настроек нужен свежий отчёт", exact=False).wait_for()
            assert confirm.is_disabled()
            state["online"] = True
            confirm.click()
            page.get_by_text("Завершено · кандидат 3").wait_for()

            page.get_by_role("button", name="Прошивка", exact=True).click()
            firmware = page.get_by_role("region", name="Прошивка", exact=True)
            page.get_by_label("Подписанный релиз").select_option("pilot-013")
            page.get_by_role("button", name="Поставить обновление в очередь").click()
            firmware.get_by_text("Прошивка · В очереди").wait_for()
            jobs[0].update(state="receiving", progress_percent=60)
            firmware.get_by_text("Прошивка · Записывает образ").wait_for()
            assert firmware.locator("progress").get_attribute("value") == "60"
            jobs[0].update(state="succeeded", applied_version="0.1.13", active_slot="ota_1")
            firmware.get_by_text("Версия 0.1.13 · ota_1").wait_for()

            page.get_by_role("button", name="Работы", exact=True).click()
            page.get_by_role("button", name="Ещё работы").click()
            page.get_by_role("button", name="Диагностика · Завершено").wait_for()
            page.get_by_role("button", name="Состояние", exact=True).click()
            page.get_by_role("button", name="Собрать диагностику").click()
            with page.expect_download() as download:
                page.get_by_role("button", name="Скачать отчёт").click()
            assert download.value.suggested_filename == "ognivo-diagnostics.json"
            assert json.loads(download.value.path().read_text()) == SUPPORT
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert page.evaluate("localStorage.length === 0 && sessionStorage.length === 0")

            page.get_by_role("button", name="Выйти").click()
            page.get_by_role("link", name="Войти").wait_for()
            state["scopes"] = ["gateway.read"]
            page.reload()
            page.get_by_role("button", name="Настройки", exact=True).click()
            assert apply.count() == 0
            page.get_by_role("button", name="Прошивка", exact=True).click()
            assert page.get_by_role("form", name="Обновление устройства").count() == 0
            assert not errors, errors
            assert all(url.startswith(origin) for url in requests), requests
            browser.close()
    finally:
        server.shutdown()
        server.server_close()
    print("Chromium: Fleet session, pagination, role controls, revisioned retry, trial gating and OTA outcome passed")


if __name__ == "__main__":
    main()
