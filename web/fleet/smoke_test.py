"""Run the production Fleet bundle with same-origin simulated BFF/Fleet endpoints."""
import json
import os
from datetime import datetime, timezone
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit
from uuid import UUID, uuid4

from playwright.sync_api import sync_playwright

ASSETS = Path(__file__).resolve().parents[1] / "dist-fleet"
SUPPORT = json.loads((ASSETS.parents[1] / "tests" / "fixtures" / "support-report.json").read_text())
ID = "12345678-0000-4000-8000-000000000001"
SECOND_ID = "12345678-0000-4000-8000-000000000002"
OLD_ID = "12345678-0000-4000-8000-000000000003"
CAMPAIGN_JOB = "12345678-0000-4000-8000-000000000004"
SCOPES = ["gateway.read", "gateway.configure", "gateway.update", "gateway.diagnose", "gateway.enroll"]
CLAIM_TOKEN = "dUXn_lK-H69X6d8_QflFos5I3hNAN-Qi7dpzA8yVrJ0"
CSR = "-----BEGIN CERTIFICATE REQUEST-----\nZml4dHVyZQ==\n-----END CERTIFICATE REQUEST-----\n"
CERTIFICATE = "-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n"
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
        "release_digest": "ab" * 32, "changed_before_update": False, "changed_before_rollout": False,
    }
    jobs = []
    writes = []
    campaign = {}
    enrollments = []
    rotations = []

    def status(device_id=ID):
        return {
            "device_id": device_id, "serial": "G1-PLANT" if device_id == ID else "G1-WAREHOUSE",
            "fw_version": "0.1.12", "hw_revision": "s3-eth-m", "active_slot": "ota_0",
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "link": "online" if state["online"] else "offline",
            "time_quality": "trusted", "ports": {"rs232": PORT, "rs485": PORT},
            "tcp_connections": ["online", "listening", "connecting"],
            "uplink": "lte",
            "tcp_client_address_positions": [2, None, 1], "tcp_wake_supported": True,
            "tcp_client_uplinks": ["lte", None, "ethernet"],
            "tcp_identification_failures": [{"reason": "mismatch", "address_position": 1}, {"reason": "timeout"}, None],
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

        if path == "rollouts" and request.method == "GET":
            assert "gateway.update" in state["scopes"]
            reply({"items": [campaign] if campaign else [], "next_cursor": None})
            return
        if path == "rollouts":
            assert "gateway.update" in state["scopes"]
            submitted = request.post_data_json
            assert submitted["release_id"] == "pilot-013" and submitted["waves"] == [[ID], [SECOND_ID]]
            assert submitted["expected_sha256"] == state["release_digest"]
            if not state["changed_before_rollout"]:
                state.update(release_digest="cd" * 32, changed_before_rollout=True)
                reply({"code": "release_digest_mismatch"}, 409)
                return
            assert datetime.fromisoformat(submitted["expires_at"].replace("Z", "+00:00")) > datetime.now(timezone.utc)
            key = request.headers["idempotency-key"]
            UUID(key)
            created = datetime.now(timezone.utc).isoformat()
            campaign.update(rollout_id=key, release_id="pilot-013", version="0.1.13", active_wave=1,
                            state="running", created_at=created, waves=[
                                {"wave": 1, "devices": [{"device_id": ID, "serial": "G1-PLANT", "job_id": CAMPAIGN_JOB,
                                                        "state": "queued", "confirmed": False}]},
                                {"wave": 2, "devices": [{"device_id": SECOND_ID, "serial": "G1-WAREHOUSE", "job_id": None,
                                                        "state": "held", "confirmed": False}]}],
                            audit=[{"action": "create", "actor": "operator", "at": created, "wave": 1}])
            reply(campaign, 202)
            return
        if path.startswith("rollouts/"):
            assert "gateway.update" in state["scopes"] and campaign
            assert path.split("/")[1] == campaign["rollout_id"]
            if request.method == "GET":
                reply(campaign)
            elif path.endswith("/advance"):
                assert campaign["state"] == "awaiting_approval" and request.post_data_json["wave"] == 2
                UUID(request.headers["idempotency-key"])
                campaign.update(active_wave=2, state="running")
                campaign["waves"][1]["devices"][0].update(state="queued", job_id=OLD_ID)
                campaign["audit"].append({"action": "advance", "actor": "operator", "at": campaign["created_at"], "wave": 2})
                reply(campaign, 202)
            elif path.endswith("/cancel"):
                UUID(request.headers["idempotency-key"])
                campaign.update(state="cancelled")
                campaign["waves"][1]["devices"][0].update(state="cancelled")
                campaign["audit"].append({"action": "cancel", "actor": "operator", "at": campaign["created_at"], "wave": None})
                reply(campaign, 202)
            else:
                raise AssertionError(path)
            return

        path = path.removeprefix(f"devices/{ID}")
        if path == "":
            reply(status())
        elif path == "/enrollments":
            assert "gateway.enroll" in state["scopes"]
            if request.method == "GET":
                reply({"items": enrollments})
            else:
                assert request.method == "POST"
                assert not any(item["state"] in {"unclaimed", "pending"} for item in enrollments)
                expiry = request.post_data_json["expires_at"]
                now = datetime.now(timezone.utc)
                assert 0 < (datetime.fromisoformat(expiry.replace("Z", "+00:00")) - now).total_seconds() <= 1800
                claim = {"enrollment_id": str(uuid4()), "state": "unclaimed", "expires_at": expiry,
                         "created_at": now.isoformat(), "created_by": "tech", "issued_at": None,
                         "revoked_at": None, "issued_by": None, "revoked_by": None}
                enrollments.insert(0, claim)
                reply({"enrollment_id": claim["enrollment_id"], "claim_token": CLAIM_TOKEN, "expires_at": expiry}, 201)
        elif path.startswith("/enrollments/"):
            assert "gateway.enroll" in state["scopes"]
            claim_id = path.split("/")[2]
            claim = next(item for item in enrollments if item["enrollment_id"] == claim_id)
            if request.method == "GET":
                assert claim["state"] == "pending"
                reply({**claim, "csr_pem": CSR})
            elif request.method == "DELETE":
                claim.update(state="revoked", revoked_at=datetime.now(timezone.utc).isoformat(), revoked_by="tech")
                reply(code=204)
            else:
                assert request.method == "PUT" and path.endswith("/certificate")
                assert claim["state"] == "pending"
                assert request.post_data_json == {"client_certificate_pem": CERTIFICATE, "issuer_chain_pem": ""}
                if not state.get("pinned"):
                    reply({"code": "enrollment_certificate_not_pinned"}, 409)
                    return
                claim.update(state="issued", issued_at=datetime.now(timezone.utc).isoformat(), issued_by="tech")
                reply({**claim, "csr_pem": CSR})
        elif path == "/certificate-rotations":
            assert "gateway.enroll" in state["scopes"]
            if state.get("rotation_disabled"):
                reply({}, 404)
            elif request.method == "GET":
                reply({"items": rotations})
            else:
                assert request.method == "POST" and state["online"]
                assert not any(item["state"] in {"awaiting_csr", "awaiting_certificate", "ready"} for item in rotations)
                expiry = request.post_data_json["expires_at"]
                now = datetime.now(timezone.utc)
                assert 3 * 3600 < (datetime.fromisoformat(expiry.replace("Z", "+00:00")) - now).total_seconds() <= 4 * 3600
                rotation = {
                    "rotation_id": str(uuid4()), "state": "awaiting_csr", "expires_at": expiry,
                    "created_at": now.isoformat(), "created_by": "rotation-operator",
                    "previous_certificate_sha256": "12" * 32, "candidate_certificate_sha256": None,
                    "issued_at": None, "issued_by": None, "confirmed_at": None,
                    "promoted_at": None,
                    "cancelled_at": None, "cancelled_by": None,
                }
                rotations.insert(0, rotation)
                reply(rotation, 201)
        elif path.startswith("/certificate-rotations/"):
            assert "gateway.enroll" in state["scopes"]
            rotation = next(item for item in rotations if item["rotation_id"] == path.split("/")[2])
            if request.method == "GET":
                assert rotation["state"] == "awaiting_certificate"
                reply({**rotation, "csr_pem": CSR})
            elif request.method == "DELETE":
                assert rotation["state"] in {"awaiting_csr", "awaiting_certificate", "ready"}
                rotation.update(state="cancelled", cancelled_at=datetime.now(timezone.utc).isoformat(),
                                cancelled_by="rotation-cancelled-by")
                reply(code=204)
            else:
                assert request.method == "PUT" and path.endswith("/certificate")
                assert rotation["state"] == "awaiting_certificate"
                assert request.post_data_json == {"client_certificate_pem": CERTIFICATE, "issuer_chain_pem": CERTIFICATE}
                if not state.get("rotation_pinned"):
                    reply({"code": "rotation_overlap_required"}, 409)
                    return
                rotation.update(state="ready", issued_at=datetime.now(timezone.utc).isoformat(),
                                issued_by="rotation-issuer", candidate_certificate_sha256="ab" * 32)
                reply({**rotation, "csr_pem": CSR})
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
            assert body["config"]["connections"][0]["transport"]["network"] == "lte_then_ethernet"
            assert body["config"]["connections"][0]["utc_windows"] == [
                {"start_minute": 495, "end_minute": 525}, {"start_minute": 1410, "end_minute": 60},
            ]
            assert "utc_hours" not in body["config"]["connections"][0]
            assert body["config"]["connections"][0]["frame"] == {
                "idle_ms": 150, "max_bytes": 256, "max_wait_ms": 1500, "delimiter_hex": "0d0a",
            }
            assert body["config"]["connections"][0]["serial"] == {
                "rx": {"baud_rate": 9600, "data_bits": 8, "parity": "none", "stop_bits": 1},
                "tx": {"baud_rate": 4800, "data_bits": 7, "parity": "odd", "stop_bits": 2},
            }
            assert body["config"]["connections"][1] == {
                "enabled": True, "port": "rs232", "protocol": "raw_monitor",
                "transport": {"mode": "client", "addresses": [{"host": "observer.test", "port": 4202}]},
                "identification_hex": "01a2",
                "identification_ack": {"expected_hex": "a0b1c2", "timeout_ms": 800},
            }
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
            if body["kind"] == "connection.wake":
                assert "gateway.configure" in state["scopes"] and state["online"]
                assert body["profile"] == 1 and body["config_revision"] == state["active"] and body["expires_at"]
                job = {"job_id": request.headers["idempotency-key"], "kind": "connection", "state": "succeeded"}
                jobs.insert(0, job)
                reply(job, 202)
                return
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
                "release_id": "pilot-013", "version": "0.1.13", "model": "ognivo-puls-g1",
                "hw_revisions": ["s3-eth-m"], "channel": "pilot", "image_size": 123456,
                "sha256": state["release_digest"], "secure_version": 0,
            }]})
        elif path == "/updates":
            assert "gateway.update" in state["scopes"]
            assert request.post_data_json["release_id"] == "pilot-013"
            assert request.post_data_json["expected_sha256"] == state["release_digest"]
            if not state["changed_before_update"]:
                state.update(release_digest="bc" * 32, changed_before_update=True)
                reply({"code": "release_digest_mismatch"}, 409)
                return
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
            state["online"] = False
            page.get_by_role("button", name="Регистрация", exact=True).click()
            page.get_by_role("button", name="Выдать код регистрации").click()
            secret = page.get_by_label("Код для шлюза")
            secret.wait_for()
            assert secret.input_value() == CLAIM_TOKEN
            page.get_by_role("button", name="Отозвать код").click()
            page.get_by_text("Код отозван.", exact=False).first.wait_for()
            assert not secret.count()
            page.get_by_role("button", name="Выдать код регистрации").click()
            secret.wait_for()
            claim = enrollments[0]
            claim["state"] = "pending"
            page.get_by_role("button", name="Обновить заявки").click()
            with page.expect_download() as csr_download:
                page.get_by_role("button", name="Скачать CSR").click()
            assert csr_download.value.suggested_filename == f"ognivo-{claim['enrollment_id']}.csr.pem"
            assert csr_download.value.path().read_text() == CSR
            certificate_input = page.get_by_label("Сертификат шлюза (PEM)")
            certificate_input.set_input_files({"name": "mistake.pem", "mimeType": "application/x-pem-file",
                                               "buffer": b"-----BEGIN PRIVATE KEY-----\nZml4dHVyZQ==\n-----END PRIVATE KEY-----"})
            publish = page.get_by_role("button", name="Опубликовать сертификат")
            publish.click()
            page.get_by_text("Выберите один сертификат шлюза", exact=False).wait_for()
            certificate_input.set_input_files({"name": "gateway.pem", "mimeType": "application/x-pem-file",
                                               "buffer": CERTIFICATE.encode()})
            publish.click()
            page.get_by_role("alert").filter(has_text="Добавьте отпечаток выданного сертификата").wait_for()
            state["pinned"] = True
            publish.click()
            page.get_by_text("Сертификат опубликован. Отправьте", exact=False).wait_for()
            assert secret.input_value() == CLAIM_TOKEN
            page.get_by_role("button", name="Скрыть код").click()
            assert not secret.count()
            assert page.evaluate("localStorage.length === 0 && sessionStorage.length === 0")
            state["rotation_disabled"] = True
            page.get_by_role("button", name="Ротация сертификата", exact=True).click()
            rotation_panel = page.get_by_role("region", name="Ротация сертификата")
            rotation_panel.get_by_text("На этом сервере ротация сертификатов отключена.").wait_for()
            state["rotation_disabled"] = False
            rotation_panel.get_by_role("button", name="Обновить ротации").click()
            rotation_start = rotation_panel.get_by_role("button", name="Начать ротацию")
            rotation_panel.get_by_text("Для запуска ротации дождитесь свежего отчёта от шлюза.").wait_for()
            assert rotation_start.is_disabled()
            state["online"] = True
            rotation_start.click()
            rotation_panel.get_by_text("Ожидает CSR от шлюза", exact=False).wait_for()
            rotation_panel.get_by_role("button", name="Отменить ротацию").click()
            rotation_panel.get_by_text("rotation-cancelled-by", exact=False).wait_for()
            rotation_start.click()
            rotation_panel.get_by_text("Ожидает CSR от шлюза", exact=False).wait_for()
            active_rotation = rotations[0]
            active_rotation["state"] = "awaiting_certificate"
            rotation_panel.get_by_role("button", name="Обновить ротации").click()
            with page.expect_download() as rotation_csr:
                rotation_panel.get_by_role("button", name="Скачать CSR").click()
            assert rotation_csr.value.suggested_filename == f"ognivo-{active_rotation['rotation_id']}.csr.pem"
            assert rotation_csr.value.path().read_text() == CSR
            pem_file = {"name": "certificate.pem", "mimeType": "application/x-pem-file", "buffer": CERTIFICATE.encode()}
            rotation_panel.get_by_label("Сертификат шлюза (PEM)").set_input_files(pem_file)
            rotation_panel.get_by_label("Промежуточная цепочка (PEM)").set_input_files(pem_file)
            rotation_publish = rotation_panel.get_by_role("button", name="Опубликовать сертификат")
            rotation_publish.click()
            rotation_panel.get_by_role("alert").filter(has_text="одновременно допущены оба отпечатка").wait_for()
            state["rotation_pinned"] = True
            rotation_publish.click()
            rotation_panel.get_by_text("Ожидает подтверждения шлюза", exact=False).wait_for()
            rotation_panel.get_by_text("Сохраните допуск обоих отпечатков", exact=False).wait_for()
            assert rotation_panel.get_by_text("ab" * 32, exact=True).is_visible()
            assert rotation_panel.get_by_text("rotation-issuer", exact=False).is_visible()
            assert rotation_panel.get_by_text("Допуск прежнего отпечатка можно снять", exact=False).count() == 0
            active_rotation.update(state="confirmed", confirmed_at=datetime.now(timezone.utc).isoformat())
            rotation_panel.get_by_text("Проба сертификата подтверждена", exact=False).wait_for()
            rotation_panel.get_by_text("Пробный сеанс подтверждён. Сохраните допуск", exact=False).wait_for()
            assert rotation_panel.get_by_text("Допуск прежнего отпечатка можно снять", exact=False).count() == 0
            active_rotation["promoted_at"] = datetime.now(timezone.utc).isoformat()
            rotation_panel.get_by_text("Ротация завершена", exact=False).wait_for()
            rotation_panel.get_by_text("Допуск прежнего отпечатка можно снять", exact=False).wait_for()
            assert rotation_panel.get_by_role("button", name="Отменить ротацию").count() == 0
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.get_by_role("button", name="Настройки", exact=True).click()
            page.locator('[name="rs232.baud_rate"]').fill("19200")
            page.get_by_text("Профили TCP для приборов").click()
            page.locator('[name="tcp0.mode"]').select_option("client")
            page.locator('[name="tcp0.addresses"]').fill("meter.test:4201")
            page.locator('[name="tcp0.network"]').select_option("lte_then_ethernet")
            page.locator('[name="tcp0.hours"]').fill("08:15-08:45, 23:30–01:00")
            page.locator('[name="tcp0.max_wait_ms"]').fill("1500")
            page.locator('[name="tcp0.delimiter_hex"]').fill("0d0a")
            page.locator('[name="tcp0.serial"]').check()
            page.locator('[name="tcp0.tx.baud_rate"]').fill("4800")
            page.locator('[name="tcp0.tx.data_bits"]').select_option("7")
            page.locator('[name="tcp0.tx.parity"]').select_option("odd")
            page.locator('[name="tcp0.tx.stop_bits"]').select_option("2")
            page.locator('[name="tcp1.mode"]').select_option("client")
            page.locator('[name="tcp1.protocol"]').select_option("raw_monitor")
            page.locator('[name="tcp1.addresses"]').fill("observer.test:4202")
            page.locator('[name="tcp1.identity"]').select_option("hex")
            page.locator('[name="tcp1.identification_hex"]').fill("01a2")
            page.locator('[name="tcp1.ack_hex"]').fill("a0b1c2")
            page.locator('[name="tcp1.ack_timeout_ms"]').fill("800")
            assert page.locator('[name="tcp1.max_bytes"]').is_hidden()
            assert page.locator('[name="tcp1.delimiter_hex"]').count() == 0
            with page.expect_download() as download:
                page.get_by_role("button", name="Скачать активные настройки").click()
            assert download.value.suggested_filename == "ognivo-config-r2.json"
            assert json.loads(download.value.path().read_text()) == state["config"]
            page.get_by_role("button", name="Править JSON").click()
            draft = page.get_by_label("Полная конфигурация").input_value()
            page.get_by_label("Импорт настроек из JSON").set_input_files({
                "name": "fleet-draft.json", "mimeType": "application/json", "buffer": draft.encode(),
            })
            page.get_by_text("Файл «fleet-draft.json» открыт как черновик.", exact=False).wait_for()
            assert not writes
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
            page.get_by_role("button", name="Состояние", exact=True).click()
            page.get_by_text("В сети · Резервный адрес 2 · LTE", exact=False).wait_for()
            page.get_by_text("Подключается · Основной адрес · Ethernet", exact=False).wait_for()
            page.get_by_text("Последний отказ · Адрес 1 · Неверное подтверждение").wait_for()
            page.get_by_text("Последний отказ · Тайм-аут подтверждения").wait_for()
            page.get_by_role("region", name="Состояние шлюза").get_by_text("LTE", exact=True).wait_for()
            page.get_by_role("button", name="Включить TCP 1 на 2 минуты").click()
            page.get_by_role("button", name="TCP-профиль · Завершено").wait_for()

            page.get_by_role("button", name="Прошивка", exact=True).click()
            firmware = page.get_by_role("region", name="Прошивка", exact=True)
            page.get_by_label("Подписанный релиз").select_option("pilot-013")
            page.get_by_role("button", name="Поставить обновление в очередь").click()
            page.get_by_text("Релиз изменился после загрузки каталога.", exact=False).wait_for()
            page.get_by_label("Подписанный релиз").select_option("pilot-013")
            page.get_by_role("button", name="Поставить обновление в очередь").click()
            firmware.get_by_text("Прошивка · В очереди").wait_for()
            jobs[0].update(state="receiving", progress_percent=60)
            firmware.get_by_text("Прошивка · Записывает образ").wait_for()
            assert firmware.locator("progress").get_attribute("value") == "60"
            jobs[0].update(state="failed", reason="image_digest_mismatch", applied_version="0.1.13",
                           active_slot="ota_1", applied_sha256="ab" * 32)
            firmware.get_by_text("Версия 0.1.13 · ota_1").wait_for()
            firmware.get_by_text("SHA-256 установленного образа отличается от манифеста").wait_for()
            assert firmware.get_by_text("SHA-256 abababababab", exact=False).get_attribute("title") == "ab" * 32

            page.get_by_role("button", name="Работы", exact=True).click()
            page.get_by_role("button", name="Ещё работы").click()
            page.get_by_role("button", name="Диагностика · Завершено").wait_for()
            page.get_by_role("button", name="Состояние", exact=True).click()
            page.get_by_role("button", name="Собрать диагностику").click()
            page.get_by_text("Прошлая загрузка", exact=False).wait_for()
            inputs = page.get_by_role("list", name="Дискретные входы")
            inputs.get_by_text("Вход 1 · Замкнут · Переходов 1").wait_for()
            inputs.get_by_text("Вход 2 · Разомкнут · Переходов 0").wait_for()
            inputs.get_by_text("Вход 3 · Состояние неизвестно · Переходов 2").wait_for()
            with page.expect_download() as download:
                page.get_by_role("button", name="Скачать отчёт").click()
            assert download.value.suggested_filename == "ognivo-diagnostics.json"
            assert json.loads(download.value.path().read_text()) == SUPPORT

            page.get_by_role("link", name="Кампании OTA").click()
            page.get_by_role("button", name="Новая кампания").click()
            form = page.get_by_role("form", name="Новая кампания OTA")
            form.get_by_role("group", name="Пилотная волна").get_by_label("Добавить шлюз").select_option(ID)
            form.get_by_role("group", name="Волна 2", exact=True).get_by_label("Добавить шлюз").select_option(SECOND_ID)
            form.get_by_label("Подписанный релиз").select_option("pilot-013")
            form.get_by_role("button", name="Запустить пилотную волну").click()
            page.get_by_text("Релиз изменился после загрузки каталога.", exact=False).wait_for()
            form.get_by_label("Подписанный релиз").select_option("pilot-013")
            form.get_by_role("button", name="Запустить пилотную волну").click()
            page.get_by_text("Выполняется · версия 0.1.13").wait_for()
            assert page.get_by_role("button", name="Одобрить волну 2").count() == 0
            assert page.get_by_text("Ожидает запуска", exact=True).count() == 1
            campaign["state"] = "awaiting_approval"
            campaign["waves"][0]["devices"][0].update(
                confirmed=True, state="succeeded", applied_version="0.1.13", active_slot="ota_1",
                applied_sha256="ab" * 32,
            )
            page.reload()
            page.get_by_role("button", name="Одобрить волну 2").click()
            page.get_by_text("Образ подтверждён", exact=True).wait_for()
            assert page.get_by_text("SHA-256 abababababab", exact=False).get_attribute("title") == "ab" * 32
            page.get_by_role("button", name="Отменить кампанию").click()
            page.get_by_text("Отменена · версия 0.1.13").wait_for()
            page.get_by_text("Журнал действий", exact=True).click()
            page.get_by_text("Одобрение волны 2 · operator", exact=True).wait_for()
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert page.evaluate("localStorage.length === 0 && sessionStorage.length === 0")

            page.get_by_role("complementary", name="Список шлюзов").get_by_role("link", name="G1-PLANT", exact=False).click()
            page.get_by_role("button", name="Выйти").click()
            page.get_by_role("link", name="Войти").wait_for()
            state["scopes"] = ["gateway.read"]
            page.reload()
            page.get_by_role("button", name="Настройки", exact=True).click()
            assert apply.count() == 0
            assert page.get_by_role("link", name="Кампании OTA").count() == 0
            assert page.get_by_role("button", name="Регистрация", exact=True).count() == 0
            assert page.get_by_role("button", name="Ротация сертификата", exact=True).count() == 0
            page.get_by_role("button", name="Прошивка", exact=True).click()
            assert page.get_by_role("form", name="Обновление устройства").count() == 0
            assert not errors, errors
            assert all(url.startswith(origin) for url in requests), requests
            browser.close()
    finally:
        server.shutdown()
        server.server_close()
    print("Chromium: Fleet session, role controls, enrollment, rotation audit, revisioned retry, OTA and rollout approval passed")


if __name__ == "__main__":
    main()
