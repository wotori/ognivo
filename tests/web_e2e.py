"""Проверка поставляемых HTML и JS в Chromium с имитацией ответов устройства."""
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from functools import partial
import json
from pathlib import Path
import os
import threading
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[1]
SUPPORT=json.loads((ROOT/"tests"/"fixtures"/"support-report.json").read_text())
SUPPORT["startup"] = {"ethernet_address_ms": 750, "clock": {
    "ready_ms": 1020, "source": "signed", "server_position": 2}, "relay_online_ms": 1470}
CFG={"schema_version":1,"network":{"ethernet":{"mode":"dhcp"}},"relay":{"policy":"mtls","endpoints":["wss://relay.test/device/v1/connect"]},
     "ports":{p:{"mode":mode,"baud_rate":9600,"data_bits":8,"parity":"none","stop_bits":1} for p, mode in [("rs232","raw"),("rs485","modbus_gateway")]}}
LINE_OVERRIDE = {
    "rx": {"baud_rate": 9600, "data_bits": 8, "parity": "none", "stop_bits": 1},
    "tx": {"baud_rate": 19200, "data_bits": 7, "parity": "even", "stop_bits": 2},
}
SERIAL_NUMBER = 0x12345678
CUSTOM_ID = "00000000000000000000000000000002"
SERIAL_PREAMBLE = SERIAL_NUMBER.to_bytes(4, "little").hex() + CUSTOM_ID + "00" * 16
RESERVE_PROFILES = [
    {"enabled": False, "port": "rs485", "protocol": "modbus_tcp",
     "transport": {"mode": "client", "addresses": [{"host": f"reserve-{index}.test", "port": 4201}]}}
    for index in range(3, 9)
]
RESERVE_PROFILES[-1].update(port="rs232", protocol="raw_monitor", identification_hex="01a2")
port={"state":"idle","rx_bytes":8,"tx_bytes":9,"timeouts":0}
OTA_JOB="f0c91f0f-2bd0-4df7-9699-b2c89e8aac15"
ROLLBACK_JOB="8dae5494-4500-49fe-83a0-8c336b6c7a6a"
LEGACY_JOB="725a61db-988d-4c76-b51d-a8362a032f3f"
state={"valid":False,"role":"admin","job":None,"revision":0,"config":CFG,"candidate":None,"ota":None,
       "trial_state":"applying","trial_ip":None,"remaining":51,"last_trial":None,"offline":False,"legacy":False,"status_reads":0}
class Quiet(SimpleHTTPRequestHandler):
    def log_message(self,*args):pass
def mocked(route):
    req=route.request;path=req.url.split("/api/v1/")[1]
    def reply(obj,code=200):route.fulfill(status=code,content_type="application/json",body=json.dumps(obj))
    if path=="session":
        if req.method=="POST":state["valid"]=True
        if req.method=="DELETE":state["valid"]=False;route.fulfill(status=204);return
        reply({"role":state["role"],"csrf_token":"token","password_change_required":False} if state["valid"] else {"code":"login_required"},200 if state["valid"] else 401)
    elif path=="status":
        state["status_reads"]+=1
        reply({"serial":"G1-TEST","fw_version":"0.1.0","active_slot":"ota_0","link":"online","time_quality":"trusted","ports":{"rs232":port,"rs485":port},
               "tcp_connections":["online", "listening", "connecting"],
               "tcp_client_address_positions":[2, None, 1],"tcp_wake_supported":True})
    elif path=="connections/wake":
        assert req.method=="POST" and state["role"]=="admin" and req.headers["x-csrf-token"]=="token"
        payload=req.post_data_json
        assert payload["profile"]==1 and payload["config_revision"]==state["revision"] and payload["expires_at"]
        route.fulfill(status=204)
    elif path=="enrollment":
        reply({"state":"disabled"})
    elif path=="config":
        if state["offline"]:route.abort();return
        snapshot={"active_revision":state["revision"],"active_config":state["config"],"trial_job_id":state["job"]}
        if state["job"] and not state["legacy"]:
            snapshot["trial"]={"job_id":state["job"],"config_revision":state["revision"]+1,
                               "state":state["trial_state"],"remaining_seconds":state["remaining"]}
            if state["trial_ip"]:
                snapshot["trial"]["ethernet_reconnect"]={"mode":"static","address":state["trial_ip"]}
        if state["last_trial"] and not state["legacy"]:snapshot["last_trial"]=state["last_trial"]
        reply(snapshot)
    elif path=="config/trials":
        assert req.headers["x-csrf-token"]=="token" and req.headers["if-match"]=='"0"'
        assert req.post_data_json["config"] == {
            **CFG,
            "sht30_interval_seconds": 0,
            "network": {"ethernet": {"mode": "static", "address": "192.0.2.20", "prefix_length": 24, "dns": []}},
            "relay": {"policy": "mtls", "endpoints": [CFG["relay"]["endpoints"][0],
                "wss://backup.test/device/v1/connect", "wss://reserve.test/device/v1/connect"],
                "identification_hex": "a500", "serial_chunk_bytes": 512},
            "connections": [
                {"enabled": True, "port": "rs232", "protocol": "raw",
                 "transport": {"mode": "client", "addresses": [{"host": "one.test", "port": 4201},
                     {"host": "two.test", "port": 4202}]}, "utc_windows": [
                         {"start_minute": 495, "end_minute": 525}, {"start_minute": 1410, "end_minute": 60}],
                 "frame": {"idle_ms": 150, "max_bytes": 768, "max_wait_ms": 1500, "delimiter_hex": "0d0a"},
                 "serial": LINE_OVERRIDE,
                 "identification_hex": SERIAL_PREAMBLE,
                 "identification_ack": {"expected_hex": "a0b1c2", "timeout_ms": 800}},
                {"enabled": True, "port": "rs485", "protocol": "modbus_tcp",
                 "transport": {"mode": "server", "tcp_port": 4502, "allowed_sources": ["192.0.2.9"]}}
            ] + RESERVE_PROFILES,
        }
        state["candidate"]=req.post_data_json["config"]
        state["trial_ip"]=state["candidate"]["network"]["ethernet"]["address"]
        state["job"]=req.headers["idempotency-key"];reply({"job_id":state["job"],"state":"awaiting_confirmation"},202)
    elif path.endswith("/confirm"):
        assert path==f"config/trials/{state['job']}/confirm" and state["role"]=="admin"
        assert req.headers["x-csrf-token"]=="token" and req.headers["idempotency-key"]
        assert state["legacy"] or state["trial_state"]=="awaiting_confirmation"
        result={"job_id":state["job"],"state":"succeeded","config_revision":state["revision"]+1}
        state.update(job=None,config=state["candidate"],revision=result["config_revision"],last_trial=result)
        reply(result,202)
    elif path=="firmware/jobs/current":
        assert state["valid"] and req.method=="GET"
        if state["ota"] is None:route.fulfill(status=204)
        else:reply(state["ota"])
    elif path==f"firmware/jobs/{OTA_JOB}/activate":
        assert req.method=="POST" and state["role"]=="admin"
        assert req.headers["x-csrf-token"]=="token" and req.headers["idempotency-key"]
        state["ota"]={**state["ota"],"state":"rebooting"};reply(state["ota"],202)
    elif path=="diagnostics":reply(SUPPORT["events"])
    elif path=="diagnostics/report":
        assert state["valid"] and req.method=="GET"
        reply(SUPPORT)
    else:raise AssertionError(path)
def main():
    server=ThreadingHTTPServer(("127.0.0.1",0),partial(Quiet,directory=str(ROOT/"web")))
    threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        with sync_playwright() as p:
            browser=p.chromium.launch(executable_path=os.environ.get("CHROME_BIN"))
            page=browser.new_page(viewport={"width":390,"height":844});page.route("**/api/v1/**",mocked)
            errors=[];page.on("pageerror",lambda error:errors.append(str(error)))
            page.goto(f"http://127.0.0.1:{server.server_port}/")
            page.locator("#login input[type=password]").fill("bench-only")
            page.get_by_role("button",name="Войти").click()
            page.get_by_text("G1-TEST").wait_for()
            assert page.locator("#ports tr").count()==2
            page.get_by_text("Подключено · Резервный адрес 2", exact=False).wait_for()
            page.get_by_text("Подключение · Основной адрес", exact=False).wait_for()
            page.get_by_role("button", name="Включить TCP 1 на 2 минуты").click()
            page.get_by_text("Временное включение TCP 1 запрошено.").wait_for()
            page.get_by_role("button",name="Показать журнал").click()
            page.get_by_text("Прошлая загрузка", exact=False).wait_for()
            with page.expect_download() as download:
                page.get_by_role("button",name="Скачать отчёт").click()
            assert download.value.suggested_filename=="ognivo-diagnostics.json"
            assert json.loads(download.value.path().read_text())==SUPPORT
            page.locator("#netmode").select_option("static")
            page.locator("#ip").fill("192.0.2.20")
            page.locator("#sht30interval").fill("0")
            page.get_by_text("Расширенные параметры relay").click()
            page.locator("#secondary").fill("wss://backup.test/device/v1/connect")
            page.locator("#relayBackups").fill("wss://reserve.test/device/v1/connect")
            page.locator("#relayIdentification").fill("a500")
            page.locator("#relayChunk").fill("512")
            page.locator("#tcpProfiles summary").click()
            first = page.locator("#connection1")
            first.locator('[name=transport]').select_option("client")
            first.locator('[name=addresses]').fill("one.test:4201\ntwo.test:4202")
            first.locator('[name=utcHours]').fill("8, 18")
            assert json.loads(page.locator("#conf").input_value())["connections"][0]["utc_hours"] == [8, 18]
            first.locator('[name=utcHours]').fill("24:00-01:00")
            assert not first.locator('[name=utcHours]').evaluate("(field) => field.validity.valid")
            first.locator('[name=utcHours]').fill("08:15-08:45, 23:30–01:00")
            assert first.locator('[name=utcHours]').evaluate("(field) => field.validity.valid")
            first.locator('[name=maxBytes]').fill("768")
            first.locator('[name=maxWaitMs]').fill("1500")
            first.locator('[name=delimiterHex]').fill("0d0a")
            first.locator('[name=serial]').check()
            first.locator('[name=txBaud]').fill("19200")
            first.locator('[name=txBits]').select_option("7")
            first.locator('[name=txParity]').select_option("even")
            first.locator('[name=txStop]').select_option("2")
            first.locator('[name=identityMode]').select_option("hex")
            first.locator('[name=identification]').fill("0002")
            assert page.evaluate("JSON.parse(document.getElementById('conf').value).connections[0].identification_hex") == "0002"
            first.locator('[name=identityMode]').select_option(label="Серийный номер и HEX")
            first.locator('[name=identitySerial]').fill(str(SERIAL_NUMBER))
            first.locator('[name=identityCustomId]').fill(CUSTOM_ID)
            assert page.evaluate("JSON.parse(document.getElementById('conf').value).connections[0].identification_hex") == SERIAL_PREAMBLE
            first.locator('[name=ackHex]').fill("a0b1c2")
            first.locator('[name=ackTimeout]').fill("800")
            second = page.locator("#connection2")
            second.locator('[name=transport]').select_option("server")
            second.locator('[name=protocol]').select_option("modbus_tcp")
            second.locator('[name=tcpPort]').fill("4502")
            second.locator('[name=sources]').fill("192.0.2.9")
            add = page.get_by_role("button", name="Добавить профиль")
            for _ in range(5):
                add.click()
            assert add.is_hidden()
            for index in range(3, 9):
                reserve = page.locator(f"#connection{index}")
                reserve.locator('[name=transport]').select_option("client")
                reserve.locator('[name=protocol]').select_option("modbus_tcp")
                reserve.locator('[name=enabled]').uncheck()
                reserve.locator('[name=addresses]').fill(f"reserve-{index}.test:4201")
            reserve.locator('[name=protocol]').select_option("raw_monitor")
            reserve.locator('[name=port]').select_option("rs232")
            reserve.locator('[name=identityMode]').select_option("hex")
            reserve.locator('[name=identification]').fill("01a2")
            assert reserve.locator('[name=maxBytes]').is_hidden()
            with page.expect_download() as download:
                page.get_by_role("button", name="Скачать активные настройки").click()
            assert download.value.suggested_filename == "ognivo-config-r0.json"
            backup = download.value.path()
            assert json.loads(backup.read_text()) == CFG
            draft = page.locator("#conf").input_value()
            page.get_by_label("Импорт настроек из JSON").set_input_files(backup)
            page.locator("#importStatus").wait_for()
            assert page.locator("#settingsFields").is_hidden()
            assert json.loads(page.locator("#conf").input_value()) == CFG
            assert state["candidate"] is None
            page.get_by_role("button", name="Отменить импорт").click()
            assert page.locator("#settingsFields").is_visible()
            assert page.locator("#conf").input_value() == draft
            page.get_by_label("Импорт настроек из JSON").set_input_files({
                "name": "gateway-draft.json", "mimeType": "application/json", "buffer": draft.encode(),
            })
            page.locator("#importStatus").wait_for()
            assert state["candidate"] is None
            submit=page.get_by_role("button",name="Применить на 90 секунд")
            status_reads=state["status_reads"]
            submit.click()
            confirm=page.locator("#confirm")
            page.get_by_text("Устройство применяет пробные настройки.",exact=False).wait_for()
            assert confirm.is_disabled()
            page.locator("#conf").fill(draft.replace("wss://backup.test/", "wss://draft.test/"))
            state.update(trial_state="awaiting_confirmation",remaining=42)
            page.get_by_text("Осталось 42 с.",exact=False).wait_for()
            assert confirm.is_enabled()
            assert "wss://draft.test/device/v1/connect" in page.locator("#conf").input_value()
            state["offline"]=True
            page.get_by_text("Связь со шлюзом потеряна.",exact=False).wait_for()
            assert confirm.is_disabled() and state["status_reads"]==status_reads
            assert "IPv4 кандидата 192.0.2.20" in page.locator("#trialState").inner_text()
            state["offline"]=False
            page.reload()
            page.get_by_text("Осталось 42 с.",exact=False).wait_for()
            page.get_by_text("IPv4 кандидата 192.0.2.20",exact=False).wait_for()
            confirm.click()
            page.get_by_text("Настройки подтверждены. Активная ревизия 1.").wait_for()
            assert state["revision"]==1 and confirm.is_hidden() and submit.is_disabled() and not errors,errors
            page.get_by_role("button",name="Обновить",exact=True).click()
            page.wait_for_function("document.querySelector('#connection1 [name=identityMode]').value === 'serial_hex'")
            assert submit.is_enabled()
            assert page.locator("#sht30interval").input_value() == "0"
            assert first.locator('[name=identityMode]').input_value() == "serial_hex"
            assert first.locator('[name=identitySerial]').input_value() == str(SERIAL_NUMBER)
            assert first.locator('[name=identityCustomId]').input_value() == CUSTOM_ID
            assert first.locator('[name=ackHex]').input_value() == "a0b1c2"
            assert first.locator('[name=ackTimeout]').input_value() == "800"
            assert first.locator('[name=utcHours]').input_value() == "08:15–08:45, 23:30–01:00"
            assert second.locator('[name=ackHex]').is_hidden()
            assert first.locator('[name=maxWaitMs]').input_value() == "1500"
            assert first.locator('[name=delimiterHex]').input_value() == "0d0a"
            assert first.locator('[name=txBaud]').input_value() == "19200"
            assert first.locator('[name=txParity]').input_value() == "even"
            assert second.locator('[name=port]').input_value() == "rs485"
            assert page.locator('#connection8 [name=addresses]').input_value() == "reserve-8.test:4201"
            assert not page.locator('#connection8 [name=enabled]').is_checked()
            assert page.locator('#connection8 [name=protocol]').input_value() == "raw_monitor"
            assert page.locator('#connection8 [name=identification]').input_value() == "01a2"
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), page.evaluate("Array.from(document.querySelectorAll('*')).filter(n=>n.getBoundingClientRect().right>innerWidth).map(n=>[n.tagName,n.id,n.offsetWidth])")
            state.update(job=ROLLBACK_JOB,trial_state="reverting",remaining=0,trial_ip="192.0.2.30")
            page.get_by_role("button",name="Обновить",exact=True).click()
            page.get_by_text("Устройство восстанавливает прежние настройки.",exact=False).wait_for()
            assert confirm.is_disabled() and page.locator("#cancel").is_disabled()
            assert "192.0.2.30" not in page.locator("#trialState").inner_text()
            state.update(job=None,last_trial={"job_id":ROLLBACK_JOB,"state":"rolled_back","config_revision":1})
            page.get_by_text("Устройство вернуло прежние настройки. Активная ревизия 1.").wait_for()
            activate=page.locator("#activate")
            assert page.locator("#otaState").inner_text()=="" and activate.is_hidden()
            state["ota"]={"job_id":OTA_JOB,"kind":"firmware_update","state":"staged","progress_percent":100}
            page.reload()
            activate.wait_for(state="visible")
            assert page.locator("#otaState").inner_text()=="staged · 100%"
            page.once("dialog",lambda dialog:dialog.accept())
            activate.click()
            page.get_by_text("Шлюз перезагружается").wait_for()
            assert state["ota"]["state"]=="rebooting" and activate.is_hidden()
            state["ota"]={"job_id":OTA_JOB,"kind":"firmware_update","state":"succeeded","applied_version":"0.1.12"}
            page.get_by_role("button",name="Обновить",exact=True).click()
            page.get_by_text("succeeded · 0.1.12").wait_for()
            state["ota"]=None
            page.get_by_role("button",name="Обновить",exact=True).click()
            page.wait_for_function("document.getElementById('otaState').textContent === ''")
            page.get_by_role("button",name="Выйти").click()
            page.locator("#login").wait_for()
            state.update(role="viewer",job=ROLLBACK_JOB,trial_state="awaiting_confirmation",remaining=39,
                         ota={"job_id":OTA_JOB,"kind":"firmware_update","state":"staged"})
            page.locator('#login input[name="username"]').fill("viewer")
            page.locator("#login input[type=password]").fill("bench-only")
            page.get_by_role("button",name="Войти").click()
            page.get_by_text("staged",exact=True).wait_for()
            page.get_by_text("Осталось 39 с.",exact=False).wait_for()
            assert page.get_by_label("Импорт настроек из JSON").is_hidden()
            assert activate.is_hidden() and confirm.is_hidden() and page.locator("#cancel").is_hidden() and not errors,errors
            page.get_by_role("button",name="Выйти").click()
            page.locator("#login").wait_for()
            state.update(role="admin",job=LEGACY_JOB,legacy=True)
            page.locator('#login input[name="username"]').fill("admin")
            page.locator("#login input[type=password]").fill("bench-only")
            page.get_by_role("button",name="Войти").click()
            page.get_by_text("Идёт проба настроек. Подтвердите связь по актуальному адресу шлюза.").wait_for()
            confirm.click()
            page.get_by_text("Настройки подтверждены. Активная ревизия 2.").wait_for()
            page.get_by_role("button",name="Выйти").click()
            page.locator("#login").wait_for();browser.close()
    finally:server.shutdown();server.server_close()
    print("Chromium: configuration backup and draft, trials, connectivity loss, OTA recovery and viewer permissions passed")
if __name__=="__main__":main()
