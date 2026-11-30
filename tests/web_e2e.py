"""Проверка поставляемых HTML и JS в Chromium с имитацией ответов устройства."""
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from functools import partial
import json
from pathlib import Path
import os
import threading
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[1]
CFG={"schema_version":1,"network":{"ethernet":{"mode":"dhcp"}},"relay":{"policy":"mtls","endpoints":["wss://relay.test/device/v1/connect"]},
     "ports":{p:{"mode":mode,"baud_rate":9600,"data_bits":8,"parity":"none","stop_bits":1} for p, mode in [("rs232","raw"),("rs485","modbus_gateway")]}}
port={"state":"idle","rx_bytes":8,"tx_bytes":9,"timeouts":0}
state={"valid":False,"job":None,"confirmed":False}
class Quiet(SimpleHTTPRequestHandler):
    def log_message(self,*args):pass
def mocked(route):
    req=route.request;path=req.url.split("/api/v1/")[1]
    def reply(obj,code=200):route.fulfill(status=code,content_type="application/json",body=json.dumps(obj))
    if path=="session":
        if req.method=="POST":state["valid"]=True
        if req.method=="DELETE":state["valid"]=False;route.fulfill(status=204);return
        reply({"role":"admin","csrf_token":"token","password_change_required":False} if state["valid"] else {"code":"login_required"},200 if state["valid"] else 401)
    elif path=="status":
        reply({"serial":"G1-TEST","fw_version":"0.1.0","active_slot":"ota_0","link":"online","time_quality":"trusted","ports":{"rs232":port,"rs485":port}})
    elif path=="config":
        reply({"active_revision":int(state["confirmed"]),"active_config":CFG,"trial_job_id":state["job"]})
    elif path=="config/trials":
        assert req.headers["x-csrf-token"]=="token" and req.headers["if-match"]=='"0"'
        assert req.post_data_json["config"]==CFG
        state["job"]=req.headers["idempotency-key"];reply({"job_id":state["job"],"state":"awaiting_confirmation"},202)
    elif path.endswith("/confirm"):
        assert state["job"] in path;state.update(job=None,confirmed=True);reply({"state":"succeeded"},202)
    elif path=="diagnostics":reply([])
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
            page.get_by_role("button",name="Применить на 90 секунд").click()
            page.get_by_role("button",name="Подтвердить настройки").click()
            page.wait_for_function("document.getElementById('trial').hidden")
            assert state["confirmed"] and not errors,errors
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth"), page.evaluate("Array.from(document.querySelectorAll('*')).filter(n=>n.getBoundingClientRect().right>innerWidth).map(n=>[n.tagName,n.id,n.offsetWidth])")
            page.get_by_role("button",name="Выйти").click()
            page.locator("#login").wait_for();browser.close()
    finally:server.shutdown();server.server_close()
    print("Chromium: login, status, mobile layout, config trial, confirmation and logout passed")
if __name__=="__main__":main()
