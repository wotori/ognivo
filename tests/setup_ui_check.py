"""Exercise the offline setup page in Chromium with an emulated Web Serial device."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from threading import Thread
from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EMULATOR = r"""
(() => {
    const p = {mode:"disabled", baud:9600, parity:"N", stop_bits:1, peer_ipv4:"",
        tcp_port:4001, modbus_unit:1, identification_hex:"", ack_hex:""};
    let active = {version:1, ports:[p,{...p,tcp_port:1502}],poll_sht30:false};
    let saved = structuredClone(active);
    window.usbCommands = [];
    let input;
    const device = { async open() {
        device.readable = new ReadableStream({start(controller) {input = controller}});
        device.writable = new WritableStream({write(bytes) {
            const text = new TextDecoder().decode(bytes).trim();
            const [, id, command] = /^OGNIVO1 ([A-Fa-f0-9]{8}) (.+)$/.exec(text);
            window.usbCommands.push(command.split(" ")[0]);
            let answer, result = "OK";
            if (command === "INFO") answer = JSON.stringify({model:"Ognivo Pulse G1", version:"demo", serial:"020000000001", ipv4:"192.0.2.2", saved_valid:true});
            else if (command === "GET") answer = JSON.stringify(active);
            else if (command === "SAVED") answer = JSON.stringify(saved);
            else if (command.startsWith("PUT ")) { saved = JSON.parse(command.slice(4)); answer = "saved"; }
            else if (command === "REBOOT") { active = structuredClone(saved); answer = "rebooting"; }
            else { result = "ERR"; answer = "unknown command"; }
            const msg = new TextEncoder().encode("boot output\r\nOGNIVO1 not-an-id OK ignore\nOGNIVO1 "+id+" "+result+" "+answer+"\n");
            input.enqueue(msg.slice(0, 17)); input.enqueue(msg.slice(17));
        }});
    }, async close() {}};
    Object.defineProperty(navigator, "serial", {value:{async requestPort(){return device}}});
})();
"""

class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def main():
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=ROOT/"web"))
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.environ.get("CHROME_BIN"))
            page = browser.new_page(viewport={"width":1100, "height":850})
            errors = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.add_init_script(EMULATOR)
            page.goto(f"http://127.0.0.1:{server.server_port}/")
            expect(page.locator("#save")).to_be_disabled()
            page.locator("#connect").click()
            expect(page.locator("#identity")).to_contain_text("020000000001")
            raw = page.locator(".port").first
            raw.locator('[data-key="mode"]').select_option("raw_client")
            raw.locator('[data-key="peer_ipv4"]').fill("192.0.2.27")
            raw.locator('[data-key="identification_hex"]').fill("aaf")
            page.locator("#save").click()
            expect(page.locator("#status")).to_contain_text("complete byte pairs")
            assert page.evaluate("usbCommands") == ["INFO","GET"]
            raw.locator('[data-key="identification_hex"]').fill("00aaffa0")
            page.locator("#save").click()
            expect(page.locator("#status")).to_contain_text("Saved and read back")
            page.locator("#read").click()
            expect(raw.locator('[data-key="mode"]')).to_have_value("disabled")
            page.locator("#saved").click()
            expect(raw.locator('[data-key="identification_hex"]')).to_have_value("00aaffa0")
            with page.expect_download() as download:
                page.locator("#export").click()
            config = json.loads(Path(download.value.path()).read_text())
            assert config["ports"][0]["peer_ipv4"] == "192.0.2.27"
            page.locator("#reboot").click()
            expect(page.locator("#reboot")).to_be_disabled()
            page.locator("#connect").click()
            expect(page.locator("#status")).to_contain_text("Active settings loaded")
            expect(raw.locator('[data-key="identification_hex"]')).to_have_value("00aaffa0")
            page.locator("#connect").click()
            expect(page.locator("#save")).to_be_disabled()
            config["ports"][0]["identification_hex"] = "fe00"
            page.locator("#file").set_input_files({"name":"gateway.json","mimeType":"application/json",
                                                   "buffer":json.dumps(config).encode()})
            expect(raw.locator('[data-key="identification_hex"]')).to_have_value("fe00")
            page.set_viewport_size({"width":390,"height":844})
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            assert not errors, errors
            browser.close()
            print("USB setup page: identity, active/saved settings, validation, restart, reconnect, export/import and mobile layout passed")
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


if __name__ == "__main__":
    main()
