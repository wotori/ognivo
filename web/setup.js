import {UsbLink} from "./usb.js";

const $ = id => document.getElementById(id);
const rates = [1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200];
const numeric = new Set(["baud", "stop_bits", "tcp_port", "modbus_unit"]);
const portKeys = ["mode", "baud", "parity", "stop_bits", "peer_ipv4", "tcp_port", "modbus_unit", "identification_hex", "ack_hex"];
const forms = [];
let link = null;
let busy = false;

function defaults(index) {
    return {mode:"disabled", baud:9600, parity:"N", stop_bits:1, peer_ipv4:"",
        tcp_port:index === 0 ? 4001 : 1502, modbus_unit:1, identification_hex:"", ack_hex:""};
}

function validate(cfg) {
    if (cfg?.version !== 1 || !Array.isArray(cfg.ports) || cfg.ports.length !== 2 ||
            typeof cfg.poll_sht30 !== "boolean" || Object.keys(cfg).length !== 3)
        throw new Error("Expected version 1, two ports and a polling flag");
    cfg.ports.forEach((p, i) => {
        if (!p || Object.keys(p).length !== portKeys.length || portKeys.some(key => !(key in p)))
            throw new Error("Invalid or missing port fields");
        const modes = i === 0 ? ["disabled", "raw_server", "raw_client"] :
            ["disabled", "raw_server", "raw_client", "modbus_server"];
        if (!modes.includes(p.mode) || !rates.includes(p.baud) || !["N","E","O"].includes(p.parity) ||
                ![1,2].includes(p.stop_bits)) throw new Error("Invalid mode or serial format");
        if (!Number.isInteger(p.tcp_port) || p.tcp_port < 1 || p.tcp_port > 65535 ||
                !Number.isInteger(p.modbus_unit) || p.modbus_unit < 1 || p.modbus_unit > 247)
            throw new Error("TCP port or Modbus unit is outside its range");
        if (typeof p.peer_ipv4 !== "string") throw new Error("Invalid IPv4 address");
        if (p.mode !== "disabled" || p.peer_ipv4 !== "") {
            const octets = p.peer_ipv4.split(".");
            if (octets.length !== 4 || !octets.every(n => /^(0|[1-9][0-9]{0,2})$/.test(n) && +n <= 255) ||
                    +octets[0] === 0 || +octets[0] >= 224)
                throw new Error("Enter a unicast IPv4 address for the TCP peer");
        }
        for (const [key, max] of [["identification_hex",384],["ack_hex",128]]) {
            if (typeof p[key] !== "string" || p[key].length > max || !/^(?:[a-f0-9]{2})*$/i.test(p[key]))
                throw new Error("Hex fields need complete byte pairs");
        }
        if ((p.ack_hex && !p.identification_hex) || (p.mode === "modbus_server" && p.identification_hex))
            throw new Error("Check the greeting and expected reply for this mode");
    });
    const [first, second] = cfg.ports;
    if (first.mode.endsWith("_server") && second.mode.endsWith("_server") && first.tcp_port === second.tcp_port)
        throw new Error("Server ports must listen on different TCP ports");
    if (cfg.poll_sht30 && (second.mode !== "modbus_server" || second.baud !== 9600 ||
            second.stop_bits !== 1 || second.parity !== "N" || second.modbus_unit !== 1))
        throw new Error("SHT30 needs RS-485 Modbus unit 1, 9600 8N1");
    return cfg;
}

function refreshMode(form) {
    const mode = form.querySelector('[data-key="mode"]').value;
    const peer = form.querySelector('[data-key="peer_ipv4"]');
    peer.required = mode !== "disabled";
    form.querySelector(".peer-label").textContent = mode === "raw_client" ? "Destination IPv4" : "Allowed peer IPv4";
    form.querySelector(".unit").hidden = mode !== "modbus_server";
    form.querySelector(".handshake").hidden = mode === "modbus_server";
}

function show(cfg) {
    validate(cfg);
    forms.forEach((form, i) => {
        for (const input of form.querySelectorAll("[data-key]"))
            input.value = cfg.ports[i][input.dataset.key];
        refreshMode(form);
    });
    $("poll").checked = cfg.poll_sht30;
}

function draft() {
    const ports = forms.map(form => {
        const p = {};
        for (const input of form.querySelectorAll("[data-key]")) {
            const key = input.dataset.key;
            p[key] = numeric.has(key) ? Number(input.value) : input.value.trim();
        }
        if (p.mode === "modbus_server") { p.identification_hex = ""; p.ack_hex = ""; }
        return p;
    });
    return validate({version:1, ports, poll_sht30:$("poll").checked});
}

function status(text, error=false) {
    $("status").textContent = text;
    $("status").classList.toggle("error", error);
}

function controls() {
    $("connect").textContent = link ? "Disconnect" : "Connect via USB";
    $("connect").disabled = busy;
    for (const form of forms) form.disabled = busy;
    for (const key of ["poll","import","export"]) $(key).disabled = busy;
    for (const key of ["read","saved","save","reboot"])
        $(key).disabled = busy || !link;
}

async function run(fn) {
    if (busy) return;
    busy = true;
    controls();
    try { await fn(); }
    catch (err) { status(err.message || String(err), true); }
    finally { busy = false; controls(); }
}

for (const name of ["RS-232", "RS-485"]) {
    const form = $("port-template").content.firstElementChild.cloneNode(true);
    form.querySelector("legend").textContent = name;
    const mode = form.querySelector('[data-key="mode"]');
    if (name === "RS-232") mode.querySelector('[value="modbus_server"]').remove();
    for (const rate of rates) form.querySelector('[data-key="baud"]').add(new Option(rate, rate));
    mode.addEventListener("change", () => refreshMode(form));
    $("ports").append(form);
    forms.push(form);
}
show({version:1, ports:[defaults(0), defaults(1)], poll_sht30:false});
if (!navigator.serial) status("USB access needs desktop Chrome or Edge on localhost. JSON drafts can be edited offline.");

$("connect").addEventListener("click", () => run(async () => {
    if (link) { await link.close(); status("Disconnected. Your draft is still available."); return; }
    if (!navigator.serial) throw new Error("Web Serial is unavailable. Open this page in desktop Chrome or Edge on localhost.");
    const port = await navigator.serial.requestPort({filters:[{usbVendorId:0x303a, usbProductId:0x1001}]});
    const session = new UsbLink(port, () => {
        if (link === session) {
            link = null;
            $("identity").textContent = "Gateway disconnected.";
            status("USB disconnected. Reconnect to check the active settings.");
            controls();
        }
    });
    try {
        await session.open();
        const info = JSON.parse(await session.request("INFO"));
        if (info.model !== "Ognivo Pulse G1" || typeof info.serial !== "string")
            throw new Error("Unexpected device identity");
        const running = JSON.parse(await session.request("GET"));
        show(running);
        link = session;
        $("identity").textContent = "Serial " + info.serial + " · Firmware " + info.version +
            " · Ethernet " + (info.ipv4 === "0.0.0.0" ? "awaiting DHCP" : info.ipv4);
        status(info.saved_valid ? "Connected. Active settings loaded." : "Saved configuration was invalid. Both transports started disabled.", !info.saved_valid);
    } catch (err) {
        await session.close();
        throw err;
    }
}));

for (const [id, command, message] of [
    ["read","GET","Active settings loaded."],
    ["saved","SAVED","Saved settings loaded. They take effect at boot."]]) {
    $(id).addEventListener("click", () => run(async () => {
        show(JSON.parse(await link.request(command)));
        status(message);
    }));
}

$("profiles").addEventListener("submit", event => {
    event.preventDefault();
    if (!link) return;
    run(async () => {
        const requested = draft();
        for (const p of requested.ports) {
            p.identification_hex = p.identification_hex.toLowerCase();
            p.ack_hex = p.ack_hex.toLowerCase();
        }
        await link.request("PUT " + JSON.stringify(requested));
        const saved = validate(JSON.parse(await link.request("SAVED")));
        if (saved.poll_sht30 !== requested.poll_sht30 || requested.ports.some((p, i) =>
                portKeys.some(key => p[key] !== saved.ports[i][key])))
            throw new Error("Saved settings differ from the request. Read saved settings before restarting.");
        show(saved);
        status("Saved and read back. Restart the gateway to activate these settings.");
    });
});

$("reboot").addEventListener("click", () => run(async () => {
    const session = link;
    await session.request("REBOOT");
    await session.close();
    status("Restart requested. Reconnect and read the active settings.");
}));

$("export").addEventListener("click", () => run(async () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(draft(),null,2) + "\n"], {type:"application/json"}));
    const a = document.createElement("a");
    a.href = url;
    a.download = "ognivo-gateway.json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
    status("Draft exported.");
}));
$("import").addEventListener("click", () => $("file").click());
$("file").addEventListener("change", () => run(async () => {
    const file = $("file").files[0];
    $("file").value = "";
    if (!file) return;
    if (file.size > 16384) throw new Error("Configuration file is too large");
    show(JSON.parse(await file.text()));
    status("Draft imported. Save to device to persist it.");
}));
