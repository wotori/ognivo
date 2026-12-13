const encoder = new TextEncoder();

export class UsbLink {
    constructor(port, onClose) {
        this.port = port;
        this.onClose = onClose;
        this.decoder = new TextDecoder();
        this.pending = null;
    }

    async open() {
        await this.port.open({baudRate: 115200, bufferSize: 4096});
        this.reader = this.port.readable.getReader();
        this.writer = this.port.writable.getWriter();
        this.reading = this.readLoop();
    }

    async readLoop() {
        let buffer = "";
        try {
            for (;;) {
                const {value, done} = await this.reader.read();
                if (done) break;
                buffer += this.decoder.decode(value, {stream: true});
                let end;
                while ((end = buffer.indexOf("\n")) !== -1) {
                    this.line(buffer.slice(0, end).replace(/\r$/, ""));
                    buffer = buffer.slice(end + 1);
                }
                if (buffer.length > 8192) buffer = "";
            }
        } catch (err) {
            this.pending?.reject(err);
        } finally {
            this.pending?.reject(new Error("USB disconnected"));
            this.reader.releaseLock();
            await this.writer.abort().catch(() => {});
            this.writer.releaseLock();
            await this.port.close().catch(() => {});
            this.onClose();
        }
    }

    line(text) {
        const p = this.pending;
        if (!p) return;
        if (text.startsWith(p.ok)) p.resolve(text.slice(p.ok.length));
        if (text.startsWith(p.err)) p.reject(new Error(text.slice(p.err.length)));
    }

    async request(command) {
        if (this.pending) throw new Error("USB command already in progress");
        const id = crypto.getRandomValues(new Uint32Array(1))[0].toString(16).padStart(8, "0");
        const prefix = "OGNIVO1 " + id + " ";
        let timer;
        try {
            return await new Promise((resolve, reject) => {
                this.pending = {ok: prefix + "OK ", err: prefix + "ERR ", resolve, reject};
                timer = setTimeout(() => reject(new Error("Device did not confirm the command. Reconnect and read saved settings.")), 5000);
                this.writer.write(encoder.encode("\n" + prefix + command + "\n")).catch(reject);
            });
        } finally {
            clearTimeout(timer);
            this.pending = null;
        }
    }

    async close() {
        if (!this.reader) return;
        try { await this.reader.cancel(); } catch {}
        await this.reading;
    }
}
