import { useRef, useState, type ChangeEvent, type FormEvent, type ReactNode } from "react";
import { downloadJson, type ConfigSnapshot, type Ethernet, type GatewayConfig, type PortName, type SerialPort, type TcpConnection } from "./management";

type SerialFormat = NonNullable<TcpConnection["serial"]>["rx"];
type ClientNetwork = Extract<TcpConnection["transport"], { mode: "client" }>["network"];
const defaultLine: SerialFormat = { baud_rate: 9600, data_bits: 8, parity: "none", stop_bits: 1 };
const ports = ["rs232", "rs485"] as const;
const maxProfiles = 8;
const profileIndexes = Array.from({ length: maxProfiles }, (_, index) => index);
const maxConfigFileBytes = 64 * 1024;
const maxConfigBytes = 8 * 1024;
const words = (value: string) => value.split(/[,\n]+/).map((word) => word.trim()).filter(Boolean);

class FieldError extends Error {
  constructor(readonly field: string, message: string) {
    super(message);
  }
}

function number(text: string, min: number, max: number, field: string): number {
  const parsed = Number(text);
  if (!/^\d+$/.test(text) || !Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new FieldError(field, `Укажите целое число от ${min} до ${max}.`);
  }
  return parsed;
}

function schedule(text: string, field: string): Pick<TcpConnection, "utc_hours" | "utc_windows"> {
  const entries = words(text);
  const windows = text.includes(":");
  const utcHours = windows ? [] : entries.map((hour) => number(hour, 0, 23, field));
  const utcWindows = windows ? entries.map((entry) => {
    const match = /^(\d{2}):([0-5]\d)\s*[-–]\s*(\d{2}):([0-5]\d)$/.exec(entry);
    if (!match) throw new FieldError(field, "Укажите интервалы в формате ЧЧ:ММ–ЧЧ:ММ.");
    const start = Number(match[1]) * 60 + Number(match[2]);
    const end = Number(match[3]) * 60 + Number(match[4]);
    if (start >= 1440 || end > 1440 || start === end) {
      throw new FieldError(field, "Проверьте время начала и конца. 24:00 доступно для конца интервала.");
    }
    return { start_minute: start, end_minute: end };
  }) : [];
  return { utc_hours: utcHours.length ? utcHours : undefined, utc_windows: utcWindows.length ? utcWindows : undefined };
}

function scheduleText(profile?: TcpConnection) {
  const time = (minute: number) => `${String(Math.floor(minute / 60)).padStart(2, "0")}:${String(minute % 60).padStart(2, "0")}`;
  return profile?.utc_windows?.length
    ? profile.utc_windows.map(({ start_minute, end_minute }) => `${time(start_minute)}–${time(end_minute)}`).join(", ")
    : profile?.utc_hours?.join(", ");
}

function decodeSerialPreamble(hex?: string) {
  if (typeof hex !== "string" || hex.length !== 72 || !/^[0-9a-f]{40}0{32}$/i.test(hex)) return null;
  const bytes = Uint8Array.from([0, 2, 4, 6], (offset) => parseInt(hex.slice(offset, offset + 2), 16));
  const serial = new DataView(bytes.buffer).getUint32(0, true);
  return serial ? { serial, customId: hex.slice(8, 40) } : null;
}

function encodeSerialPreamble(serial: number, customId: string) {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, serial, true);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("") + customId + "0".repeat(32);
}

function configuration(form: HTMLFormElement, base: GatewayConfig): GatewayConfig {
  const formData = new FormData(form);
  const get = (name: string) => String(formData.get(name) ?? "").trim();
  const integer = (name: string, min: number, max: number) => number(get(name), min, max, name);
  const ethernet: Ethernet = get("ethernet.mode") === "static"
    ? {
        ...base.network.ethernet,
        mode: "static",
        address: get("ethernet.address"),
        prefix_length: integer("ethernet.prefix_length", 1, 32),
        gateway: get("ethernet.gateway") || undefined,
        dns: words(get("ethernet.dns")),
      }
    : base.network.ethernet.mode === "dhcp" ? base.network.ethernet : { mode: "dhcp" };

  const endpoints = [get("relay.primary"), ...words(get("relay.backups"))];
  if (endpoints.length > 9) throw new FieldError("relay.backups", "Допускается до восьми резервных адресов.");
  const relay = {
    ...base.relay,
    endpoints,
    identification_hex: get("relay.identification_hex") || undefined,
    serial_chunk_bytes: get("relay.serial_chunk_bytes") ? integer("relay.serial_chunk_bytes", 256, 4096) : undefined,
  };

  function format(prefix: string): SerialFormat {
    return {
      baud_rate: integer(`${prefix}.baud_rate`, 300, 230400),
      data_bits: integer(`${prefix}.data_bits`, 7, 8) as SerialFormat["data_bits"],
      parity: get(`${prefix}.parity`) as SerialFormat["parity"],
      stop_bits: integer(`${prefix}.stop_bits`, 1, 2) as SerialFormat["stop_bits"],
    };
  }

  function serial(port: PortName): SerialPort {
    return { ...base.ports[port], ...format(port), mode: get(`${port}.mode`) as SerialPort["mode"] };
  }

  function connection(index: number): TcpConnection | null {
    const key = (field: string) => `tcp${index}.${field}`;
    const transportMode = get(key("mode"));
    if (!transportMode) return null;
    const original = base.connections?.[index];
    const protocol = get(key("protocol")) as TcpConnection["protocol"];
    const network = (get(key("network")) || "ethernet") as ClientNetwork;
    const profile: TcpConnection = {
      ...original,
      enabled: formData.has(key("enabled")),
      port: protocol === "modbus_tcp" ? "rs485" : get(key("port")) as PortName,
      protocol,
      ...schedule(get(key("hours")), key("hours")),
      frame: undefined,
      serial: undefined,
      identification_hex: undefined,
      identification_ack: undefined,
      transport: transportMode === "client"
        ? {
            ...(original?.transport.mode === "client" ? original.transport : undefined),
            mode: "client",
            network: network === "ethernet" ? undefined : network,
            addresses: words(get(key("addresses"))).map((address) => {
              const parts = address.split(":");
              const [host, port] = parts;
              if (!host || !port || parts.length !== 2) {
                throw new FieldError(key("addresses"), "Укажите адреса в формате хост:порт, по одному в строке.");
              }
              return { host, port: number(port, 1, 65535, key("addresses")) };
            }),
          }
        : {
            ...(original?.transport.mode === "server" ? original.transport : undefined),
            mode: "server",
            tcp_port: integer(key("tcp_port"), 1, 65535),
            allowed_sources: words(get(key("sources"))),
          },
    };
    if (protocol === "raw") {
      if (formData.has(key("serial"))) {
        profile.serial = { rx: format(key("rx")), tx: format(key("tx")) };
      }
      const maxBytes = integer(key("max_bytes"), 1, 1024);
      const delimiter = get(key("delimiter_hex"));
      if (delimiter && delimiter.length > maxBytes * 2) {
        throw new FieldError(key("delimiter_hex"), "Разделитель должен помещаться в пакет.");
      }
      profile.frame = {
        ...original?.frame,
        idle_ms: integer(key("idle_ms"), 0, 1000),
        max_bytes: maxBytes,
        max_wait_ms: get(key("max_wait_ms")) ? integer(key("max_wait_ms"), 1, 60_000) : undefined,
        delimiter_hex: delimiter || undefined,
      };
    }
    if (protocol !== "modbus_tcp") {
      const identity = get(key("identity"));
      if (identity === "hex") profile.identification_hex = get(key("identification_hex"));
      if (identity === "serial_hex") {
        profile.identification_hex = encodeSerialPreamble(
          integer(key("serial_number"), 1, 4294967295),
          get(key("custom_id_hex")),
        );
      }
      const ack = get(key("ack_hex"));
      if (identity && ack) {
        profile.identification_ack = { expected_hex: ack, timeout_ms: integer(key("ack_timeout_ms"), 50, 5000) };
      }
    }
    return profile;
  }

  const connections = profileIndexes.map(connection).filter((value) => value !== null);
  const pollInterval = integer("sht30_interval_seconds", 0, 3600);
  return {
    ...base,
    network: { ...base.network, ethernet },
    relay,
    ports: { ...base.ports, rs232: serial("rs232"), rs485: serial("rs485") },
    connections: connections.length ? connections : undefined,
    sht30_interval_seconds: pollInterval === 10 ? undefined : pollInterval,
  };
}

function EthernetFields({ initial }: { initial: Ethernet }) {
  const [mode, setMode] = useState(initial.mode);
  const fixed = initial.mode === "static" ? initial : undefined;
  return (
    <fieldset>
      <legend>Ethernet</legend>
      <label>Назначение адреса
        <select name="ethernet.mode" value={mode} onChange={(event) => setMode(event.target.value as Ethernet["mode"])}>
          <option value="dhcp">Автоматически (DHCP)</option>
          <option value="static">Статический IPv4</option>
        </select>
      </label>
      {mode === "static" && <div className="field-grid">
        <label>IPv4-адрес <input name="ethernet.address" defaultValue={fixed?.address} placeholder="192.168.1.20" required /></label>
        <label>Длина префикса <input name="ethernet.prefix_length" type="number" min={1} max={32} defaultValue={fixed?.prefix_length ?? 24} required /></label>
        <label>Шлюз <input name="ethernet.gateway" defaultValue={fixed?.gateway ?? undefined} /></label>
        <label>DNS через запятую <input name="ethernet.dns" defaultValue={fixed?.dns?.join(", ")} /></label>
      </div>}
    </fieldset>
  );
}

function SerialFormatFields({ prefix, initial, modbus = false }: {
  prefix: string;
  initial: SerialFormat;
  modbus?: boolean;
}) {
  return (
    <>
      <label>Скорость, бит/с
        <input name={`${prefix}.baud_rate`} type="number" min={300} max={230400} defaultValue={initial.baud_rate} required />
      </label>
      <div className="field-grid compact">
        <label>Биты данных
          <select name={`${prefix}.data_bits`} key={String(modbus)} defaultValue={modbus ? 8 : initial.data_bits}>
            {!modbus && <option value={7}>7</option>}
            <option value={8}>8</option>
          </select>
        </label>
        <label>Чётность
          <select name={`${prefix}.parity`} defaultValue={initial.parity}>
            <option value="none">Нет</option><option value="even">Чётная</option><option value="odd">Нечётная</option>
          </select>
        </label>
        <label>Стоп-биты
          <select name={`${prefix}.stop_bits`} defaultValue={initial.stop_bits}>
            <option value={1}>1</option><option value={2}>2</option>
          </select>
        </label>
      </div>
    </>
  );
}

function SerialFields({ port, initial }: { port: PortName; initial: SerialPort }) {
  const [mode, setMode] = useState(initial.mode);
  return (
    <fieldset>
      <legend>{port === "rs232" ? "RS-232" : "RS-485"}</legend>
      <label>Режим
        <select name={`${port}.mode`} value={mode} onChange={(event) => setMode(event.target.value as SerialPort["mode"])}>
          <option value="disabled">Отключён</option>
          <option value="raw">Прозрачный</option>
          {port === "rs485" && <option value="modbus_gateway">Modbus RTU</option>}
        </select>
      </label>
      <SerialFormatFields prefix={port} initial={initial} modbus={mode === "modbus_gateway"} />
    </fieldset>
  );
}

function ConnectionFields({ index, initial }: { index: number; initial?: TcpConnection }) {
  const preamble = decodeSerialPreamble(initial?.identification_hex);
  const [mode, setMode] = useState(initial?.transport.mode ?? "");
  const [protocol, setProtocol] = useState(initial?.protocol ?? "raw");
  const [identity, setIdentity] = useState(preamble ? "serial_hex" : initial?.identification_hex ? "hex" : "");
  const [overrideSerial, setOverrideSerial] = useState(!!initial?.serial);
  const name = (field: string) => `tcp${index}.${field}`;
  const client = initial?.transport.mode === "client" ? initial.transport : undefined;
  const server = initial?.transport.mode === "server" ? initial.transport : undefined;
  return (
    <fieldset>
      <legend>Подключение {index + 1}</legend>
      <label>Тип подключения
        <select name={name("mode")} value={mode} onChange={(event) => setMode(event.target.value)}>
          <option value="">Без профиля</option><option value="client">TCP-клиент</option><option value="server">TCP-сервер</option>
        </select>
      </label>
      {mode && <>
        <label className="checkbox"><input type="checkbox" name={name("enabled")} defaultChecked={initial?.enabled ?? true} /> Подключение активно</label>
        <div className="field-grid">
          <label>Протокол
            <select name={name("protocol")} value={protocol} onChange={(event) => setProtocol(event.target.value as TcpConnection["protocol"])}>
              <option value="raw">Прозрачный</option><option value="raw_monitor">Копия приёма UART</option><option value="modbus_tcp">Modbus TCP → RTU</option>
            </select>
          </label>
          <label>Интерфейс
            <select key={protocol} name={name("port")} defaultValue={protocol === "modbus_tcp" ? "rs485" : initial?.port ?? "rs232"}>
              {protocol !== "modbus_tcp" && <option value="rs232">RS-232</option>}
              <option value="rs485">RS-485</option>
            </select>
          </label>
        </div>
        {mode === "client" ? (<>
          <label>Сеть TCP-клиента
            <select name={name("network")} defaultValue={client?.network ?? "ethernet"}>
              <option value="ethernet">Только Ethernet</option>
              <option value="lte">Только LTE</option>
              <option value="ethernet_then_lte">Ethernet, резерв LTE</option>
              <option value="lte_then_ethernet">LTE, резерв Ethernet</option>
            </select>
          </label>
          <label>Адреса в порядке подключения
            <textarea name={name("addresses")} rows={3} defaultValue={client?.addresses.map(({ host, port }) => `${host}:${port}`).join("\n")}
              placeholder="meter.example:4002, по одному адресу на строку" spellCheck={false} required />
          </label>
        </>) : (
          <div className="field-grid">
            <label>Порт TCP <input name={name("tcp_port")} type="number" min={1} max={65535} defaultValue={server?.tcp_port} required /></label>
            <label>Разрешённые IPv4 через запятую <input name={name("sources")} defaultValue={server?.allowed_sources.join(", ")} required /></label>
          </div>
        )}
        <label>Расписание по UTC <input name={name("hours")} defaultValue={scheduleText(initial)} placeholder="Круглосуточно или 08:15–08:45, 23:30–01:00" spellCheck={false} /></label>
        {protocol === "raw" && <>
          <label className="checkbox">
            <input type="checkbox" name={name("serial")} checked={overrideSerial} onChange={(event) => setOverrideSerial(event.target.checked)} />
            Использовать параметры UART профиля
          </label>
          {overrideSerial && <div className="field-grid">
            <fieldset>
              <legend>Приём UART</legend>
              <SerialFormatFields prefix={name("rx")} initial={initial?.serial?.rx ?? defaultLine} />
            </fieldset>
            <fieldset>
              <legend>Передача UART</legend>
              <SerialFormatFields prefix={name("tx")} initial={initial?.serial?.tx ?? defaultLine} />
            </fieldset>
          </div>}
          <div className="field-grid">
            <label>Пауза сборки пакета, мс <input name={name("idle_ms")} type="number" min={0} max={1000} defaultValue={initial?.frame?.idle_ms ?? 150} required /></label>
            <label>Максимум байт в пакете <input name={name("max_bytes")} type="number" min={1} max={1024} defaultValue={initial?.frame?.max_bytes ?? 256} required /></label>
            <label>Максимальное время сборки, мс <input name={name("max_wait_ms")} type="number" min={1} max={60000} defaultValue={initial?.frame?.max_wait_ms} /></label>
            <label>Разделитель кадра, HEX <input name={name("delimiter_hex")} maxLength={32} pattern="([0-9a-fA-F]{2}){1,16}" defaultValue={initial?.frame?.delimiter_hex} /></label>
          </div>
        </>}
        {protocol === "raw_monitor" && <p>Получает данные от прозрачного профиля на том же порту. Передача команд в UART отключена.</p>}
        {protocol !== "modbus_tcp" && <>
          <label>Идентификация
            <select name={name("identity")} value={identity} onChange={(event) => setIdentity(event.target.value)}>
              <option value="">Без преамбулы</option>
              <option value="hex">Готовая преамбула (HEX)</option>
              <option value="serial_hex">Серийный номер и HEX</option>
            </select>
          </label>
          {identity === "hex" && <label>Преамбула (HEX)
            <input name={name("identification_hex")} defaultValue={initial?.identification_hex} pattern="([0-9a-fA-F]{2}){1,192}" maxLength={384} spellCheck={false} required />
          </label>}
          {identity === "serial_hex" && <div className="field-grid">
            <label>Серийный номер
              <input name={name("serial_number")} type="number" min={1} max={4294967295} defaultValue={preamble?.serial} required />
            </label>
            <label>Идентификатор (32 HEX-символа)
              <input name={name("custom_id_hex")} defaultValue={preamble?.customId} pattern="[0-9a-fA-F]{32}" maxLength={32} spellCheck={false} required />
            </label>
          </div>}
          {identity && <div className="field-grid">
            <label>Ожидаемый ответ на преамбулу, HEX
              <input name={name("ack_hex")} defaultValue={initial?.identification_ack?.expected_hex}
                pattern="([0-9a-fA-F]{2}){1,64}" maxLength={128} placeholder="Без подтверждения" spellCheck={false} />
            </label>
            <label>Тайм-аут подтверждения, мс
              <input name={name("ack_timeout_ms")} type="number" min={50} max={5000}
                defaultValue={initial?.identification_ack?.timeout_ms ?? 1000} />
            </label>
          </div>}
        </>}
      </>}
    </fieldset>
  );
}

function ConnectionProfiles({ initial }: { initial: TcpConnection[] }) {
  const [count, setCount] = useState(Math.max(3, Math.min(maxProfiles, initial.length)));
  return (
    <details>
      <summary>Профили TCP для приборов</summary>
      <p className="text-muted">До восьми профилей и восьми сокетов в каждый час UTC. Клиент занимает один сокет, сервер два.</p>
      {profileIndexes.slice(0, count).map((index) => <ConnectionFields key={index} index={index} initial={initial[index]} />)}
      {count < maxProfiles && <button type="button" className="secondary" onClick={() => setCount(count + 1)}>Добавить профиль</button>}
    </details>
  );
}

function object(value: unknown): Record<string, unknown> | undefined {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
}

function parseConfig(text: string): GatewayConfig {
  let config: Record<string, unknown> | undefined;
  try {
    config = object(JSON.parse(text));
  } catch {
    throw new Error("Проверьте синтаксис JSON-файла.");
  }
  const ethernet = object(object(config?.network)?.ethernet);
  const ports = object(config?.ports);
  if (config?.schema_version !== 1 || !ethernet || !object(config?.relay)
      || !object(ports?.rs232) || !object(ports?.rs485)) {
    throw new Error("Нужна полная конфигурация Ognivo с версией схемы 1.");
  }
  if (new TextEncoder().encode(JSON.stringify(config)).length > maxConfigBytes) {
    throw new Error("Конфигурация превышает 8 КиБ в компактном JSON.");
  }
  return config as unknown as GatewayConfig;
}

type EditorProps = {
  snapshot: ConfigSnapshot;
  disabled: boolean;
  onApply: (config: GatewayConfig, revision: number) => void;
};

export function ConfigEditor({ snapshot, disabled, onApply }: EditorProps) {
  const [base, setBase] = useState(snapshot);
  const [generation, setGeneration] = useState(0);
  const [json, setJson] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [importedFile, setImportedFile] = useState("");
  const fields = useRef<HTMLFormElement>(null);
  const fileRead = useRef(0);
  const stale = snapshot.active_revision !== base.active_revision;

  function reset() {
    setBase(snapshot);
    setGeneration((previous) => previous + 1);
    fileRead.current++;
    setImportedFile("");
    setJson(null);
    setError("");
  }

  function readFields() {
    const form = fields.current;
    if (!form || !form.reportValidity()) return null;
    try {
      setError("");
      return configuration(form, base.active_config);
    } catch (error) {
      if (!(error instanceof FieldError)) throw error;
      const field = form.elements.namedItem(error.field);
      if (field instanceof HTMLElement) {
        const details = field.closest("details");
        if (details) details.open = true;
        field.focus();
      }
      setError(error.message);
      return null;
    }
  }

  async function importConfig(event: ChangeEvent<HTMLInputElement>) {
    const input = event.currentTarget;
    const file = input.files?.[0];
    input.value = "";
    if (disabled || stale || !file) return;

    const read = ++fileRead.current;
    setError("");
    try {
      if (file.size > maxConfigFileBytes) throw new Error("JSON-файл должен занимать до 64 КиБ.");
      const config = parseConfig(await file.text());
      if (read !== fileRead.current) return;
      setJson(JSON.stringify(config, null, 2));
      setImportedFile(file.name);
    } catch (error) {
      if (read === fileRead.current) setError((error as Error).message);
    }
  }

  function applyFields(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (disabled || stale) return;
    fileRead.current++;
    const config = readFields();
    if (config) onApply(config, base.active_revision);
  }

  function applyJson(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (disabled || stale) return;
    fileRead.current++;
    let config: GatewayConfig;
    try {
      config = parseConfig(json ?? "");
    } catch (error) {
      setError((error as Error).message);
      return;
    }
    setError("");
    onApply(config, base.active_revision);
  }

  const initial = base.active_config;
  const buttons: ReactNode = <>
    <button type="submit" disabled={disabled || stale}>Применить на 90 секунд</button>
    <button type="button" className="secondary" onClick={reset} disabled={disabled}>Загрузить ревизию {snapshot.active_revision}</button>
  </>;

  return (
    <>
      <div className="toolbar toolbar-start">
        <span className="text-muted">Ревизия редактора {base.active_revision}</span>
        <button type="button" className="secondary" aria-pressed={json !== null} disabled={disabled}
          onClick={() => {
            fileRead.current++;
            if (json !== null) {
              setImportedFile("");
              setJson(null);
              setError("");
              return;
            }
            const config = readFields();
            if (config) setJson(JSON.stringify(config, null, 2));
          }}>{json === null ? "Править JSON" : "Вернуться к форме"}</button>
        <button type="button" className="secondary"
          onClick={() => downloadJson(snapshot.active_config, `ognivo-config-r${snapshot.active_revision}.json`)}>Скачать активные настройки</button>
      </div>
      <label>Импорт настроек из JSON
        <input type="file" accept=".json,application/json" onChange={importConfig} disabled={disabled || stale} />
      </label>
      {importedFile && <p role="status">
        Файл «{importedFile}» открыт как черновик. Проверьте Ethernet и адреса relay перед пробным применением.
      </p>}
      {stale && <p className="warning" role="status">Устройство сообщает ревизию {snapshot.active_revision}. Загрузите эти настройки перед изменением.</p>}
      {error && <p className="warning" role="alert">{error}</p>}
      <form key={generation} ref={fields} onSubmit={applyFields} hidden={json !== null} aria-label="Настройки шлюза">
        <fieldset className="editor-fields" disabled={disabled}>
          <EthernetFields initial={initial.network.ethernet} />
          <fieldset>
            <legend>Управляющий relay</legend>
            {initial.relay.policy === "vpn_required" && <p>Управление через WireGuard маршрутизатора и mTLS. Разрешены только заводские IPv4-адреса relay.</p>}
            <label>Основной relay
              <input name="relay.primary" type="url" defaultValue={initial.relay.endpoints[0]} maxLength={256} required />
            </label>
            <label>Резервные адреса
              <textarea name="relay.backups" defaultValue={initial.relay.endpoints.slice(1).join("\n")}
                placeholder="По одному WSS-адресу на строку, до восьми" rows={3} spellCheck={false} />
            </label>
            <div className="field-grid">
              <label>Идентификатор relay (HEX)
                <input name="relay.identification_hex" defaultValue={initial.relay.identification_hex}
                  pattern="([0-9a-fA-F]{2}){1,64}" maxLength={128} spellCheck={false} />
              </label>
              <label>Лимит данных WSS, байт
                <input name="relay.serial_chunk_bytes" type="number" min={256} max={4096}
                  defaultValue={initial.relay.serial_chunk_bytes} placeholder="4096" />
              </label>
            </div>
          </fieldset>
          <div className="field-grid">
            {ports.map((port) => <SerialFields key={port} port={port} initial={initial.ports[port]} />)}
          </div>
          <label>Опрос SHT30 через RS-485, с (0 отключает)
            <input name="sht30_interval_seconds" type="number" min={0} max={3600}
              defaultValue={initial.sht30_interval_seconds ?? 10} required />
          </label>
          <ConnectionProfiles initial={initial.connections ?? []} />
        </fieldset>
        <div className="toolbar toolbar-start">{buttons}</div>
      </form>
      {json !== null && <form onSubmit={applyJson} aria-label="JSON конфигурации">
        <label>Полная конфигурация
          <textarea rows={18} value={json} onChange={(event) => {
            fileRead.current++;
            setJson(event.target.value);
          }} disabled={disabled} spellCheck={false} required />
        </label>
        <div className="toolbar toolbar-start">{buttons}</div>
      </form>}
    </>
  );
}
