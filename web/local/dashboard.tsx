import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { ConfigEditor } from "../shared/config-editor";
import { DryContacts } from "../shared/dry-contacts";
import { downloadSupportReport, tcpAddressLabel, tcpIdentificationFailureLabel, tcpUplinkLabel, uplinkNames, type ConfigSnapshot, type DeviceStatus, type Ethernet, type EthernetReconnect, type GatewayConfig, type Job, type SupportReport } from "../shared/management";
import { ApiError, errorMessage, LocalApi, type EnrollmentState, type Session } from "./api";

const tabs = [
  ["status", "Состояние"],
  ["config", "Настройки"],
  ["firmware", "Прошивка"],
  ["diagnostics", "Диагностика"],
] as const;

const stateNames: Record<string, string> = {
  online: "Подключено",
  offline: "Отключено",
  connecting: "Подключение",
  listening: "Ожидает клиента",
  waiting: "Ожидание",
  disabled: "Отключено",
  idle: "Свободен",
  leased: "Занят",
  exchanging: "Обмен",
  fault: "Ошибка",
  trusted: "Подтверждено",
  unknown: "Не установлено",
};

const jobNames: Record<Job["state"], string> = {
  queued: "В очереди",
  accepted: "Принято шлюзом",
  awaiting_image: "Ожидает файл образа",
  receiving: "Запись образа",
  staged: "Образ проверен и готов к активации",
  applying: "Применяется",
  awaiting_confirmation: "Ожидает подтверждения",
  rebooting: "Шлюз перезагружается",
  trial: "Проверка новой версии",
  succeeded: "Обновление завершено",
  failed: "Обновление не установлено",
  rolled_back: "Шлюз вернулся к предыдущей версии",
  cancelled: "Отменено",
  expired: "Срок действия истёк",
  unknown_outcome: "Результат не подтверждён",
};

const progressing = new Set<Job["state"]>([
  "queued", "accepted", "receiving", "applying", "rebooting", "trial",
]);

type Snapshot = {
  config: ConfigSnapshot;
  status: DeviceStatus;
};

type DashboardProps = {
  session: Session;
  onLogout: (notice?: string) => void;
};

function reconnectHint(candidate: Ethernet, active?: Ethernet): EthernetReconnect | null {
  if (candidate.mode === "static" && (active?.mode !== "static" || active.address !== candidate.address)) {
    return { mode: "static", address: candidate.address };
  }
  return candidate.mode === "dhcp" && active?.mode === "static" ? { mode: "dhcp" } : null;
}

export function Dashboard({ session, onLogout }: DashboardProps) {
  const api = useMemo(() => new LocalApi(session), [session]);
  const [tab, setTab] = useState<(typeof tabs)[number][0]>("status");
  const [enrollment, setEnrollment] = useState<EnrollmentState>("disabled");
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [firmware, setFirmware] = useState<Job | null>(null);
  const [report, setReport] = useState<SupportReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [submittedReconnect, setSubmittedReconnect] = useState<EthernetReconnect | null>(null);
  const [configGeneration, setConfigGeneration] = useState(0);
  const running = useRef(false);
  const firmwareId = useRef<string | undefined>(undefined);
  const configRequest = useRef<{ body: string; key: string } | null>(null);
  const firmwareRequest = useRef<{ manifest: string; key: string } | null>(null);
  const admin = session.role === "admin";

  const reportError = useCallback((error: unknown) => {
    if (error instanceof ApiError && error.status === 401) {
      onLogout("Сеанс завершён. Войдите снова.");
    } else {
      setNotice(errorMessage(error));
    }
  }, [onLogout]);

  const refresh = useCallback(async (signal?: AbortSignal) => {
    // Keep device requests sequential so the UI leaves sockets available for other services.
    const status = await api.status(signal);
    const config = await api.config(signal);
    const current = await api.currentFirmwareJob(firmwareId.current, signal);
    if (signal?.aborted) return;
    firmwareId.current = current?.job_id;
    setFirmware(current);
    setSnapshot({ status, config });
    setSubmittedReconnect(null);
    if (admin) {
      const registration = await api.enrollment(signal).catch(error => {
        if (error instanceof ApiError && error.status === 404) return null;
        throw error;
      });
      if (!signal?.aborted) setEnrollment(registration?.state ?? "disabled");
    }
  }, [admin, api]);

  const trialId = snapshot?.config.trial?.job_id ?? snapshot?.config.trial_job_id;
  const active = Boolean(trialId || submittedReconnect || (firmware && progressing.has(firmware.state)));

  useEffect(() => {
    const controller = new AbortController();
    void refresh(controller.signal).catch((error: unknown) => {
      if (!controller.signal.aborted) reportError(error);
    });
    return () => controller.abort();
  }, [refresh, reportError]);

  useEffect(() => {
    if (!active || busy) return;
    const controller = new AbortController();
    let timer = setTimeout(tick, 1500);
    async function tick() {
      let wait = 1500;
      try {
        await refresh(controller.signal);
      } catch (error) {
        if (!controller.signal.aborted) reportError(error);
        wait = 4000;
      }
      if (!controller.signal.aborted) timer = setTimeout(tick, wait);
    }
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [active, busy, refresh, reportError]);

  function action(run: () => Promise<void>) {
    if (running.current) return;
    running.current = true;
    setBusy(true);
    setNotice("");
    void run().catch(reportError).finally(() => {
      running.current = false;
      setBusy(false);
    });
  }

  function apply(config: GatewayConfig, revision: number) {
    action(async () => {
      setSubmittedReconnect(reconnectHint(config.network.ethernet, snapshot?.config.active_config.network.ethernet));
      const body = JSON.stringify({ config, revision });
      if (configRequest.current?.body !== body) {
        configRequest.current = { body, key: crypto.randomUUID() };
      }
      try {
        await api.startTrial(config, revision, configRequest.current.key);
      } catch (error) {
        if (error instanceof ApiError) setSubmittedReconnect(null);
        if (error instanceof ApiError && error.code === "stale_revision") {
          await refresh();
        }
        throw error;
      }
      configRequest.current = null;
      await refresh();
    });
  }

  function finish(confirm: boolean) {
    if (!trialId) return;
    action(async () => {
      await api.finishTrial(trialId, confirm, crypto.randomUUID());
      await refresh();
      setConfigGeneration((previous) => previous + 1);
    });
  }

  function upload(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const files = new FormData(event.currentTarget);
    action(async () => {
      const image = files.get("image");
      if (!(image instanceof File) || image.size < 1 || image.size > 4194304) {
        throw new Error("Выберите образ приложения размером до 4 МиБ.");
      }
      let job = firmware?.state === "awaiting_image" ? firmware : null;
      if (!job) {
        const manifestFile = files.get("manifest");
        if (!(manifestFile instanceof File) || manifestFile.size < 1 || manifestFile.size > 8192) {
          throw new Error("Выберите подписанный манифест размером до 8 КиБ.");
        }
        const manifest = (await manifestFile.text()).trim();
        if (firmwareRequest.current?.manifest !== manifest) {
          firmwareRequest.current = { manifest, key: crypto.randomUUID() };
        }
        job = await api.startFirmwareJob(manifest, firmwareRequest.current.key);
        firmwareRequest.current = null;
      }
      firmwareId.current = job.job_id;
      setFirmware(job);
      try {
        await api.uploadFirmware(job.job_id, image);
      } catch (error) {
        try {
          setFirmware(await api.currentFirmwareJob(job.job_id));
        } catch {
          // Preserve the last device report while the original error is shown.
        }
        throw error;
      }
      await refresh();
    });
  }

  function activate() {
    if (!firmware || !window.confirm("Активировать проверенный образ и перезагрузить шлюз?")) return;
    action(async () => {
      await api.activateFirmware(firmware.job_id, crypto.randomUUID());
      setFirmware({ ...firmware, state: "rebooting", progress_percent: undefined });
    });
  }

  const trial = snapshot?.config.trial;
  const reconnect = trial?.state === "reverting" ? null : trial?.ethernet_reconnect ?? submittedReconnect;
  const confirmed = snapshot?.config.last_trial;
  const canConfirm = !trial || (trial.state === "awaiting_confirmation" && trial.remaining_seconds > 0);
  const canUpload = !firmware || (!progressing.has(firmware.state) && firmware.state !== "staged");

  return (
    <>
      <header className="site-header">
        <div className="shell header-content">
          <div className="brand">Огниво <span>Пульс G1</span></div>
          <button type="button" className="header-button" disabled={busy} onClick={() => action(async () => {
            await api.logout();
            onLogout();
          })}>Выйти</button>
        </div>
      </header>
      <main className="shell dashboard">
        <nav className="tabs" aria-label="Управление шлюзом">
          {tabs.map(([value, title]) => <button key={value} type="button" onClick={() => setTab(value)}
            aria-current={tab === value ? "page" : undefined}>{title}</button>)}
        </nav>
        {notice && <p role="alert" className="warning">{notice}</p>}
        {!snapshot && <section>
          <h1>Связь со шлюзом</h1>
          <button type="button" disabled={busy} onClick={() => action(() => refresh())}>Обновить</button>
        </section>}
        {snapshot && <>
          <section hidden={tab !== "status"} aria-labelledby="heading-status">
            <h1 id="heading-status">Состояние шлюза</h1>
            <dl className="device-facts">
              <dt>Серийный номер</dt><dd>{snapshot.status.serial}</dd>
              <dt>Прошивка</dt><dd>{snapshot.status.fw_version}</dd>
              <dt>Активный слот</dt><dd>{snapshot.status.active_slot ?? "—"}</dd>
              <dt>Relay</dt><dd>{stateNames[snapshot.status.link] ?? snapshot.status.link}</dd>
              {snapshot.status.uplink && snapshot.status.uplink !== "none" && (
                <><dt>Канал управления</dt><dd>{uplinkNames[snapshot.status.uplink]}</dd></>
              )}
              <dt>Время</dt><dd>{stateNames[snapshot.status.time_quality] ?? snapshot.status.time_quality}</dd>
              <dt>Ревизия</dt><dd>{snapshot.config.active_revision}</dd>
              {snapshot.status.tcp_connections?.map((state, index) => <div className="fact-pair" key={index}>
                <dt>TCP {index + 1}</dt>
                <dd>{stateNames[state] ?? state}{tcpAddressLabel(snapshot.status.tcp_client_address_positions?.[index])}{tcpUplinkLabel(snapshot.status.tcp_client_uplinks?.[index])} {admin && snapshot.status.tcp_wake_supported && state !== "disabled" && (
                  <button type="button" className="secondary"
                    disabled={busy || Boolean(snapshot.config.trial_job_id) || snapshot.status.time_quality !== "trusted"}
                    onClick={() => action(async () => {
                      await api.wakeConnection(index + 1, snapshot.config.active_revision);
                      await refresh();
                      setNotice(`Временное включение TCP ${index + 1} запрошено.`);
                    })}>
                    Включить TCP {index + 1} на 2 минуты
                  </button>
                )}
                {snapshot.status.tcp_identification_failures?.[index] && (
                  <div>{tcpIdentificationFailureLabel(snapshot.status.tcp_identification_failures[index])}</div>
                )}</dd>
              </div>)}
            </dl>
            <div className="toolbar toolbar-start">
              <button type="button" disabled={busy} onClick={() => action(() => refresh())}>Обновить</button>
              {admin && <button type="button" className="secondary" disabled={busy} onClick={() => action(async () => {
                await api.setClock();
                await refresh();
              })}>Передать время с компьютера</button>}
            </div>
            <h2>Последовательные порты</h2>
            <div className="table-scroll">
              <table>
                <thead><tr><th>Порт</th><th>Состояние</th><th>Приём, байт</th><th>Передача, байт</th><th>Тайм-ауты</th></tr></thead>
                <tbody>{Object.entries(snapshot.status.ports).map(([port, item]) => <tr key={port}>
                  <th scope="row">{port.toUpperCase()}</th><td>{stateNames[item.state] ?? item.state}</td>
                  <td>{item.rx_bytes}</td><td>{item.tx_bytes}</td><td>{item.timeouts}</td>
                </tr>)}</tbody>
              </table>
            </div>
            {admin && !["disabled", "enrolled"].includes(enrollment) && <div>
              <h2>Регистрация во Fleet</h2>
              {enrollment === "restart_required" ? <>
                <p>Клиентский сертификат сохранён. Перезапустите шлюз для подключения.</p>
                <button type="button" disabled={busy} onClick={() => action(async () => {
                  await api.restartAfterEnrollment();
                  onLogout("Шлюз перезапускается. После запуска подключитесь снова.");
                })}>Перезапустить шлюз</button>
              </> : <form onSubmit={event => {
                event.preventDefault();
                const form = event.currentTarget;
                const claim = String(new FormData(form).get("claim_token") ?? "");
                action(async () => {
                  const result = await api.enroll(claim);
                  setEnrollment(result.state);
                  if (result.state === "restart_required") form.reset();
                });
              }}>
                <p role="status">{enrollment === "pending"
                  ? "Заявка принята. После публикации сертификата отправьте тот же код ещё раз."
                  : "Откройте сервисный режим и введите код, созданный для этого шлюза во Fleet."}</p>
                <label>Код регистрации
                  <input name="claim_token" type="password" autoComplete="off" minLength={43} maxLength={43}
                    pattern={String.raw`[A-Za-z0-9_\-]{43}`} required disabled={busy} />
                </label>
                <button type="submit" disabled={busy}>{enrollment === "pending" ? "Проверить сертификат" : "Зарегистрировать"}</button>
              </form>}
            </div>}
          </section>
          <section hidden={tab !== "config"} aria-labelledby="heading-config">
            <h1 id="heading-config">Настройки</h1>
            {(trialId || reconnect) && (
              <div className="operation" role="status">
                <strong>Пробное применение</strong>
                <p>{trial?.state === "applying"
                  ? "Шлюз применяет конфигурацию."
                  : !trialId ? "Проверяем состояние пробы."
                  : trial?.state === "reverting"
                    ? "Шлюз возвращает прежние настройки."
                    : "Подтвердите связь по актуальному адресу шлюза."}</p>
                {trial && <p>Осталось {trial.remaining_seconds} с · кандидат {trial.config_revision}</p>}
                {reconnect && <p>
                  {reconnect.mode === "static"
                    ? `IPv4 кандидата ${reconnect.address}.`
                    : "Адрес кандидата выдаст DHCP. Найдите его в списке аренд."}
                  {" "}Направьте зарегистрированное HTTPS-имя шлюза на этот адрес и откройте страницу по имени.
                </p>}
                {admin && trialId && <div className="toolbar toolbar-start">
                  <button type="button" disabled={busy || !canConfirm} onClick={() => finish(true)}>Подтвердить настройки</button>
                  <button type="button" className="secondary" disabled={busy || trial?.state === "reverting"}
                    onClick={() => finish(false)}>Вернуть прежние</button>
                </div>}
              </div>
            )}
            {!trialId && confirmed && <p role="status">
              {confirmed.state === "succeeded" ? "Настройки подтверждены."
                : confirmed.state === "cancelled" ? "Проба отменена." : "Шлюз восстановил прежние настройки."}
            </p>}
            {admin
              ? <ConfigEditor key={configGeneration} snapshot={snapshot.config} disabled={busy || Boolean(trialId || submittedReconnect)} onApply={apply} />
              : <pre>{JSON.stringify(snapshot.config.active_config, null, 2)}</pre>}
          </section>
          <section hidden={tab !== "firmware"} aria-labelledby="heading-firmware">
            <h1 id="heading-firmware">Прошивка</h1>
            <p>Установлена {snapshot.status.fw_version}{snapshot.status.active_slot ? ` · ${snapshot.status.active_slot}` : ""}</p>
            {firmware && (
              <div className="operation" role="status">
                <strong>{jobNames[firmware.state] ?? firmware.state}</strong>
                {firmware.progress_percent !== undefined && <progress max={100} value={firmware.progress_percent}>{firmware.progress_percent}%</progress>}
                {firmware.applied_version && <p>Версия {firmware.applied_version}{firmware.active_slot ? ` · ${firmware.active_slot}` : ""}</p>}
                {firmware.reason && <p>{firmware.reason}</p>}
              </div>
            )}
            <div className="toolbar toolbar-start">
              <button type="button" className="secondary" disabled={busy} onClick={() => action(() => refresh())}>Проверить состояние</button>
              {admin && firmware?.state === "staged" && <button type="button" disabled={busy || Boolean(trialId)} onClick={activate}>Активировать и перезагрузить</button>}
            </div>
            {admin && canUpload && <form onSubmit={upload} className="upload-form" aria-label="Загрузка прошивки">
              {firmware?.state !== "awaiting_image" && <label>Подписанный манифест (.jws)
                <input name="manifest" type="file" accept=".jws" disabled={busy} required />
              </label>}
              <label>Образ приложения (.bin)
                <input name="image" type="file" accept=".bin" disabled={busy} required />
              </label>
              <button type="submit" disabled={busy || Boolean(trialId)}>Проверить и загрузить</button>
            </form>}
          </section>
          <section hidden={tab !== "diagnostics"} aria-labelledby="heading-diagnostics">
            <h1 id="heading-diagnostics">Диагностика</h1>
            <button type="button" disabled={busy} onClick={() => action(async () => setReport(await api.supportReport()))}>Показать журнал</button>
            <button type="button" disabled={busy} onClick={() => action(async () => downloadSupportReport(await api.supportReport()))}>Скачать отчёт</button>
            <DryContacts inputs={report?.diagnostics.dry_contacts} />
            {report && (report.events.length > 0
              ? <ul className="events">{report.events.map((event, index) => (
                  <li key={index}>{event.previous_boot ? "Прошлая загрузка · " : ""}{Math.floor(event.monotonic_ms / 1000)} с · {event.level} · {event.code}</li>
                ))}</ul>
              : <p>Журнал пуст.</p>)}
          </section>
        </>}
      </main>
    </>
  );
}
