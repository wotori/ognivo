import { useEffect, useState, type FormEvent } from "react";
import { ConfigEditor } from "../shared/config-editor";
import { DryContacts } from "../shared/dry-contacts";
import { downloadSupportReport, tcpAddressLabel, tcpIdentificationFailureLabel, tcpUplinkLabel, uplinkNames, type ConfigSnapshot, type GatewayConfig, type Job } from "../shared/management";
import { describeError, FleetApi, FleetError, type FleetConfig, type FleetDevice, type FleetJob, type Release, type Session } from "./api";
import { EnrollmentPanel } from "./enrollment";
import { RotationPanel } from "./rotation";

export const linkNames: Record<string, string> = {
  online: "В сети", offline: "Вне сети", connecting: "Подключается",
  listening: "Ожидает клиента", waiting: "Ожидает", disabled: "Отключено",
};

export const jobNames: Record<Job["state"], string> = {
  queued: "В очереди",
  accepted: "Принято",
  awaiting_image: "Ожидает образ",
  receiving: "Записывает образ",
  staged: "Образ проверен",
  applying: "Применяет",
  awaiting_confirmation: "Ожидает подтверждения",
  rebooting: "Перезагрузка",
  trial: "Проверяет новую версию",
  succeeded: "Завершено",
  failed: "Ошибка",
  rolled_back: "Выполнен откат",
  cancelled: "Отменено",
  expired: "Истёк срок",
  unknown_outcome: "Результат неизвестен",
};

const kindNames: Record<Job["kind"], string> = {
  config: "Настройки", firmware_update: "Прошивка", diagnostics: "Диагностика", connection: "TCP-профиль",
};

const ongoing = new Set<Job["state"]>([
  "queued", "accepted", "awaiting_image", "receiving", "staged", "applying",
  "awaiting_confirmation", "rebooting", "trial", "unknown_outcome",
]);

export function timeLabel(value?: string | null) {
  return value && Number.isFinite(Date.parse(value)) ? new Date(value).toLocaleString("ru-RU") : "—";
}

function fresh(status: FleetDevice) {
  if (!status.observed_at || status.link !== "online") return false;
  const age = Date.now() - Date.parse(status.observed_at);
  return age >= -5000 && age <= 60_000;
}

type DeviceProps = {
  id: string;
  api: FleetApi;
  session: Session;
  onExpired: () => void;
};

type Core = {
  device: FleetDevice;
  config: FleetConfig | null;
};

type History = { items: FleetJob[]; next: string | null };
type EditBase = { etag: string | null; generation: number };

export function DevicePanel({ id, api, session, onExpired }: DeviceProps) {
  const [core, setCore] = useState<Core | null>(null);
  const [history, setHistory] = useState<History | null>(null);
  const [catalog, setCatalog] = useState<Release[] | null>(null);
  const [selected, setSelected] = useState<FleetJob | null>(null);
  const [closing, setClosing] = useState<{ job: string; trial: string } | null>(null);
  const [editBase, setEditBase] = useState<EditBase | null>(null);
  const [section, setSection] = useState<"summary" | "config" | "firmware" | "jobs" | "enrollment" | "rotation">("summary");
  const [problem, setProblem] = useState("");
  const [historyProblem, setHistoryProblem] = useState("");
  const [catalogProblem, setCatalogProblem] = useState("");
  const [busy, setBusy] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const canConfigure = session.scopes.includes("gateway.configure");
  const canUpdate = session.scopes.includes("gateway.update");
  const canDiagnose = session.scopes.includes("gateway.diagnose");
  const canEnroll = session.scopes.includes("gateway.enroll");
  const selectedId = selected?.job_id;
  const nextHistory = history?.next;

  useEffect(() => {
    if (busy) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function read() {
      try {
        const [device, config] = await Promise.all([
          api.device(id, controller.signal), api.config(id, controller.signal),
        ]);
        if (controller.signal.aborted) return;
        setCore({ device, config });
        if (config?.reported) setEditBase((prior) => prior ?? { etag: config.etag, generation: 0 });

        const page = await api.jobs(id, undefined, controller.signal).catch((error: unknown) => {
          if (controller.signal.aborted) return null;
          if (error instanceof FleetError && error.status === 401) throw error;
          setHistoryProblem(describeError(error));
          return null;
        });
        if (controller.signal.aborted) return;
        if (page) {
          setHistoryProblem("");
          setHistory((previous) => {
            const latestIds = new Set(page.items.map((job) => job.job_id));
            const oldPages = previous?.items.filter((job) => !latestIds.has(job.job_id)) ?? [];
            return { items: [...page.items, ...oldPages], next: oldPages.length ? nextHistory ?? null : page.next_cursor };
          });
        }
        if (selectedId) {
          const job = await api.job(id, selectedId, controller.signal);
          if (!controller.signal.aborted) setSelected(job);
        }
      } catch (error) {
        if (controller.signal.aborted) return;
        if (error instanceof FleetError && error.status === 401) onExpired();
        else setProblem(describeError(error));
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(read, 3500);
      }
    }
    void read();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [api, id, selectedId, nextHistory, busy, refresh, onExpired]);

  useEffect(() => {
    if (!canUpdate) return;
    const controller = new AbortController();
    void api.releases(id, controller.signal).then((releases) => {
      if (!controller.signal.aborted) {
        setCatalog(releases);
        setCatalogProblem("");
      }
    }).catch((error: unknown) => {
      if (controller.signal.aborted) return;
      if (error instanceof FleetError && error.status === 401) onExpired();
      else setCatalogProblem(describeError(error));
    });
    return () => controller.abort();
  }, [api, id, canUpdate, refresh, onExpired]);

  function run(action: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setProblem("");
    void action().catch((error: unknown) => {
      if (error instanceof FleetError && error.status === 401) onExpired();
      else {
        if (error instanceof FleetError && error.code === "release_digest_mismatch") {
          setCatalog(null);
          setRefresh((value) => value + 1);
        }
        setProblem(describeError(error));
      }
    }).finally(() => setBusy(false));
  }

  function note(job: FleetJob, target: "config" | "firmware" | "jobs") {
    setHistory((previous) => ({
      next: previous?.next ?? null,
      items: [job, ...(previous?.items.filter((item) => item.job_id !== job.job_id) ?? [])],
    }));
    setSelected(job);
    setSection(target);
  }

  const reported = core?.config?.reported;
  const trial = reported?.trial;
  const available = Boolean(core && fresh(core.device));
  const reportedAge = core?.device.observed_at ? Math.max(0, Date.now() - Date.parse(core.device.observed_at)) : Infinity;
  const hasTrialWindow = Boolean(trial && trial.remaining_seconds * 1000 > reportedAge);
  const trialInProgress = Boolean(trial || reported?.trial_job_id);
  const editingStale = Boolean(editBase && editBase.etag !== core?.config?.etag);
  const activeJobs = history?.items.filter((job) => ongoing.has(job.state)) ?? [];
  const configPending = activeJobs.some((job) => job.kind === "config");
  const updatePending = activeJobs.some((job) => job.kind === "firmware_update");
  const latestOta = history?.items.find((job) => job.kind === "firmware_update");
  const shownOta = selected?.kind === "firmware_update" ? selected : latestOta;
  const closingPending = Boolean(closing?.trial === trial?.job_id &&
    activeJobs.some((job) => job.job_id === closing?.job));

  function start(config: GatewayConfig, baseRevision: number) {
    const etag = editBase?.etag;
    if (!etag || !available || editingStale || trialInProgress || configPending || updatePending) return;
    run(async () => note(await api.startTrial(id, config, baseRevision, etag), "config"));
  }

  function finish(confirm: boolean) {
    if (!trial || !available || !hasTrialWindow || trial.state === "reverting" || closingPending ||
        (confirm && trial.state !== "awaiting_confirmation")) return;
    run(async () => {
      const job = await api.finishTrial(id, trial, confirm);
      setClosing({ trial: trial.job_id, job: job.job_id });
      note(job, "config");
    });
  }

  function schedule(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const inputs = new FormData(event.currentTarget);
    const idToInstall = String(inputs.get("release") ?? "");
    const release = catalog?.find((item) => item.release_id === idToInstall);
    if (!release || updatePending || trialInProgress || configPending) return;
    const startAt = String(inputs.get("notBefore") ?? "");
    const time = startAt ? new Date(startAt) : null;
    if (time && (!Number.isFinite(time.getTime()) || time.getTime() <= Date.now() || time.getTime() - Date.now() > 23 * 3600_000)) {
      setProblem("Выберите время в течение ближайших 23 часов.");
      return;
    }
    if (!window.confirm(`Подготовить обновление до ${release.version} (${release.release_id}, SHA-256 ${release.sha256.slice(0, 12)})? Шлюз перезагрузится после проверки образа.`)) return;
    run(async () => note(await api.schedule(id, release, time?.toISOString()), "firmware"));
  }

  if (!core) {
    return <section aria-labelledby="heading-device-loading">
      <h1 id="heading-device-loading">Шлюз</h1>
      {problem ? <p className="warning" role="alert">{problem}</p> : <p role="status">Загружаем сведения…</p>}
      {problem && <button type="button" onClick={() => { setProblem(""); setRefresh((n) => n + 1); }}>Повторить</button>}
    </section>;
  }

  return (
    <article className="device-panel">
      <header className="device-header">
        <div><h1>{core.device.serial}</h1><p>{core.device.hw_revision} · {core.device.fw_version}</p></div>
        <span className={available ? "link-status online" : "link-status"}>{core.device.link === "online" && !available ? "Отчёт устарел" : linkNames[core.device.link] ?? core.device.link}</span>
      </header>
      <nav className="tabs" aria-label="Шлюз">
        {([
          ["summary", "Состояние"], ["config", "Настройки"], ["firmware", "Прошивка"], ["jobs", "Работы"],
        ] as const).map(([key, label]) => <button type="button" aria-current={section === key ? "page" : undefined}
          key={key} onClick={() => setSection(key)}>{label}</button>)}
        {canEnroll && <button type="button" aria-current={section === "enrollment" ? "page" : undefined}
          onClick={() => setSection("enrollment")}>Регистрация</button>}
        {canEnroll && <button type="button" aria-current={section === "rotation" ? "page" : undefined}
          onClick={() => setSection("rotation")}>Ротация сертификата</button>}
      </nav>
      {problem && <p className="warning" role="alert">{problem}</p>}
      {canEnroll && section === "enrollment" && <EnrollmentPanel id={id} api={api} onExpired={onExpired} />}
      {canEnroll && section === "rotation" && <RotationPanel id={id} api={api} onExpired={onExpired} online={available} />}
      <section hidden={section !== "summary"} aria-labelledby="heading-summary">
        <h2 id="heading-summary">Состояние шлюза</h2>
        <dl className="facts">
          <dt>Идентификатор</dt><dd>{core.device.device_id}</dd>
          <dt>Последний отчёт</dt><dd>{timeLabel(core.device.observed_at)}</dd>
          {core.device.uplink && core.device.uplink !== "none" && (
            <><dt>Канал управления</dt><dd>{uplinkNames[core.device.uplink]}</dd></>
          )}
          <dt>Активный слот</dt><dd>{core.device.active_slot ?? "—"}</dd>
          {core.device.tcp_connections?.map((state, index) =>
            <div className="fact-pair" key={index}>
              <dt>TCP {index + 1}</dt>
              <dd>{linkNames[state] ?? state}{tcpAddressLabel(core.device.tcp_client_address_positions?.[index])}{tcpUplinkLabel(core.device.tcp_client_uplinks?.[index])} {core.device.tcp_wake_supported && canConfigure
                && reported && state !== "disabled" && (
                  <button type="button" className="secondary"
                    disabled={busy || !available || trialInProgress || configPending || updatePending}
                    onClick={() => run(async () => note(await api.wakeConnection(id, index + 1, reported.active_revision), "jobs"))}>
                    Включить TCP {index + 1} на 2 минуты
                  </button>
              )}
              {core.device.tcp_identification_failures?.[index] && (
                <div>{tcpIdentificationFailureLabel(core.device.tcp_identification_failures[index])}</div>
              )}</dd>
            </div>)}
        </dl>
        <div className="table-scroll"><table>
          <thead><tr><th>Порт</th><th>Состояние</th><th>RX, байт</th><th>TX, байт</th><th>Тайм-ауты</th></tr></thead>
          <tbody>{Object.entries(core.device.ports).map(([name, port]) => <tr key={name}>
            <th scope="row">{name.toUpperCase()}</th><td>{port.state}</td>
            <td>{port.rx_bytes}</td><td>{port.tx_bytes}</td><td>{port.timeouts}</td>
          </tr>)}</tbody>
        </table></div>
        <div className="toolbar toolbar-start">
          <button type="button" className="secondary" disabled={busy} onClick={() => {
            setProblem("");
            setRefresh((n) => n + 1);
          }}>Обновить</button>
          {canDiagnose && <button type="button" disabled={busy || !available}
            onClick={() => run(async () => note(await api.diagnose(id), "jobs"))}>Собрать диагностику</button>}
        </div>
      </section>
      <section hidden={section !== "config"} aria-labelledby="heading-config">
        <h2 id="heading-config">Конфигурация</h2>
        {core.config && reported ? <>
          <ConfigSummary config={core.config} reported={reported} />
          {!available && <p className="warning">Для изменения настроек нужен свежий отчёт от подключённого шлюза.</p>}
          {trialInProgress && <div className="operation" role="status">
            <strong>Пробная конфигурация</strong>
            {trial ? <>
              <p>{trial.state === "applying" ? "Шлюз применяет настройки."
                : trial.state === "reverting" ? "Шлюз восстанавливает прежние настройки."
                : "Кандидат применён. Проверьте связь перед подтверждением."}</p>
              <p>Ревизия кандидата {trial.config_revision} · осталось по последнему отчёту {trial.remaining_seconds} с</p>
              {canConfigure && <div className="toolbar toolbar-start">
                <button type="button" onClick={() => finish(true)} disabled={busy || !available || closingPending ||
                  trial.state !== "awaiting_confirmation" || !hasTrialWindow}>Подтвердить настройки</button>
                <button type="button" className="secondary" onClick={() => finish(false)} disabled={busy || !available ||
                  closingPending || trial.state === "reverting" || !hasTrialWindow}>Отменить пробу</button>
              </div>}
            </> : <p>Шлюз сообщает о пробе. Для подтверждения с сервера требуется отчёт о применённом кандидате.</p>}
          </div>}
          {editBase && canConfigure && <>
            {editingStale && <p className="warning" role="status">Желаемая ревизия изменилась после открытия редактора.</p>}
            {(editingStale || !editBase.etag) && <button type="button" className="secondary" disabled={busy}
              onClick={() => setEditBase({ etag: core.config?.etag ?? null, generation: editBase.generation + 1 })}>Открыть текущую ревизию</button>}
            <ConfigEditor key={editBase.generation} snapshot={reported}
              disabled={busy || !available || editingStale || !editBase.etag || trialInProgress ||
                configPending || updatePending} onApply={start} />
          </>}
          {selected?.kind === "config" && <JobDetails job={selected} />}
        </> : <p>Шлюз ещё не передавал настройки.</p>}
      </section>
      <section hidden={section !== "firmware"} aria-labelledby="heading-firmware">
        <h2 id="heading-firmware">Прошивка</h2>
        <p>Установлена {core.device.fw_version}{core.device.active_slot ? ` · ${core.device.active_slot}` : ""}</p>
        {shownOta && <JobDetails job={shownOta} />}
        {canUpdate && (catalogProblem
          ? <p className="warning" role="alert">{catalogProblem}</p>
          : catalog === null ? <p>Загружаем каталог…</p>
            : !catalog.length ? <p>Совместимых релизов нет.</p>
              : <form key={refresh} className="update-form" aria-label="Обновление устройства" onSubmit={schedule}>
                  <label>Подписанный релиз
                    <select name="release" required defaultValue="">
                      <option value="" disabled>Выбрать релиз</option>
                      {catalog.map((release) => <option key={release.release_id} value={release.release_id}>
                        {release.version} · {release.release_id} · {release.channel} · {Math.ceil(release.image_size / 1024)} КиБ
                      </option>)}
                    </select>
                  </label>
                  <label>Запланировать на местное время <input name="notBefore" type="datetime-local" /></label>
                  <button type="submit" disabled={busy || updatePending || trialInProgress || configPending}>Поставить обновление в очередь</button>
                </form>)}
      </section>
      <section hidden={section !== "jobs"} aria-labelledby="heading-jobs">
        <h2 id="heading-jobs">Работы</h2>
        {historyProblem && <p className="warning" role="alert">{historyProblem}</p>}
        {selected && <JobDetails job={selected} />}
        {history?.items.length ? (
          <ul className="job-list">{history.items.map((job) => <li key={job.job_id}>
            <button type="button" className="secondary" onClick={() => setSelected(job)}>
              {kindNames[job.kind] ?? job.kind} · {jobNames[job.state] ?? job.state}
            </button><time>{timeLabel(job.updated_at)}</time>
          </li>)}</ul>
        ) : !historyProblem && <p>{history ? "Работ пока нет." : "Загружаем работы…"}</p>}
        {history?.next && <button type="button" className="secondary" disabled={busy} onClick={() => run(async () => {
          const page = await api.jobs(id, history.next ?? undefined);
          const known = new Set(history.items.map((job) => job.job_id));
          setHistory({ items: [...history.items, ...page.items.filter((job) => !known.has(job.job_id))], next: page.next_cursor });
        })}>Ещё работы</button>}
      </section>
    </article>
  );
}

function ConfigSummary({ config, reported }: { config: FleetConfig; reported: ConfigSnapshot }) {
  return (
    <div className="config-summary">
      <dl className="facts">
        <dt>Текущая ревизия шлюза</dt><dd>{reported.active_revision}</dd>
        <dt>Желаемая ревизия Fleet</dt><dd>{config.desired_revision}</dd>
        {reported.last_trial && <>
          <dt>Последняя проба</dt><dd>{jobNames[reported.last_trial.state]} · кандидат {reported.last_trial.config_revision}</dd>
        </>}
      </dl>
      <details>
        <summary>Сравнить снимки конфигурации</summary>
        <div className="field-grid">
          <div><h3>Применённая</h3><pre>{JSON.stringify(reported.active_config, null, 2)}</pre></div>
          <div><h3>Желаемая</h3><pre>{JSON.stringify(config.desired_config, null, 2)}</pre></div>
        </div>
      </details>
    </div>
  );
}

const otaReasons: Record<string, string> = {
  image_verification: "Шлюз не подтвердил содержимое активного слота",
  image_digest_missing: "Шлюз не передал SHA-256 установленного образа",
  image_digest_mismatch: "SHA-256 установленного образа отличается от манифеста",
  image_manifest_unavailable: "Манифест задания недоступен для проверки",
  image_metadata_mismatch: "Версия или слот установленного образа не подтверждены",
};

function JobDetails({ job }: { job: FleetJob }) {
  const diagnostics = job.kind === "diagnostics" ? job.diagnostics : undefined;
  return (
    <div className="operation" role="status">
      <strong>{kindNames[job.kind] ?? job.kind} · {jobNames[job.state] ?? job.state}</strong>
      {job.progress_percent !== undefined && <progress value={job.progress_percent} max={100}>{job.progress_percent}%</progress>}
      {job.applied_version && <p>Версия {job.applied_version}{job.active_slot ? ` · ${job.active_slot}` : ""}</p>}
      {job.applied_sha256 && <p title={job.applied_sha256}>SHA-256 {job.applied_sha256.slice(0, 12)}…</p>}
      {job.reason && <p>{otaReasons[job.reason] ?? job.reason}</p>}
      <dl className="facts">
        <dt>Работа</dt><dd>{job.job_id}</dd>
        {job.updated_at && <><dt>Обновлена</dt><dd>{timeLabel(job.updated_at)}</dd></>}
      </dl>
      {job.events?.length ? <ul>{job.events.map((item, index) => <li key={index}>{item.previous_boot ? "Прошлая загрузка · " : ""}{item.level} · {item.code}</li>)}</ul> : null}
      <DryContacts inputs={diagnostics?.dry_contacts} />
      {diagnostics && <button type="button" onClick={() => downloadSupportReport({ diagnostics, events: job.events ?? [] })}>Скачать отчёт</button>}
    </div>
  );
}
