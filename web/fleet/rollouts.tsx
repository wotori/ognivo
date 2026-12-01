import { useEffect, useState, type FormEvent } from "react";
import type { FirmwareRollout } from "../shared/management";
import { describeError, FleetApi, FleetError, type FleetDevice, type Release } from "./api";
import { jobNames, timeLabel } from "./device-panel";

const rolloutNames: Record<FirmwareRollout["state"], string> = {
  running: "Выполняется", awaiting_approval: "Ожидает одобрения следующей волны",
  blocked: "Требует проверки", completed: "Завершена", cancelled: "Отменена",
};

const auditNames = { create: "Запуск пилота", advance: "Одобрение волны", cancel: "Отмена" };
const waveName = (number: number) => number === 1 ? "Пилотная волна" : `Волна ${number}`;

type Props = {
  id: string;
  api: FleetApi;
  devices: FleetDevice[];
  onExpired: () => void;
};

export function RolloutPanel({ id, api, devices, onExpired }: Props) {
  const [creating, setCreating] = useState(false);
  const [items, setItems] = useState<FirmwareRollout[] | null>(null);
  const [next, setNext] = useState<string | null>(null);
  const [current, setCurrent] = useState<FirmwareRollout | null>(null);
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);
  const [reload, setReload] = useState(0);
  const pollingPaused = Boolean(id && busy);

  useEffect(() => {
    if (pollingPaused) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function refresh() {
      try {
        if (id) {
          const view = await api.rollout(id, controller.signal);
          if (!controller.signal.aborted) setCurrent(view);
        } else {
          const page = await api.rollouts(undefined, controller.signal);
          if (!controller.signal.aborted) {
            setItems(page.items);
            setNext(page.next_cursor);
          }
        }
      } catch (error) {
        if (!controller.signal.aborted) {
          if (error instanceof FleetError && error.status === 401) onExpired();
          else setProblem(describeError(error));
        }
      } finally {
        if (id && !controller.signal.aborted) timer = setTimeout(refresh, 5000);
      }
    }
    void refresh();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [api, id, pollingPaused, reload, onExpired]);

  function run(task: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setProblem("");
    void task().catch((error: unknown) => {
      if (error instanceof FleetError && error.status === 401) onExpired();
      else {
        if (error instanceof FleetError && error.code === "release_digest_mismatch") {
          setReload((value) => value + 1);
        }
        setProblem(describeError(error));
      }
    }).finally(() => setBusy(false));
  }

  return <section aria-labelledby="rollout-heading">
    <h1 id="rollout-heading">Кампании OTA</h1>
    {problem && <p role="alert" className="warning">{problem}</p>}
    {id ? <>
      <a href="#rollouts">Все кампании</a>
      {current ? <RolloutDetails rollout={current} busy={busy}
        advance={() => run(async () => setCurrent(await api.advanceRollout(id, current.active_wave + 1)))}
        cancel={() => run(async () => setCurrent(await api.cancelRollout(id)))} /> : <p>{problem ? "Кампания недоступна." : "Загружаем кампанию…"}</p>}
    </> : <>
      <div className="toolbar toolbar-start">
        <button type="button" onClick={() => setCreating(!creating)} aria-expanded={creating}>{creating ? "Скрыть форму" : "Новая кампания"}</button>
        <button type="button" className="secondary" disabled={busy} onClick={() => { setProblem(""); setReload((value) => value + 1); }}>Обновить кампании</button>
      </div>
      {creating && <CreateRollout api={api} devices={devices} busy={busy} reload={reload} onExpired={onExpired}
        start={(release, waves) => run(async () => {
          const rollout = await api.createRollout(release, waves);
          window.location.hash = `rollouts/${rollout.rollout_id}`;
        })} />}
      {items?.length ? <ul className="device-list rollout-list">
        {items.map((rollout) => <li key={rollout.rollout_id}>
          <a href={`#rollouts/${rollout.rollout_id}`}>
            <span className="device-name">{rollout.release_id}</span>
            <span>{rolloutNames[rollout.state]} · {waveName(rollout.active_wave)}</span>
            <small>{timeLabel(rollout.created_at)}</small>
          </a>
        </li>)}
      </ul> : <p>{items ? "Кампаний пока нет." : problem ? "Список недоступен." : "Загружаем кампании…"}</p>}
      {next && <button type="button" className="secondary" disabled={busy} onClick={() => run(async () => {
        const page = await api.rollouts(next);
        setItems((previous) => {
          const known = new Set((previous ?? []).map((rollout) => rollout.rollout_id));
          return [...(previous ?? []), ...page.items.filter((rollout) => !known.has(rollout.rollout_id))];
        });
        setNext(page.next_cursor);
      })}>Ещё кампании</button>}
    </>}
  </section>;
}

function CreateRollout({ api, devices, busy, reload, onExpired, start }: {
  api: FleetApi;
  devices: FleetDevice[];
  busy: boolean;
  reload: number;
  onExpired: () => void;
  start: (release: Release, waves: string[][]) => void;
}) {
  const [waves, setWaves] = useState<string[][]>([[], []]);
  const [releases, setReleases] = useState<Release[] | null>(null);
  const [release, setRelease] = useState("");
  const [problem, setProblem] = useState("");
  const pilot = waves[0]?.[0];
  const selected = new Set(waves.flat());
  const eligible = devices.filter((device) => device.observed_at && !selected.has(device.device_id));
  const findDevice = (id: string) => devices.find((device) => device.device_id === id)?.serial ?? id;

  useEffect(() => {
    setReleases(null);
    setRelease("");
    setProblem("");
    if (!pilot) return;
    const controller = new AbortController();
    void api.releases(pilot, controller.signal).then((items) => {
      if (!controller.signal.aborted) setReleases(items);
    }).catch((error: unknown) => {
      if (controller.signal.aborted) return;
      if (error instanceof FleetError && error.status === 401) onExpired();
      else setProblem(describeError(error));
    });
    return () => controller.abort();
  }, [api, pilot, reload, onExpired]);

  function submit(event: FormEvent) {
    event.preventDefault();
    const artifact = releases?.find((item) => item.release_id === release);
    if (!busy && artifact && waves.every((wave) => wave.length > 0)) start(artifact, waves);
  }

  return <form aria-label="Новая кампания OTA" onSubmit={submit}>
    <p>Выберите шлюзы для пилота и следующих волн. Fleet ждёт ручного одобрения после каждой успешной волны.</p>
    {waves.map((members, index) => <fieldset key={index} disabled={busy}>
      <legend>{waveName(index + 1)}</legend>
      <label>Добавить шлюз
        <select value="" disabled={selected.size >= 64 || eligible.length === 0} onChange={(event) => {
          const id = event.target.value;
          if (id) setWaves((current) => current.map((wave, position) => position === index ? [...wave, id] : wave));
        }}>
          <option value="">Выбрать шлюз</option>
          {eligible.map((device) => <option key={device.device_id} value={device.device_id}>{device.serial}</option>)}
        </select>
      </label>
      {members.length > 0 && <ul className="job-list">{members.map((id) => <li key={id}>
        <span>{findDevice(id)}</span>
        <button type="button" className="secondary" aria-label={`Убрать ${findDevice(id)}`} onClick={() =>
          setWaves((current) => current.map((wave, position) => position === index ? wave.filter((member) => member !== id) : wave))}>Убрать</button>
      </li>)}</ul>}
      {index >= 2 && <button type="button" className="secondary" onClick={() => setWaves((current) => current.filter((_, position) => position !== index))}>Удалить волну</button>}
    </fieldset>)}
    <button type="button" className="secondary" disabled={busy || waves.length >= 8} onClick={() => setWaves((current) => [...current, []])}>Добавить волну</button>
    <label className="rollout-release">Подписанный релиз
      <select value={release} onChange={(event) => setRelease(event.target.value)} disabled={busy || !releases?.length} required>
        <option value="">{!pilot ? "Сначала выберите пилотный шлюз" : releases?.length ? "Выбрать релиз" : releases ? "Совместимых релизов нет" : "Загружаем релизы…"}</option>
        {releases?.map((item) => <option key={item.release_id} value={item.release_id}>{item.version} · {item.release_id}</option>)}
      </select>
    </label>
    {problem && <p className="warning" role="alert">{problem}</p>}
    <p className="text-muted">На доставку каждой волны отводится 10 минут с момента запуска.</p>
    <button type="submit" disabled={busy || !release || waves.some((wave) => !wave.length)}>Запустить пилотную волну</button>
  </form>;
}

function RolloutDetails({ rollout, busy, advance, cancel }: {
  rollout: FirmwareRollout;
  busy: boolean;
  advance: () => void;
  cancel: () => void;
}) {
  const open = rollout.state !== "completed" && rollout.state !== "cancelled";
  return <article className="rollout-details">
    <h2>{rollout.release_id}</h2>
    <p role="status">{rolloutNames[rollout.state]} · версия {rollout.version}</p>
    {open && <div className="toolbar toolbar-start">
      {rollout.state === "awaiting_approval" && <button type="button" disabled={busy} onClick={advance}>Одобрить волну {rollout.active_wave + 1}</button>}
      <button type="button" className="secondary" disabled={busy} onClick={() => {
        if (window.confirm("Отменить будущие волны и задания, которые ещё не отправлены?")) cancel();
      }}>Отменить кампанию</button>
    </div>}
    {rollout.waves.map((wave) => <div className="rollout-wave" key={wave.wave}>
      <h3>{waveName(wave.wave)}</h3>
      <ul className="job-list">{wave.devices.map((device) => <li key={device.device_id}>
        <a href={`#${device.device_id}`}>{device.serial}</a>
        <span>{device.confirmed ? (device.applied_sha256 ? "Образ подтверждён" : "Версия подтверждена")
          : device.state === "held" ? "Ожидает запуска"
          : device.state === "succeeded" ? "Образ, версия или слот не подтверждены"
          : jobNames[device.state as keyof typeof jobNames] ?? device.state}</span>
        {device.applied_version && <small>{device.applied_version}{device.active_slot ? ` · ${device.active_slot}` : ""}</small>}
        {device.applied_sha256 && <small title={device.applied_sha256}>SHA-256 {device.applied_sha256.slice(0, 12)}…</small>}
      </li>)}</ul>
    </div>)}
    <details><summary>Журнал действий</summary>
      <ul className="job-list">{rollout.audit.map((item, index) => <li key={index}>
        <span>{auditNames[item.action]}{item.wave && item.wave > 1 ? ` ${item.wave}` : ""} · {item.actor}</span>
        <time dateTime={item.at}>{timeLabel(item.at)}</time>
      </li>)}</ul>
    </details>
  </article>;
}
