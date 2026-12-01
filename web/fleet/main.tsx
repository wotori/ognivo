import { useCallback, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import { describeError, deviceId, FleetApi, FleetError, type FleetDevice, type Session } from "./api";
import { DevicePanel, linkNames, timeLabel } from "./device-panel";
import { RolloutPanel } from "./rollouts";
import "./style.css";

const identity = new FleetApi();

function Fleet({ session, onExpired }: { session: Session; onExpired: () => void }) {
  const api = useMemo(() => new FleetApi(session), [session]);
  const [route, setRoute] = useState(() => window.location.hash.slice(1));
  const [devices, setDevices] = useState<FleetDevice[] | null>(null);
  const [next, setNext] = useState<string | null>(null);
  const [problem, setProblem] = useState("");
  const [filter, setFilter] = useState("");
  const [busy, setBusy] = useState(false);
  const [read, setRead] = useState(0);
  const canRead = session.scopes.includes("gateway.read");
  const canUpdate = session.scopes.includes("gateway.update");
  const selected = deviceId(route) ? route.toLowerCase() : "";
  const rolloutId = route.startsWith("rollouts/") && deviceId(route.slice(9)) ? route.slice(9).toLowerCase() : "";
  const showRollouts = canUpdate && (route === "rollouts" || rolloutId !== "");

  useEffect(() => {
    const sync = () => setRoute(window.location.hash.slice(1));
    window.addEventListener("hashchange", sync);
    return () => window.removeEventListener("hashchange", sync);
  }, []);

  const handle = useCallback((error: unknown) => {
    if (error instanceof FleetError && error.status === 401) onExpired();
    else setProblem(describeError(error));
  }, [onExpired]);

  useEffect(() => {
    if (!canRead) return;
    const controller = new AbortController();
    void api.devices(undefined, controller.signal).then((page) => {
      if (controller.signal.aborted) return;
      setDevices(page.items);
      setNext(page.next_cursor);
    }).catch((error: unknown) => {
      if (!controller.signal.aborted) handle(error);
    });
    return () => controller.abort();
  }, [api, canRead, handle, read]);

  function action(run: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setProblem("");
    void run().catch(handle).finally(() => setBusy(false));
  }

  const needle = filter.trim().toLocaleLowerCase("ru");
  const visible = devices?.filter((item) => [item.serial, item.device_id].some((value) =>
    value.toLocaleLowerCase("ru").includes(needle)));

  return (
    <>
      <header className="site-header">
        <div className="shell header-content">
          <a className="brand" href="#">Огниво <span>Парк</span></a>
          <div className="operator">
            <span>{session.display_name}<small>{session.organization}</small></span>
            <button type="button" className="header-button" disabled={busy} onClick={() => action(async () => {
              await api.logout();
              onExpired();
            })}>Выйти</button>
          </div>
        </div>
      </header>
      <main className="shell fleet">
        {problem && <p className="warning" role="alert">{problem}</p>}
        {canUpdate && <nav className="fleet-nav" aria-label="Разделы Fleet">
          <a href="#" aria-current={!showRollouts ? "page" : undefined}>Устройства</a>
          <a href="#rollouts" aria-current={showRollouts ? "page" : undefined}>Кампании OTA</a>
        </nav>}
        {!canRead ? <section><h1>Устройства</h1><p>Для списка шлюзов требуется право чтения.</p></section> : (
          <div className="fleet-layout">
            <aside aria-label="Список шлюзов">
              <h2>Устройства</h2>
              <label>Найти среди загруженных <input type="search" value={filter}
                placeholder="Серийный номер или UUID" onChange={(event) => setFilter(event.target.value)} /></label>
              {visible?.length ? <ul className="device-list">{visible.map((device) => <li key={device.device_id}>
                <a href={`#${device.device_id}`} aria-current={selected === device.device_id ? "page" : undefined}>
                  <span className="device-name">{device.serial}</span>
                  <span>{linkNames[device.link] ?? device.link} · {device.fw_version}</span>
                  <small>{timeLabel(device.observed_at)}</small>
                </a>
              </li>)}</ul> : <p>{visible ? "Устройства не найдены." : problem ? "Список недоступен." : "Загружаем устройства…"}</p>}
              <div className="toolbar toolbar-start">
                {next && <button type="button" className="secondary" disabled={busy} onClick={() => action(async () => {
                  const page = await api.devices(next);
                  setDevices((current) => {
                    const known = new Set((current ?? []).map((device) => device.device_id));
                    return [...(current ?? []), ...page.items.filter((device) => !known.has(device.device_id))];
                  });
                  setNext(page.next_cursor);
                })}>Ещё устройства</button>}
                <button type="button" className="secondary" disabled={busy} onClick={() => {
                  setProblem("");
                  setRead((n) => n + 1);
                }}>Обновить список</button>
              </div>
            </aside>
            {showRollouts ? <RolloutPanel key={rolloutId} id={rolloutId} api={api} devices={devices ?? []} onExpired={onExpired} />
              : selected ? <DevicePanel key={selected} id={selected} api={api} session={session} onExpired={onExpired} />
              : <section className="device-panel"><h1>Управление парком</h1><p>Выберите шлюз, чтобы открыть статус, настройки и журнал работ.</p></section>}
          </div>
        )}
      </main>
    </>
  );
}

function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [loading, setLoading] = useState(true);
  const [problem, setProblem] = useState("");
  const expire = useCallback(() => setSession(null), []);

  useEffect(() => {
    const controller = new AbortController();
    void identity.sessionInfo(controller.signal).then((current) => {
      if (!controller.signal.aborted) setSession(current);
    }).catch((error: unknown) => {
      if (!controller.signal.aborted && !(error instanceof FleetError && error.status === 401)) {
        setProblem(describeError(error));
      }
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, []);

  if (session) return <Fleet session={session} onExpired={expire} />;
  return (
    <>
      <header className="site-header">
        <div className="shell header-content"><div className="brand">Огниво <span>Парк</span></div></div>
      </header>
      <main className="shell login">
        <section>
          <h1>Вход в управление парком</h1>
          {problem && <p className="warning" role="alert">{problem}</p>}
          {loading ? <p role="status">Проверяем сеанс…</p> : <a className="button" href="/console/auth/login">Войти</a>}
        </section>
      </main>
    </>
  );
}

const root = document.getElementById("root");
if (root) createRoot(root).render(<App />);
