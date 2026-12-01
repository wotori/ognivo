import { useEffect, useState, type FormEvent } from "react";
import { describeError, FleetError, type FleetApi, type Rotation } from "./api";
import { CertificateForm, downloadCsr, readCertificate } from "./certificate";

const states: Record<Rotation["state"], string> = {
  awaiting_csr: "Ожидает CSR от шлюза",
  awaiting_certificate: "Ожидает подписанный сертификат",
  ready: "Ожидает подтверждения шлюза",
  confirmed: "Проба сертификата подтверждена",
  cancelled: "Ротация отменена",
  expired: "Срок ротации истёк",
};

function active(rotation: Rotation) {
  return rotation.state === "awaiting_csr" || rotation.state === "awaiting_certificate" || rotation.state === "ready";
}

function time(value: string) {
  return new Date(value).toLocaleString("ru-RU");
}

export function RotationPanel({ id, api, onExpired, online }: {
  id: string;
  api: FleetApi;
  onExpired: () => void;
  online: boolean;
}) {
  const [rotations, setRotations] = useState<Rotation[] | null>(null);
  const [readError, setReadError] = useState("");
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    if (busy) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function read() {
      try {
        const latest = await api.rotations(id, controller.signal);
        if (controller.signal.aborted) return;
        setRotations(latest);
        setReadError("");
      } catch (error) {
        if (controller.signal.aborted) return;
        if (error instanceof FleetError && error.status === 401) {
          onExpired();
          return;
        }
        setReadError(error instanceof FleetError && error.code === "HTTP 404"
          ? "На этом сервере ротация сертификатов отключена." : describeError(error));
        if (error instanceof FleetError && error.status < 500) return;
      }
      timer = setTimeout(read, 5000);
    }
    void read();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [api, id, busy, onExpired, refresh]);

  function run(action: () => Promise<void>) {
    if (busy) return;
    setProblem("");
    setBusy(true);
    void action().catch((error: unknown) => {
      if (error instanceof FleetError && error.status === 401) onExpired();
      else setProblem(describeError(error));
    }).finally(() => setBusy(false));
  }

  function start(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const hours = Number(new FormData(event.currentTarget).get("hours"));
    run(async () => {
      const created = await api.startRotation(id, hours);
      setRotations((prior) => [created, ...(prior ?? [])]);
    });
  }

  function publish(form: HTMLFormElement, rotation: Rotation) {
    const inputs = new FormData(form);
    run(async () => {
      const updated = await api.publishRotation(id, rotation.rotation_id, await readCertificate(inputs));
      setRotations((prior) => prior?.map((row) => row.rotation_id === updated.rotation_id ? updated : row) ?? null);
      form.reset();
    });
  }

  return <section aria-labelledby="rotation-heading">
    <h2 id="rotation-heading">Ротация сертификата</h2>
    {readError && <p className="warning" role="alert">{readError}</p>}
    {problem && <p className="warning" role="alert">{problem}</p>}
    <button type="button" className="secondary" disabled={busy}
      onClick={() => setRefresh((n) => n + 1)}>Обновить ротации</button>
    {rotations === null && !readError && <p role="status">Загружаем ротации…</p>}
    {rotations?.length === 0 && <p>Ротаций пока нет.</p>}
    {rotations && !rotations.some(active) && !readError && <form className="update-form" onSubmit={start}>
      {!online && <p>Для запуска ротации дождитесь свежего отчёта от шлюза.</p>}
      <label>Срок действия заявки
        <select name="hours" defaultValue="4" disabled={busy || !online}>
          <option value="1">1 час</option>
          <option value="4">4 часа</option>
          <option value="12">12 часов</option>
          <option value="23">23 часа</option>
        </select>
      </label>
      <button type="submit" disabled={busy || !online}>Начать ротацию</button>
    </form>}
    {rotations?.map((rotation, index) => <details className="rotation-record" key={rotation.rotation_id} open={index === 0 || active(rotation)}>
      <summary>{rotation.state === "confirmed" && rotation.promoted_at
        ? "Ротация завершена" : states[rotation.state]} · {time(rotation.created_at)}</summary>
      <dl className="facts">
        <dt>Заявка</dt><dd>{rotation.rotation_id}</dd>
        <dt>Действует до</dt><dd>{time(rotation.expires_at)}</dd>
        <dt>Ротацию начал</dt><dd>{rotation.created_by}</dd>
        <dt>Прежний отпечаток SHA-256</dt><dd><code>{rotation.previous_certificate_sha256}</code></dd>
        {rotation.candidate_certificate_sha256 && <>
          <dt>Новый отпечаток SHA-256</dt><dd><code>{rotation.candidate_certificate_sha256}</code></dd>
        </>}
        {rotation.issued_at && <>
          <dt>Сертификат опубликован</dt><dd>{time(rotation.issued_at)} · {rotation.issued_by}</dd>
        </>}
        {rotation.confirmed_at && <><dt>Пробный сеанс подтверждён</dt><dd>{time(rotation.confirmed_at)}</dd></>}
        {rotation.promoted_at && <><dt>Новый сертификат принят как основной</dt><dd>{time(rotation.promoted_at)}</dd></>}
        {rotation.cancelled_at && <>
          <dt>Ротация отменена</dt><dd>{time(rotation.cancelled_at)} · {rotation.cancelled_by}</dd>
        </>}
      </dl>
      {rotation.state === "ready" && <p role="status">
        Шлюз проверяет подключение с новым сертификатом. Сохраните допуск обоих отпечатков до подтверждения основной пары.
      </p>}
      {rotation.state === "confirmed" && <p role="status">
        {rotation.promoted_at
          ? "Шлюз подключился с новой основной парой. Допуск прежнего отпечатка можно снять в реестре relay."
          : "Пробный сеанс подтверждён. Сохраните допуск обоих отпечатков, пока шлюз не подключится с новой основной парой."}
      </p>}
      {rotation.state === "cancelled" && rotation.candidate_certificate_sha256 && <p>
        Если новый отпечаток уже добавлен в реестр relay, снимите его допуск.
      </p>}
      {!readError && active(rotation) && <div className="toolbar toolbar-start">
        {rotation.state === "awaiting_certificate" && <button type="button" disabled={busy} onClick={() => run(async () => {
          const details = await api.rotation(id, rotation.rotation_id);
          if (!details.csr_pem) throw new Error("Шлюз ещё не передал новый CSR.");
          downloadCsr(rotation.rotation_id, details.csr_pem);
        })}>Скачать CSR</button>}
        <button type="button" className="secondary" disabled={busy} onClick={() => {
          if (!window.confirm("Отменить ротацию сертификата для этого шлюза?")) return;
          run(async () => { await api.cancelRotation(id, rotation.rotation_id); });
        }}>Отменить ротацию</button>
      </div>}
      {!readError && rotation.state === "awaiting_certificate" && <CertificateForm busy={busy}
        onPublish={(form) => publish(form, rotation)}>
        Передайте CSR доверенному УЦ. Добавьте новый отпечаток в реестр relay, сохранив допуск прежнего.
      </CertificateForm>}
    </details>)}
  </section>;
}
