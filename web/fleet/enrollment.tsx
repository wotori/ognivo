import { useEffect, useState, type FormEvent } from "react";
import { describeError, FleetError, type Enrollment, type EnrollmentCode, type FleetApi } from "./api";
import { CertificateForm, downloadCsr, readCertificate } from "./certificate";

const states: Record<Enrollment["state"], string> = {
  unclaimed: "Ожидает запроса шлюза",
  pending: "CSR получен",
  issued: "Сертификат опубликован",
  revoked: "Код отозван",
  expired: "Срок кода истёк",
};
function time(value: string) {
  return new Date(value).toLocaleString("ru-RU");
}

export function EnrollmentPanel({ id, api, onExpired }: {
  id: string;
  api: FleetApi;
  onExpired: () => void;
}) {
  const [items, setItems] = useState<Enrollment[] | null>(null);
  const [code, setCode] = useState<EnrollmentCode | null>(null);
  const [problem, setProblem] = useState("");
  const [readError, setReadError] = useState("");
  const [notice, setNotice] = useState("");
  const [disabled, setDisabled] = useState(false);
  const [busy, setBusy] = useState(false);
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    if (busy) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function read() {
      try {
        const latest = await api.enrollments(id, controller.signal);
        if (controller.signal.aborted) return;
        setItems(latest);
        setReadError("");
        setDisabled(false);
        setCode((previous) => latest.some((claim) => claim.enrollment_id === previous?.enrollment_id &&
          (claim.state === "revoked" || claim.state === "expired")) ? null : previous);
      } catch (error) {
        if (controller.signal.aborted) return;
        if (error instanceof FleetError && error.status === 401) {
          onExpired();
          return;
        }
        if (error instanceof FleetError && error.status === 404) {
          setDisabled(true);
          setCode(null);
        }
        setReadError(error instanceof FleetError && error.code === "HTTP 404"
          ? "На этом сервере регистрация шлюзов отключена." : describeError(error));
        return;
      }
      timer = setTimeout(read, 5000);
    }
    void read();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [api, busy, id, onExpired, refresh]);

  useEffect(() => {
    if (!code) return;
    const timer = setTimeout(() => setCode(null), Math.max(0, Date.parse(code.expires_at) - Date.now()));
    return () => clearTimeout(timer);
  }, [code]);

  function run(action: () => Promise<void>) {
    if (busy) return;
    setBusy(true);
    setProblem("");
    setNotice("");
    void action().catch((error: unknown) => {
      if (error instanceof FleetError && error.status === 401) onExpired();
      else setProblem(describeError(error));
    }).finally(() => setBusy(false));
  }

  function issueCode(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const minutes = Number(new FormData(event.currentTarget).get("minutes"));
    run(async () => setCode(await api.createEnrollment(id, minutes)));
  }

  function publish(form: HTMLFormElement, claim: Enrollment) {
    const inputs = new FormData(form);
    run(async () => {
      const updated = await api.publishEnrollment(id, claim.enrollment_id, await readCertificate(inputs));
      setItems((previous) => previous?.map((item) => item.enrollment_id === updated.enrollment_id ? updated : item) ?? null);
      form.reset();
      setNotice("Сертификат опубликован. Отправьте тот же код с локальной панели шлюза.");
    });
  }

  const pending = items?.some((claim) => claim.state === "unclaimed" || claim.state === "pending");
  return <section aria-labelledby="enrollment-heading">
    <h2 id="enrollment-heading">Регистрация шлюза</h2>
    {problem && <p className="warning" role="alert">{problem}</p>}
    {readError && <p className="warning" role="alert">{readError}</p>}
    {notice && <p role="status">{notice}</p>}
    <button type="button" className="secondary" disabled={busy} onClick={() => setRefresh((n) => n + 1)}>Обновить заявки</button>
    {items === null && !readError && <p role="status">Загружаем заявки…</p>}
    {!disabled && items && !pending && !code && <form className="update-form" onSubmit={issueCode}>
      <label>Срок действия кода
        <select name="minutes" defaultValue="30" disabled={busy}>
          <option value="15">15 минут</option>
          <option value="30">30 минут</option>
          <option value="55">55 минут</option>
        </select>
      </label>
      <button type="submit" disabled={busy || Boolean(readError)}>Выдать код регистрации</button>
    </form>}
    {code && <fieldset className="update-form">
      <legend>Одноразовый код</legend>
      <p>Передайте код монтажнику до {time(code.expires_at)}. После закрытия его можно заменить, отозвав заявку.</p>
      <label>Код для шлюза
        <input readOnly value={code.claim_token} autoComplete="off" spellCheck={false} onFocus={(event) => event.currentTarget.select()} />
      </label>
      <div className="toolbar toolbar-start">
        <button type="button" onClick={async () => {
          try {
            await navigator.clipboard.writeText(code.claim_token);
            setNotice("Код скопирован.");
          } catch {
            setNotice("Выделите код и скопируйте его вручную.");
          }
        }}>Скопировать код</button>
        <button type="button" className="secondary" onClick={() => setCode(null)}>Скрыть код</button>
      </div>
    </fieldset>}
    {items?.length === 0 && <p>Заявок пока нет.</p>}
    {items?.map((claim) => {
      const claimId = claim.enrollment_id;
      const mayRevoke = claim.state === "unclaimed" || claim.state === "pending" || claim.state === "issued";
      return <details className="rollout-wave" key={claimId} open={claim.state === "unclaimed" || claim.state === "pending"}>
        <summary>{states[claim.state]} · {time(claim.created_at)}</summary>
        <dl className="facts">
          <dt>Заявка</dt><dd>{claimId}</dd>
          <dt>Код действует до</dt><dd>{time(claim.expires_at)}</dd>
          <dt>Код выдал</dt><dd>{claim.created_by}</dd>
          {claim.issued_by && <><dt>Сертификат опубликовал</dt><dd>{claim.issued_by}</dd></>}
          {claim.revoked_by && <><dt>Код отозвал</dt><dd>{claim.revoked_by}</dd></>}
        </dl>
        {!disabled && <div className="toolbar toolbar-start">
          {claim.state === "pending" && <button type="button" disabled={busy} onClick={() => run(async () => {
            const details = await api.enrollment(id, claimId);
            if (!details.csr_pem) throw new Error("Шлюз ещё не передал CSR.");
            downloadCsr(claimId, details.csr_pem);
          })}>Скачать CSR</button>}
          {mayRevoke && <button type="button" className="secondary" disabled={busy} onClick={() => {
            if (!window.confirm("Отозвать код регистрации для этой заявки?")) return;
            run(async () => {
              await api.revokeEnrollment(id, claimId);
              setCode((previous) => previous?.enrollment_id === claimId ? null : previous);
              setNotice("Код отозван. Допуск сертификата управляется в реестре relay.");
            });
          }}>Отозвать код</button>}
        </div>}
        {!disabled && claim.state === "pending" && <CertificateForm busy={busy} onPublish={(form) => publish(form, claim)}>
          Передайте CSR доверенному УЦ и добавьте отпечаток выданного сертификата в реестр relay.
        </CertificateForm>}
      </details>;
    })}
  </section>;
}
