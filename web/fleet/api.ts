import type {
  ConfigTrial, ConsoleSession, DeviceStatus, FirmwareManifest, FirmwareRollout, FleetConfigSnapshot, GatewayConfig, Job,
} from "../shared/management";
import type { components, operations } from "../shared/api.generated";

export type Session = ConsoleSession;
export type FleetDevice = DeviceStatus;
export type FleetConfig = FleetConfigSnapshot & { etag: string | null };
export type FleetJob = Job;
export type Release = FirmwareManifest;
export type Enrollment = components["schemas"]["EnrollmentStatus"];
export type EnrollmentCertificate = components["schemas"]["EnrollmentCertificate"];
export type EnrollmentCode = operations["createDeviceEnrollment"]["responses"][201]["content"]["application/json"];

type Page<T> = { items: T[]; next_cursor: string | null };
type Retry = { signature: string; key: string; body: string };

export class FleetError extends Error {
  constructor(readonly status: number, readonly code: string) {
    super(code);
  }
}

const errorMessages: Record<string, string> = {
  login_required: "Сеанс завершён. Войдите снова.",
  stale_revision: "Настройки изменились. Сверьте ревизии и начните правку заново.",
  device_has_not_reported_config: "Шлюз ещё не передавал настройки.",
  device_offline: "Устройство потеряло связь. Дождитесь нового отчёта.",
  forbidden: "Для этой операции не хватает прав.",
  invalid_config: "Проверьте настройки и режимы портов. Сервер отклонил конфигурацию.",
  invalid_window: "Укажите действующее окно обновления.",
  update_in_progress: "У шлюза уже есть незавершённое обновление.",
  rollout_not_ready: "Волна ждёт подтверждённых результатов или уже была запущена. Обновите состояние кампании.",
  rollout_already_closed: "Кампания уже завершена или отменена.",
  rollout_release_changed: "Релиз изменился после создания кампании. Выберите проверенный релиз для новой кампании.",
  incompatible_rollout_device: "Для одного из шлюзов отсутствует отчёт о совместимой аппаратной ревизии.",
  unverified_release: "Для кампании требуется проверенный подписанный релиз.",
  invalid_rollout_waves: "Добавьте от двух до восьми непустых волн и до 64 разных шлюзов.",
  enrollment_disabled: "На этом сервере регистрация шлюзов отключена.",
  enrollment_in_progress: "У шлюза уже есть незавершённая заявка. Обновите список.",
  enrollment_inactive: "Действие кода истекло или он отозван.",
  invalid_enrollment_expiry: "Сервер отклонил срок действия кода. Проверьте часы компьютера.",
  enrollment_csr_required: "Шлюз ещё не передал CSR. Дождитесь заявки.",
  invalid_enrollment_certificate: "Проверьте срок, UUID, назначение сертификата и цепочку УЦ.",
  enrollment_certificate_key_mismatch: "Сертификат выпущен для другого ключа. Используйте CSR этой заявки.",
  enrollment_certificate_not_pinned: "Добавьте отпечаток выданного сертификата в реестр relay и обновите его.",
  enrollment_bundle_too_large: "Сертификат и цепочка превышают предел прошивки.",
  enrollment_already_issued: "Для заявки уже опубликован сертификат.",
  unknown_enrollment: "Заявка больше недоступна. Обновите список.",
  busy: "Устройство уже выполняет работу. Повторите позже.",
};

export function describeError(error: unknown) {
  if (error instanceof FleetError) return errorMessages[error.code] ?? error.code;
  if (error instanceof TypeError) return "Панель потеряла связь с сервером. Повторите запрос.";
  return error instanceof Error ? error.message : "Не удалось выполнить запрос.";
}

export function deviceId(value: string) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}

const devicePath = (id: string) => `/api/v1/devices/${encodeURIComponent(id)}`;
const rolloutPath = (id: string) => `/api/v1/rollouts/${encodeURIComponent(id)}`;
const enrollmentPath = (id: string) => `${devicePath(id)}/enrollments`;
const claimPath = (id: string, claim: string) => `${enrollmentPath(id)}/${encodeURIComponent(claim)}`;

function pagePath(path: string, cursor?: string) {
  const parameters = new URLSearchParams({ limit: "25" });
  if (cursor) parameters.set("cursor", cursor);
  return `${path}?${parameters}`;
}

export class FleetApi {
  private retries = new Map<string, Retry>();
  constructor(private readonly session?: Session) {}

  private async request(path: string, init: RequestInit = {}) {
    const headers = new Headers(init.headers);
    headers.set("Accept", "application/json");
    if (init.method && init.method !== "GET" && this.session) {
      headers.set("X-CSRF-Token", this.session.csrf_token);
    }
    const response = await fetch(path, { ...init, headers, cache: "no-store", credentials: "same-origin" });
    if (!response.ok) {
      const error: unknown = await response.json().catch(() => null);
      const code = error && typeof error === "object" && "code" in error &&
        typeof error.code === "string" ? error.code : `HTTP ${response.status}`;
      throw new FleetError(response.status, code);
    }
    return response;
  }

  private async read<T>(path: string, signal?: AbortSignal): Promise<T> {
    return (await this.request(path, { signal })).json();
  }

  sessionInfo(signal?: AbortSignal) {
    return this.read<Session>("/api/v1/console/session", signal);
  }

  async logout() {
    await this.request("/api/v1/console/logout", { method: "POST" });
    this.retries.clear();
  }

  devices(cursor?: string, signal?: AbortSignal) {
    return this.read<Page<FleetDevice>>(pagePath("/api/v1/devices", cursor), signal);
  }

  device(id: string, signal?: AbortSignal) {
    return this.read<FleetDevice>(devicePath(id), signal);
  }

  async enrollments(id: string, signal?: AbortSignal) {
    return (await this.read<{ items: Enrollment[] }>(enrollmentPath(id), signal)).items;
  }

  enrollment(id: string, claim: string, signal?: AbortSignal) {
    return this.read<Enrollment>(claimPath(id, claim), signal);
  }

  async createEnrollment(id: string, minutes: number): Promise<EnrollmentCode> {
    const expiresAt = new Date(Date.now() + minutes * 60_000).toISOString();
    const response = await this.request(enrollmentPath(id), {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ expires_at: expiresAt }),
    });
    return response.json();
  }

  async revokeEnrollment(id: string, claim: string) {
    await this.request(claimPath(id, claim), { method: "DELETE" });
  }

  async publishEnrollment(id: string, claim: string, certificate: EnrollmentCertificate): Promise<Enrollment> {
    const response = await this.request(`${claimPath(id, claim)}/certificate`, {
      method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(certificate),
    });
    return response.json();
  }

  async config(id: string, signal?: AbortSignal): Promise<FleetConfig | null> {
    try {
      const response = await this.request(`${devicePath(id)}/config`, { signal });
      const body: Omit<FleetConfig, "etag"> = await response.json();
      return { ...body, etag: response.headers.get("ETag") };
    } catch (error) {
      if (error instanceof FleetError && error.code === "device_has_not_reported_config") return null;
      throw error;
    }
  }

  jobs(id: string, cursor?: string, signal?: AbortSignal) {
    return this.read<Page<FleetJob>>(pagePath(`${devicePath(id)}/jobs`, cursor), signal);
  }

  job(id: string, jobId: string, signal?: AbortSignal) {
    return this.read<FleetJob>(`${devicePath(id)}/jobs/${encodeURIComponent(jobId)}`, signal);
  }

  async releases(id: string, signal?: AbortSignal) {
    return (await this.read<{ items: Release[] }>(`${devicePath(id)}/releases`, signal)).items;
  }

  private async submit<T = FleetJob>(slot: string, path: string, args: object | null, ttl: number, etag?: string): Promise<T> {
    // Keep the body, including expiry, unchanged when a response was lost.
    const signature = JSON.stringify([etag ?? null, args]);
    let pending = this.retries.get(slot);
    if (pending?.signature !== signature) {
      pending = {
        signature,
        key: crypto.randomUUID(),
        body: args ? JSON.stringify({ ...args, expires_at: new Date(Date.now() + ttl * 1000).toISOString() }) : "",
      };
      this.retries.set(slot, pending);
    }
    try {
      const response = await this.request(path, {
        method: etag === undefined ? "POST" : "PUT",
        headers: {
          "Content-Type": "application/json", "Idempotency-Key": pending.key,
          ...(etag === undefined ? {} : { "If-Match": etag }),
        },
        body: pending.body || undefined,
      });
      const job: T = await response.json();
      this.retries.delete(slot);
      return job;
    } catch (error) {
      if (error instanceof FleetError && error.status < 500 && ![408, 429].includes(error.status)) {
        this.retries.delete(slot);
      }
      throw error;
    }
  }

  startTrial(id: string, config: GatewayConfig, baseRevision: number, etag: string) {
    return this.submit(`${id}:config`, `${devicePath(id)}/config`, { config, base_revision: baseRevision }, 120, etag);
  }

  finishTrial(id: string, trial: ConfigTrial, confirm: boolean) {
    const kind = confirm ? "config.confirm" : "config.cancel";
    return this.submit(`${id}:${kind}`, `${devicePath(id)}/commands`, {
      kind, target_job_id: trial.job_id, config_revision: trial.config_revision,
    }, Math.max(1, Math.min(90, trial.remaining_seconds)));
  }

  schedule(id: string, release: string, notBefore?: string) {
    const delay = notBefore ? Math.max(0, (Date.parse(notBefore) - Date.now()) / 1000) : 0;
    return this.submit(`${id}:update`, `${devicePath(id)}/updates`, {
      release_id: release, not_before: notBefore,
    }, delay + 600);
  }

  rollouts(cursor?: string, signal?: AbortSignal) {
    return this.read<Page<FirmwareRollout>>(pagePath("/api/v1/rollouts", cursor), signal);
  }

  rollout(id: string, signal?: AbortSignal) {
    return this.read<FirmwareRollout>(rolloutPath(id), signal);
  }

  createRollout(release: string, waves: string[][]) {
    return this.submit<FirmwareRollout>("rollout:create", "/api/v1/rollouts", { release_id: release, waves }, 600);
  }

  advanceRollout(id: string, wave: number) {
    return this.submit<FirmwareRollout>(`${id}:advance`, `${rolloutPath(id)}/advance`, { wave }, 600);
  }

  cancelRollout(id: string) {
    return this.submit<FirmwareRollout>(`${id}:cancel`, `${rolloutPath(id)}/cancel`, null, 0);
  }

  diagnose(id: string) {
    return this.submit(`${id}:diagnostics`, `${devicePath(id)}/commands`, { kind: "diagnostics.collect" }, 120);
  }
}
