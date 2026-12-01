import type { ConfigSnapshot, ConfigTrial, DeviceStatus, DiagnosticEvent, GatewayConfig, Job } from "../shared/management";

export type Session = {
  display_name: string;
  organization: string;
  scopes: string[];
  csrf_token: string;
};

export type FleetDevice = DeviceStatus & {
  device_id: string;
  hw_revision: string;
  observed_at: string | null;
};

export type FleetConfig = {
  desired_revision: number;
  desired_config: GatewayConfig;
  reported: ConfigSnapshot | null;
  etag: string | null;
};

export type FleetJob = Job & {
  updated_at?: string | null;
  config_revision?: number;
  events?: DiagnosticEvent[];
};

export type Release = {
  release_id: string;
  version: string;
  model: string;
  hw_revisions: string[];
  channel: "development" | "pilot" | "stable";
  image_size: number;
};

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

  private async submit(slot: string, path: string, args: object, ttl: number, etag?: string): Promise<FleetJob> {
    // Keep the body, including expiry, unchanged when a response was lost.
    const signature = JSON.stringify([etag ?? null, args]);
    let pending = this.retries.get(slot);
    if (pending?.signature !== signature) {
      pending = {
        signature,
        key: crypto.randomUUID(),
        body: JSON.stringify({ ...args, expires_at: new Date(Date.now() + ttl * 1000).toISOString() }),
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
        body: pending.body,
      });
      const job: FleetJob = await response.json();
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

  diagnose(id: string) {
    return this.submit(`${id}:diagnostics`, `${devicePath(id)}/commands`, { kind: "diagnostics.collect" }, 120);
  }
}
