import type { ConfigSnapshot, DeviceStatus, DiagnosticEvent, GatewayConfig, Job, LocalEnrollmentStatus, LocalSession, SupportReport } from "../shared/management";

export type Session = LocalSession;
export type EnrollmentState = LocalEnrollmentStatus["state"];

export class ApiError extends Error {
  constructor(public readonly status: number, public readonly code: string) {
    super(code);
  }
}

const messages: Record<string, string> = {
  invalid_login: "Неверное имя пользователя или пароль.",
  login_backoff: "Слишком много попыток входа. Повторите позже.",
  login_required: "Сеанс завершён. Войдите снова.",
  physical_service_required: "Эта операция доступна в сервисном режиме шлюза.",
  invalid_config: "Шлюз отклонил настройки. Проверьте значения и совместимость режимов.",
  unsupported_policy: "Проверьте режим транспорта и адреса relay в заводском профиле.",
  config_too_large: "Конфигурация превышает лимит 8 КиБ в компактном JSON.",
  stale_revision: "Ревизия изменилась. Загрузите актуальные настройки перед повтором.",
  connection_busy: "На запрошенное время не хватает свободных сокетов или UART занят другим профилем.",
  connection_unavailable: "Профиль отсутствует или отключён.",
  time_untrusted: "Шлюзу требуется доверенное время.",
  deadline: "Запрошенное окно истекло или превышает пять минут.",
  candidate_unavailable: "Шлюз ещё не применил пробные настройки или уже начал возврат.",
  busy: "Шлюз выполняет другую операцию. Повторите позже.",
  insufficient_role: "У этого пользователя нет разрешения на операцию.",
  invalid_enrollment_claim: "Код регистрации неверен, истёк или отозван.",
  enrollment_key_conflict: "Этот код уже связан с другим ключом. Запросите новый код во Fleet.",
  enrollment_clock_required: "Передайте шлюзу точное время с компьютера.",
  enrollment_unavailable: "Fleet недоступен. Проверьте Ethernet, адрес и доверенный сертификат.",
  invalid_enrollment_response: "Шлюз отклонил ответ Fleet или выданный сертификат.",
  enrollment_storage: "Не удалось сохранить ключ или сертификат на шлюзе.",
  enrollment_already_installed: "Сертификат уже установлен. Обновите состояние регистрации.",
  updater_busy: "Шлюз выполняет обновление или пробу настроек.",
  manifest_rejected: "Шлюз отклонил манифест. Проверьте подпись и совместимость версии.",
  image_rejected: "Шлюз отклонил образ. Проверьте подписанный манифест и версию файла.",
};

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return messages[error.code] ?? error.code;
  if (error instanceof TypeError) return "Нет связи со шлюзом. Проверьте адрес и подключение.";
  return error instanceof Error ? error.message : "Не удалось выполнить операцию.";
}

export class LocalApi {
  constructor(private readonly session?: Session) {}

  private async request(
    path: string,
    { method = "GET", headers, ...init }: RequestInit = {},
  ): Promise<Response> {
    const requestHeaders = new Headers(headers);
    requestHeaders.set("Accept", "application/json");
    if (method !== "GET" && this.session) {
      requestHeaders.set("X-CSRF-Token", this.session.csrf_token);
    }
    const response = await fetch(`/api/v1/${path}`, {
      ...init, method, headers: requestHeaders, cache: "no-store", credentials: "same-origin",
    });
    if (!response.ok) {
      const problem: unknown = await response.json().catch(() => null);
      const code = problem && typeof problem === "object" && "code" in problem &&
        typeof problem.code === "string" ? problem.code : `HTTP ${response.status}`;
      throw new ApiError(response.status, code);
    }
    return response;
  }

  private async read<T>(path: string, signal?: AbortSignal): Promise<T> {
    return (await this.request(path, { signal })).json();
  }

  private write(path: string, method: string, body?: unknown, headers?: HeadersInit) {
    const requestHeaders = new Headers(headers);
    if (body !== undefined) requestHeaders.set("Content-Type", "application/json");
    return this.request(path, { method, headers: requestHeaders, body: JSON.stringify(body) });
  }

  sessionInfo(signal?: AbortSignal) {
    return this.read<Session>("session", signal);
  }

  async login(username: string, password: string): Promise<Session> {
    return (await this.write("session", "POST", { username, password })).json();
  }

  async logout() {
    await this.write("session", "DELETE");
  }

  async changePassword(password: string) {
    await this.write("admin/password", "PUT", { password });
  }

  async setClock() {
    const utc = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    await this.write("time", "PUT", { utc });
  }

  enrollment(signal?: AbortSignal) {
    return this.read<LocalEnrollmentStatus>("enrollment", signal);
  }

  async enroll(claim: string): Promise<LocalEnrollmentStatus> {
    return (await this.write("enrollment", "POST", { claim_token: claim })).json();
  }

  async restartAfterEnrollment() {
    await this.write("enrollment/restart", "POST");
  }

  status(signal?: AbortSignal) {
    return this.read<DeviceStatus>("status", signal);
  }

  async wakeConnection(profile: number, revision: number) {
    await this.write("connections/wake", "POST", {
      profile, config_revision: revision, expires_at: new Date(Date.now() + 120_000).toISOString(),
    });
  }

  config(signal?: AbortSignal) {
    return this.read<ConfigSnapshot>("config", signal);
  }

  diagnostics() {
    return this.read<DiagnosticEvent[]>("diagnostics");
  }

  supportReport() {
    return this.read<SupportReport>("diagnostics/report");
  }

  async startTrial(config: GatewayConfig, revision: number, key: string): Promise<Job> {
    const response = await this.write("config/trials", "POST", { config }, {
      "If-Match": `"${revision}"`, "Idempotency-Key": key,
    });
    return response.json();
  }

  async finishTrial(id: string, confirm: boolean, key: string) {
    const path = `config/trials/${encodeURIComponent(id)}${confirm ? "/confirm" : ""}`;
    await this.write(path, confirm ? "POST" : "DELETE", undefined, { "Idempotency-Key": key });
  }

  async startFirmwareJob(manifest: string, key: string): Promise<Job> {
    const response = await this.write("firmware/jobs", "POST", { manifest_jws: manifest }, {
      "Idempotency-Key": key,
    });
    return response.json();
  }

  async uploadFirmware(id: string, image: File) {
    await this.request(`firmware/jobs/${encodeURIComponent(id)}/image`, {
      method: "PUT", body: image, headers: { "Content-Type": "application/octet-stream" },
    });
  }

  firmwareJob(id: string, signal?: AbortSignal) {
    return this.read<Job>(`jobs/${encodeURIComponent(id)}`, signal);
  }

  async currentFirmwareJob(fallbackId?: string, signal?: AbortSignal): Promise<Job | null> {
    try {
      const response = await this.request("firmware/jobs/current", { signal });
      return response.status === 204 ? null : response.json();
    } catch (error) {
      if (!(error instanceof ApiError) || error.status !== 404) throw error;
      return fallbackId ? this.firmwareJob(fallbackId, signal) : null;
    }
  }

  async activateFirmware(id: string, key: string) {
    await this.write(`firmware/jobs/${encodeURIComponent(id)}/activate`, "POST", undefined, {
      "Idempotency-Key": key,
    });
  }
}
