import { useCallback, useEffect, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import { ApiError, errorMessage, LocalApi, type Session } from "./api";
import { Dashboard } from "./dashboard";
import "./style.css";

const sessionApi = new LocalApi();

function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    void sessionApi.sessionInfo(controller.signal).then(setSession).catch((error: unknown) => {
      if (!controller.signal.aborted && !(error instanceof ApiError && error.status === 401)) {
        setNotice(errorMessage(error));
      }
    }).finally(() => {
      if (!controller.signal.aborted) setLoading(false);
    });
    return () => controller.abort();
  }, []);

  const logout = useCallback((message?: string) => {
    setSession(null);
    setNotice(message ?? "");
  }, []);

  function handle(event: FormEvent<HTMLFormElement>, run: (fields: FormData) => Promise<void>) {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    const fields = new FormData(form);
    const password = form.elements.namedItem("password");
    if (password instanceof HTMLInputElement) password.value = "";
    setBusy(true);
    setNotice("");
    void run(fields).catch((error: unknown) => {
      const message = errorMessage(error);
      if (session && error instanceof ApiError && error.status === 401) logout(message);
      else setNotice(message);
    }).finally(() => setBusy(false));
  }

  if (session && !session.password_change_required) {
    return <Dashboard session={session} onLogout={logout} />;
  }

  return (
    <>
      <header className="site-header">
        <div className="shell header-content"><div className="brand">Огниво <span>Пульс G1</span></div></div>
      </header>
      <main className="shell login-main">
        <section>
          {notice && <p role="status" className="warning">{notice}</p>}
          {loading ? <p role="status">Проверяем сеанс…</p> : session ? <>
            <h1>Пароль администратора</h1>
            <form onSubmit={(event) => handle(event, async (fields) => {
              await new LocalApi(session).changePassword(String(fields.get("password")));
              logout("Пароль сохранён. Войдите снова.");
            })}>
              <label>Новый пароль <input name="password" type="password" autoComplete="new-password" minLength={12} maxLength={128} required /></label>
              <div className="toolbar toolbar-start">
                <button disabled={busy}>Сохранить пароль</button>
                <button type="button" className="secondary" disabled={busy} onClick={() => {
                  setBusy(true);
                  void new LocalApi(session).logout().then(() => logout()).catch((error: unknown) => {
                    if (error instanceof ApiError && error.status === 401) logout();
                    else setNotice(errorMessage(error));
                  }).finally(() => setBusy(false));
                }}>Выйти</button>
              </div>
            </form>
          </> : <>
            <h1>Вход в шлюз</h1>
            <form onSubmit={(event) => handle(event, async (fields) => {
              setSession(await sessionApi.login(String(fields.get("username")), String(fields.get("password"))));
            })}>
              <label>Пользователь <input name="username" defaultValue="admin" autoComplete="username" required /></label>
              <label>Пароль <input name="password" type="password" autoComplete="current-password" required /></label>
              <button disabled={busy}>Войти</button>
            </form>
          </>}
        </section>
      </main>
    </>
  );
}

const root = document.getElementById("root");
if (root) createRoot(root).render(<App />);
