import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { createRoot } from "react-dom/client";
import { flushSync } from "react-dom";
import { api, ApiError, acceptSession } from "./api";
import type { Session } from "./api";
import { Workspace } from "./Workspace";
import "./style.css";

const IDLE_MS = 5 * 60 * 1000;

function AccountForm({ onSession }: { onSession: (session: Session) => void }) {
  const [signup, setSignup] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    setError(""); setBusy(true);
    try {
      onSession(await api<Session>(signup ? "signup/" : "login/", "POST", {
        username: data.get("username"), password: data.get("password"),
      }));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not reach the server. Try again.");
    } finally { setBusy(false); }
  }
  return <section className="panel account">
    <h1>{signup ? "Create your account" : "Welcome back"}</h1>
    <p>{signup ? "This demo is for fictional credentials. Accounts and their vaults expire after 24 hours." : "Sign in to access your encrypted vault."}</p>
    <form key={String(signup)} onSubmit={submit}>
      <label>Username<input name="username" minLength={signup ? 3 : undefined} maxLength={40} required autoComplete="username" autoCapitalize="none" spellCheck={false} /></label>
      {signup && <p className="hint">Use 3–40 letters, numbers, dots, underscores or hyphens. Start with a letter or number.</p>}
      <label>Account password<input name="password" type="password" minLength={signup ? 15 : undefined} maxLength={128} autoComplete={signup ? "new-password" : "current-password"} required /></label>
      {signup && <p className="hint">Choose a hard-to-guess password of 15–128 characters.</p>}
      {error && <p role="alert">{error}</p>}
      <button className="primary" disabled={busy}>{signup ? "Create account" : "Sign in"}</button>
    </form>
    <div className="switch"><span>{signup ? "Already have an account?" : "New to Password Vault?"}</span>
      <button className="link" disabled={busy} onClick={() => { setSignup(!signup); setError(""); }}>{signup ? "Sign in" : "Create account"}</button>
    </div>
  </section>;
}

function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [generation, setGeneration] = useState(0);
  const [notice, setNotice] = useState("");
  const [signingOut, setSigningOut] = useState(false);
  const epoch = useRef(0);
  const sessionRef = useRef<Session | null>(null);
  const idleUntil = useRef(Date.now() + IDLE_MS);
  const channel = useRef<BroadcastChannel | null>(null);
  const refreshId = useRef(0);

  const reset = useCallback((message = "") => {
    epoch.current++;
    idleUntil.current = Date.now() + IDLE_MS;
    setGeneration(epoch.current);
    setNotice(message);
  }, []);

  const setIdentity = useCallback((next: Session, forceReset = false) => {
    if (forceReset || next.username !== sessionRef.current?.username) reset();
    sessionRef.current = next;
    acceptSession(next);
    setSession(next);
  }, [reset]);

  const refresh = useCallback(async () => {
    const id = ++refreshId.current;
    try {
      const current = await api<Session>("session/");
      if (id === refreshId.current) setIdentity(current);
    } catch {
      if (id === refreshId.current) setNotice("Could not check the account session. Retry when connected.");
    }
  }, [setIdentity]);

  const expired = useCallback(() => {
    ++refreshId.current;
    reset("Your session ended. Sign in again.");
    sessionRef.current = null;
    setSession(null);
    void refresh();
  }, [refresh, reset]);

  const alive = useCallback((token: number) => {
    if (token !== epoch.current || !sessionRef.current?.username) return false;
    const end = sessionRef.current.expires_at;
    if (end && Date.now() >= Date.parse(end)) { expired(); return false; }
    if (Date.now() >= idleUntil.current) { reset("Vault locked after five minutes of inactivity."); return false; }
    return true;
  }, [expired, reset]);

  useEffect(() => {
    void refresh();
    if (typeof BroadcastChannel === "undefined") return;
    const bus = new BroadcastChannel("password-vault-session");
    channel.current = bus;
    bus.onmessage = () => { reset(); void refresh(); };
    return () => { bus.close(); channel.current = null; };
  }, [refresh, reset]);

  useEffect(() => {
    if (!session?.username) return;
    let timer: ReturnType<typeof setTimeout>;
    function schedule() {
      clearTimeout(timer);
      const expiry = sessionRef.current?.expires_at;
      timer = setTimeout(tick, Math.max(0, Math.min(idleUntil.current, expiry ? Date.parse(expiry) : Infinity) - Date.now()));
    }
    function tick() {
      alive(epoch.current);
      if (sessionRef.current?.username) schedule();
    }
    function activity() {
      if (alive(epoch.current)) idleUntil.current = Date.now() + IDLE_MS;
      schedule();
    }
    function onReturn() {
      if (document.visibilityState === "visible") { tick(); void refresh(); }
    }
    function hide() { flushSync(() => reset()); }
    function show(event: PageTransitionEvent) { if (event.persisted) { reset(); void refresh(); } }
    document.addEventListener("pointerdown", activity, true);
    document.addEventListener("keydown", activity, true);
    document.addEventListener("input", activity, true);
    document.addEventListener("visibilitychange", onReturn);
    window.addEventListener("pagehide", hide);
    window.addEventListener("pageshow", show);
    schedule();
    return () => {
      clearTimeout(timer);
      document.removeEventListener("pointerdown", activity, true);
      document.removeEventListener("keydown", activity, true);
      document.removeEventListener("input", activity, true);
      document.removeEventListener("visibilitychange", onReturn);
      window.removeEventListener("pagehide", hide);
      window.removeEventListener("pageshow", show);
    };
  }, [alive, refresh, reset, session?.username, session?.expires_at]);

  async function signOut() {
    reset(); setSigningOut(true); ++refreshId.current;
    try {
      setIdentity(await api<Session>("logout/", "POST", {}), true);
      channel.current?.postMessage("session changed");
    } catch { setNotice("Your vault is locked. Sign-out could not be confirmed. Retry when connected."); }
    finally { setSigningOut(false); }
  }

  return <div className="shell">
    <header><div className="header-inner"><div className="wordmark"><span className="brand-icon" aria-hidden="true">⌑</span>Password Vault</div>
      {session?.username && <div className="identity"><span>{session.username}</span><button className="outline small" disabled={signingOut} onClick={signOut}>Sign out</button></div>}</div></header>
    <main>
      {notice && <p className="notice" role="status">{notice}</p>}
      {!session ? <section className="panel account" aria-live="polite"><h1>{notice ? "Account session" : "Opening vault…"}</h1>{notice && <button className="outline" onClick={refresh}>Retry</button>}</section>
        : !session.username ? <AccountForm onSession={next => { ++refreshId.current; setIdentity(next, true); channel.current?.postMessage("session changed"); }} />
        : !signingOut && <Workspace key={generation} alive={() => alive(generation)} expired={expired} lock={reset} />}
    </main>
    <footer><span>Password Vault</span><span>Fictional-data demo · 24-hour accounts</span></footer>
  </div>;
}

createRoot(document.getElementById("root")!).render(<App />);
