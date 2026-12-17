import { Generator } from "./PasswordGenerator";
import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { useScopedApi, ApiError } from "./api";
import type { StoredEntry, Vault } from "./api";
import { decryptEntry, encryptEntry } from "./crypto";
import type { EncryptedEntry, LoginEntry } from "./crypto";

type Row = { id: string; revision: number; entry: LoginEntry };
type Draft = { id: string; revision: number | null; entry: LoginEntry };
interface Props {
  vault: Vault; vaultKey: CryptoKey; alive: () => boolean; expired: () => void;
  lock: (message?: string) => void; rotate: () => void;
}
const blank = (): LoginEntry => ({ label: "", url: "", username: "", password: "", notes: "" });

function safeUrl(text: string) {
  try {
    const url = new URL(text);
    return ["http:", "https:"].includes(url.protocol) && !url.username && !url.password ? url : null;
  } catch { return null; }
}

function sameRecord(actual: StoredEntry, expected: EncryptedEntry, id: string, revision: number) {
  return actual.id === id && actual.revision === revision && actual.version === expected.version &&
    actual.nonce === expected.nonce && actual.ciphertext === expected.ciphertext;
}

export function Entries({ vault, vaultKey, alive, expired, lock, rotate }: Props) {
  const api = useScopedApi();
  const [rows, setRows] = useState<Row[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [draft, setDraft] = useState<Draft | null>(null);
  const [reveal, setReveal] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [conflict, setConflict] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const active = useRef(true);
  const pending = useRef(false);
  const previousCreate = useRef<StoredEntry | null>(null);

  function current() { return active.current && alive(); }
  function report(e: unknown, fallback: string) {
    if (!current()) return;
    if (e instanceof ApiError && e.status === 401) expired();
    else setError(e instanceof ApiError ? e.message : fallback);
  }
  async function run(task: () => Promise<void>, fallback: string) {
    if (pending.current || !current()) return;
    pending.current = true; setBusy(true); setError(""); setMessage("");
    try { await task(); } catch (e) { report(e, fallback); }
    finally { pending.current = false; if (current()) setBusy(false); }
  }
  async function load() {
    await run(async () => {
      const result = await api<{ entries: StoredEntry[] }>("entries/");
      if (!current()) return;
      const verified = await Promise.all(result.entries.map(async record => ({
        id: record.id, revision: record.revision, entry: await decryptEntry(vault.id, record.id, vaultKey, record),
      })));
      if (!current()) return;
      setRows(verified); setLoaded(true); setDraft(null); setConflict(false); setDeleting(false); setReveal(false);
      previousCreate.current = null;
    }, "Could not open the entries. Check the connection and retry. Entries that fail authentication cannot be displayed.");
  }
  useEffect(() => {
    active.current = true; void load();
    return () => { active.current = false; };
  }, []);

  function clean() {
    setError(""); setMessage(""); setConflict(false); setReveal(false); setDeleting(false);
  }
  function edit(row?: Row) {
    clean();
    previousCreate.current = null;
    setDraft(row ? { ...row, entry: { ...row.entry } } : { id: crypto.randomUUID(), revision: null, entry: blank() });
  }
  function update(field: keyof LoginEntry, value: string) {
    setDraft(draft && { ...draft, entry: { ...draft.entry, [field]: value } });
  }
  function saved(value: Draft, record: StoredEntry) {
    if (!current()) return;
    const updated = { id: record.id, revision: record.revision, entry: value.entry };
    setRows(old => [...old.filter(row => row.id !== updated.id), updated]);
    setDraft(null); setSearch(""); setSelected(updated.id); setConflict(false);
    previousCreate.current = null; setMessage("Login saved.");
  }

  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!draft) return;
    const value = draft;
    if (!value.entry.label.trim() || (value.entry.url && !safeUrl(value.entry.url))) {
      setError("Enter a label and an HTTP or HTTPS site URL without embedded credentials."); return;
    }
    void run(async () => {
      let encrypted: Awaited<ReturnType<typeof encryptEntry>>;
      try { encrypted = await encryptEntry(vault.id, value.id, vaultKey, value.entry); }
      catch (e) {
        if (e instanceof Error && e.message.includes("16 KiB")) {
          if (current()) setError("This login exceeds the 16 KiB encrypted limit. Shorten it before saving.");
          return;
        }
        throw e;
      }
      if (!current()) return;
      const creating = value.revision === null;
      const prior = previousCreate.current;
      if (creating) previousCreate.current = { ...encrypted, id: value.id, revision: 1 };
      try {
        const record = creating
          ? await api<StoredEntry>("entries/", "POST", { id: value.id, ...encrypted })
          : await api<StoredEntry>("entries/" + value.id + "/", "PATCH", { expected_revision: value.revision, ...encrypted });
        if (!current()) return;
        if (sameRecord(record, encrypted, value.id, (value.revision ?? 0) + 1)) saved(value, record);
        else {
          setConflict(true);
          setError("The server returned a different record. Copy your edits before reloading the latest version.");
        }
      } catch (e) {
        if (!current()) return;
        if (creating && (!(e instanceof ApiError) || e.status === 409 || e.status >= 500)) {
          const { entries } = await api<{ entries: StoredEntry[] }>("entries/");
          if (!current()) return;
          const existing = entries.find(record => record.id === value.id);
          if (existing) {
            if (sameRecord(existing, encrypted, value.id, 1)) { saved(value, existing); return; }
            if (prior && sameRecord(existing, prior, value.id, prior.revision)) {
              const stored = await decryptEntry(vault.id, value.id, vaultKey, existing);
              if (!current()) return;
              if ((Object.keys(stored) as (keyof LoginEntry)[]).every(k => stored[k] === value.entry[k])) { saved(value, existing); return; }
              setDraft({ ...value, revision: existing.revision });
              setMessage("Your earlier save reached the server. Save again to apply your latest edits.");
              return;
            }
            setConflict(true); setError("This login changed. Copy your edits before reloading the latest version."); return;
          }
          setError(e instanceof ApiError && e.status === 409 ? e.message : "The save did not complete. Your draft is still here. Retry when connected."); return;
        }
        if (e instanceof ApiError && (e.status === 409 || e.status === 404)) {
          setConflict(true); setError("This login changed or was deleted. Copy your edits before reloading the latest version.");
        } else throw e;
      }
    }, "Could not save your login. Your draft is still here.");
  }

  const query = search.trim().toLocaleLowerCase();
  const matches = rows.filter(({ entry }) => [entry.label, entry.username, entry.url].some(v => v.toLocaleLowerCase().includes(query)))
    .sort((a, b) => a.entry.label.localeCompare(b.entry.label));
  const row = matches.find(item => item.id === selected) ?? matches[0];
  const site = row && safeUrl(row.entry.url);
  function remove() {
    if (!row) return;
    void run(async () => {
      try { await api("entries/" + row.id + "/delete/", "POST", { expected_revision: row.revision }); }
      catch (e) {
        if (!current()) return;
        if (e instanceof ApiError && e.status === 409) {
          setConflict(true); setDeleting(false); setError("This login changed. Reload the latest version before deleting."); return;
        }
        if (!(e instanceof ApiError && e.status === 404)) throw e;
      }
      if (current()) {
        setRows(old => old.filter(item => item.id !== row.id)); setSelected(null); clean(); setMessage("Login deleted.");
      }
    }, "Could not confirm deletion. Retry when connected.");
  }

  return <section className="workspace">
    <div className="workspace-top"><div><p className="state"><i /> Unlocked on this device</p><h1>Your vault</h1></div>
      <div className="actions"><button className="outline" aria-label="Lock vault" onClick={() => lock("Vault locked.")}>Lock vault</button>
        <button className="primary" disabled={!loaded || busy || !!draft} onClick={() => edit()}>New login</button></div></div>
    <div className="vault-grid"><aside className="list-panel">
      <div className="list-heading"><h2>Logins</h2><span className="count">{rows.length}</span></div>
      <label className="search"><span className="sr-only">Search logins</span><input type="search" placeholder="Search logins" value={search} disabled={!!draft || busy} onChange={e => { setSearch(e.target.value); setReveal(false); setDeleting(false); }} /></label>
      <div className="items">
        {matches.map(item => <button key={item.id} className={"item" + (!draft && item.id === row?.id ? " selected" : "")} disabled={!!draft || busy}
          onClick={() => { clean(); setSelected(item.id); }}><span className="monogram" aria-hidden="true">{Array.from(item.entry.label)[0]?.toUpperCase()}</span>
          <span><strong>{item.entry.label}</strong><small>{item.entry.username}</small></span></button>)}
        {loaded && matches.length === 0 && <p className="list-empty">{query ? "No matching logins." : "No saved logins."}</p>}
      </div>
      <button className="link rotate" disabled={busy || !!draft} onClick={rotate}>Rotate recovery code</button>
    </aside>
    <section className="detail" aria-label="Login details">
      {error && <p role="alert">{error}</p>}
      {message && <p role="status" className="notice">{message}</p>}
      {conflict && <button className="outline" disabled={busy} onClick={load}>Reload latest</button>}
      {draft ? <><h2>{draft.revision === null ? "New login" : "Edit login"}</h2><form onSubmit={save} autoComplete="off">
        <label>Label<input disabled={busy} value={draft.entry.label} onChange={e => update("label", e.target.value)} required autoFocus /></label>
        <label>Site URL<input type="url" disabled={busy} value={draft.entry.url} placeholder="https://example.com" onChange={e => update("url", e.target.value)} required /></label>
        <label>Username<input disabled={busy} value={draft.entry.username} onChange={e => update("username", e.target.value)} required autoCapitalize="none" spellCheck={false} /></label>
        <label>Password<input type="password" autoComplete="off" disabled={busy} value={draft.entry.password} onChange={e => update("password", e.target.value)} required /></label>
        <Generator disabled={busy} onUse={value => update("password", value)} />
        <label>Notes<textarea disabled={busy} value={draft.entry.notes} onChange={e => update("notes", e.target.value)} rows={3} /></label>
        <div className="actions"><button className="primary" disabled={busy || conflict}>Save login</button>
          <button type="button" className="outline" disabled={busy} onClick={() => { clean(); setDraft(null); }}>Cancel</button></div>
      </form></> : !loaded ? <><h2>{error ? "Logins unavailable" : "Opening logins…"}</h2>{error && <button className="outline" onClick={load}>Retry</button>}</>
      : row ? <><div className="entry-heading"><span className="monogram large" aria-hidden="true">{Array.from(row.entry.label)[0]?.toUpperCase()}</span><div><h2>{row.entry.label}</h2><p>{site?.hostname}</p></div></div>
        <dl><dt>Site URL</dt><dd>{site ? <a href={site.href} target="_blank" rel="noopener noreferrer">{row.entry.url}</a> : row.entry.url || "—"}</dd>
        <dt>Username</dt><dd>{row.entry.username || "—"}</dd>
        <dt>Password</dt><dd className="secret">{reveal ? row.entry.password : "••••••••••••"}</dd></dl>
        <div className="actions password-actions"><button className="outline small" onClick={() => setReveal(!reveal)}>{reveal ? "Hide password" : "Reveal password"}</button>
          <button className="outline small" onClick={async () => {
            try { await navigator.clipboard.writeText(row.entry.password); if (current()) setMessage("Password copied. Your device controls when the clipboard is cleared."); }
            catch { if (current()) setError("Clipboard access is unavailable. Reveal the password to select it manually."); }
          }}>Copy password</button></div>
        {row.entry.notes && <dl><dt>Notes</dt><dd className="notes">{row.entry.notes}</dd></dl>}
        <div className="detail-bottom">{deleting ? <><p>Delete this login permanently?</p><div className="actions"><button className="danger" disabled={busy} onClick={remove}>Confirm delete</button><button className="outline" disabled={busy} onClick={() => setDeleting(false)}>Cancel</button></div></>
          : <div className="actions"><button className="outline" disabled={busy} onClick={() => edit(row)}>Edit login</button><button className="link destructive" disabled={busy} onClick={() => setDeleting(true)}>Delete login</button></div>}</div>
      </> : <div className="empty"><div className="seal" aria-hidden="true"><i /></div><h2>{query ? "No results" : "Your first login"}</h2>
        <p>{query ? "Try a different label, username, or site." : "Choose New login to save a fictional credential in your encrypted vault."}</p></div>}
    </section></div>
  </section>;
}
