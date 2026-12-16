import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { useScopedApi, ApiError } from "./api";
import type { Vault } from "./api";
import { createVault, recoverVault, rotateEnvelopes, unlockVault } from "./crypto";
import type { Envelopes } from "./crypto";
import { Entries } from "./Entries";

interface Props { alive: () => boolean; expired: () => void; lock: (message?: string) => void }
type Prepared = Awaited<ReturnType<typeof createVault>> & { id: string };

function sameEnvelopes(actual: Envelopes, expected: Envelopes) {
  function sameWrappedKey(a: Envelopes["recovery_envelope"], b: Envelopes["recovery_envelope"]) {
    return a?.version === b.version && a.salt === b.salt && a.nonce === b.nonce && a.ciphertext === b.ciphertext;
  }
  const pass = actual.passphrase_envelope;
  const expectedPass = expected.passphrase_envelope;
  return sameWrappedKey(actual.recovery_envelope, expected.recovery_envelope) &&
    sameWrappedKey(pass, expectedPass) && pass.memory_kib === expectedPass.memory_kib &&
    pass.iterations === expectedPass.iterations && pass.parallelism === expectedPass.parallelism;
}

export function Workspace({ alive, expired, lock }: Props) {
  const api = useScopedApi();
  const [vault, setVault] = useState<Vault | null | undefined>();
  const [key, setKey] = useState<CryptoKey | null>(null);
  const [mode, setMode] = useState<"unlock" | "recover" | "rotate">("unlock");
  const [prepared, setPrepared] = useState<Prepared | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [copyStatus, setCopyStatus] = useState("");
  const inFlight = useRef(false);

  function report(e: unknown, fallback: string) {
    if (!alive()) return;
    if (e instanceof ApiError && e.status === 401) expired();
    else setError(e instanceof ApiError ? e.message : fallback);
  }

  async function load() {
    try {
      const current = await api<Vault>("vault/");
      if (alive()) { setVault(current); setError(""); }
    } catch (e) {
      if (!alive()) return;
      if (e instanceof ApiError && e.status === 404) { setVault(null); setError(""); }
      else report(e, "Could not load your vault. Retry when connected.");
    }
  }
  useEffect(() => { void load(); }, []); // Remounts for every account and lock transition.

  async function run(task: () => Promise<void>, fallback: string) {
    if (inFlight.current || !alive()) return;
    inFlight.current = true; setBusy(true); setError(""); setCopyStatus("");
    try { await task(); } catch (e) { report(e, fallback); }
    finally { inFlight.current = false; if (alive()) setBusy(false); }
  }

  function begin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    const passphrase = String(fields.get("passphrase") ?? "");
    const credential = String(fields.get("credential") ?? "");
    void run(async () => {
      if (vault && mode === "unlock") {
        const unlocked = await unlockVault(vault.id, vault, passphrase);
        if (alive()) setKey(unlocked);
        return;
      }
      const id = vault?.id ?? crypto.randomUUID();
      const proposal = vault
        ? await rotateEnvelopes(id, vault, credential, mode === "rotate" ? credential : passphrase, mode === "recover" ? "recovery" : "passphrase")
        : await createVault(id, passphrase);
      if (alive()) setPrepared({ ...proposal, id });
    }, "Could not unlock the vault. Check the credential and try again.");
  }

  async function accept(current: Vault, vaultKey: CryptoKey) {
    if (!alive()) return;
    setPrepared(null); setCopyStatus(""); setVault(current); setKey(vaultKey); setMode("unlock");
  }

  function matchesProposal(current: Vault, proposal: Prepared) {
    return current.id === proposal.id && current.revision === (vault?.revision ?? 0) + 1 &&
      sameEnvelopes(current, proposal.envelopes);
  }

  async function reconcile(proposal: Prepared) {
    let current: Vault;
    try { current = await api<Vault>("vault/"); }
    catch (e) {
      if (!alive()) return;
      if (e instanceof ApiError && e.status === 401) { expired(); return; }
      setError(e instanceof ApiError && e.status === 404
        ? "Vault creation did not complete. Retry with this saved code."
        : "The server could not confirm the change. Keep your saved codes and retry when connected.");
      return;
    }
    if (!alive()) return;
    if (matchesProposal(current, proposal)) {
      const verified = await recoverVault(current.id, current, proposal.recoveryCode);
      await accept(current, verified);
    } else if (vault && current.id === vault.id && current.revision === vault.revision && sameEnvelopes(current, vault)) {
      setError("The change did not complete. Your previous credentials still work. Retry to finish.");
    } else {
      lock("The vault changed in another session. Unlock again using the latest credentials.");
    }
  }

  function commit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!prepared) return;
    const proposal = prepared;
    if (new FormData(event.currentTarget).get("confirmation") !== proposal.recoveryCode) {
      setError("The codes differ. Enter the complete saved recovery code."); return;
    }
    void run(async () => {
      try {
        const write = vault ? { expected_revision: vault.revision } : { id: proposal.id };
        const current = await api<Vault>("vault/", vault ? "PATCH" : "POST", { ...write, ...proposal.envelopes });
        if (!alive()) return;
        if (matchesProposal(current, proposal)) await accept(current, proposal.key);
        else await reconcile(proposal);
      } catch (e) {
        if (!alive()) return;
        if (e instanceof ApiError && e.status !== 409 && e.status < 500) throw e;
        await reconcile(proposal);
      }
    }, "Could not verify the saved vault. Lock and try unlocking with your saved credentials.");
  }

  function switchMode(next: typeof mode) {
    setMode(next); setPrepared(null); setError(""); setCopyStatus("");
  }

  if (vault === undefined) return <section className="panel account"><h1>Opening vault…</h1>{error && <><p role="alert">{error}</p><button className="outline" onClick={load}>Retry</button></>}</section>;
  if (key && mode === "unlock" && vault) return <Entries vault={vault} vaultKey={key} alive={alive} expired={expired} lock={lock} rotate={() => switchMode("rotate")} />;

  const setup = !vault;
  const rotating = mode === "rotate";
  const recovering = mode === "recover";
  return <section className="panel account">
    <div className="seal" aria-hidden="true"><i /></div>
    <h1>{prepared ? "Save your recovery code" : setup ? "Set up your vault" : rotating ? "Rotate recovery code" : recovering ? "Recover your vault" : "Unlock your vault"}</h1>
    <p>{prepared ? "Keep a copy somewhere you can access if you forget your vault passphrase. Re-enter it below to confirm."
      : setup ? "Choose a separate vault passphrase for your fictional entries. It stays in this browser."
      : rotating ? "Confirm your current vault passphrase to replace the saved recovery code."
      : recovering ? "Use your saved recovery code to choose a new vault passphrase and recovery code."
      : "Enter your vault passphrase to decrypt your logins on this device."}</p>
    {prepared ? <form onSubmit={commit}>
      <div className="code-block"><span>Recovery code</span><output aria-label="Recovery code">{prepared.recoveryCode}</output>
        <button type="button" className="link" onClick={async () => {
          try { await navigator.clipboard.writeText(prepared.recoveryCode); if (alive()) setCopyStatus("Recovery code copied."); }
          catch { if (alive()) setCopyStatus("Select the code to copy it manually."); }
        }}>Copy recovery code</button></div>
      {copyStatus && <p role="status">{copyStatus}</p>}
      <label>Confirm recovery code<input name="confirmation" type="password" autoComplete="off" spellCheck={false} required /></label>
      <p className="hint">Losing both your passphrase and recovery code means losing access to your vault contents.</p>
      {error && <p role="alert">{error}</p>}
      <button className="primary" disabled={busy}>{setup ? "Create vault" : rotating ? "Finish rotation" : "Finish recovery"}</button>
      <button type="button" className="outline" disabled={busy} onClick={() => lock()}>Cancel</button>
    </form> : <form key={mode} onSubmit={begin}>
      {(rotating || recovering) && <label>{rotating ? "Current vault passphrase" : "Recovery code"}<input name="credential" type="password" autoComplete="off" required /></label>}
      {!rotating && <label>{recovering ? "New vault passphrase" : "Vault passphrase"}<input name="passphrase" type="password" minLength={setup || recovering ? 12 : undefined} autoComplete="off" required /></label>}
      {(setup || recovering) && <p className="hint">Use at least 12 characters.</p>}
      {error && <p role="alert">{error}</p>}
      <button className="primary" disabled={busy}>{busy ? "Working…" : !setup && mode === "unlock" ? "Unlock vault" : "Generate recovery code"}</button>
      {!setup && <button type="button" className="outline" disabled={busy} onClick={() => switchMode(mode === "unlock" ? "recover" : "unlock")}>
        {mode === "unlock" ? "Use recovery code" : "Cancel"}</button>}
    </form>}
  </section>;
}
