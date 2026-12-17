import { useEffect, useRef, useState } from "react";
import { defaults, generate, groups } from "./generator";

interface Props {
  disabled: boolean;
  onUse: (value: string) => void;
}

export function Generator({ disabled, onUse }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [options, setOptions] = useState(defaults);
  const [preview, setPreview] = useState<ReturnType<typeof generate> | null>(null);
  const [message, setMessage] = useState("");
  const generation = useRef(0);

  function refresh(next: typeof defaults) {
    generation.current++;
    setOptions(next);
    setMessage("");
    setPreview(null);
    if (!next.enabled.some(Boolean)) return;
    try {
      setPreview(generate(next));
    } catch {
      setMessage("Secure generation failed. Try again in a supported browser.");
    }
  }

  useEffect(() => () => { generation.current++; }, []);

  async function copy() {
    if (!preview) return;
    const token = generation.current;
    try {
      await navigator.clipboard.writeText(preview.password);
      if (token === generation.current) setMessage("Copied. Your device controls when the clipboard clears.");
    } catch {
      if (token === generation.current) setMessage("Clipboard unavailable. Select the password to copy it.");
    }
  }

  return <>
    <button className="link generate" type="button" disabled={disabled} onClick={() => {
      refresh(defaults);
      dialog.current?.showModal();
    }}>Generate password</button>
    <dialog ref={dialog} className="generator" aria-labelledby="generator-title" onClose={() => {
      if (dialog.current?.open) return;
      generation.current++;
      setPreview(null);
      setMessage("");
    }}>
      <h2 id="generator-title">Generate password</h2>
      <code className="preview">{preview?.password}</code>
      <p className="hint">{preview ? Math.floor(preview.bits) + " bits of entropy" : !options.enabled.some(Boolean) && "Choose at least one character group."}</p>
      <div className="actions">
        <button type="button" className="outline small" onClick={() => refresh(options)}>Regenerate</button>
        <button type="button" className="outline small" disabled={!preview} onClick={copy}>Copy password</button>
      </div>
      <label>Length · {options.length}<input type="range" min="12" max="128" value={options.length}
        onChange={event => refresh({ ...options, length: Number(event.target.value) })} /></label>
      <div className="choices">{groups.map(({ label }, index) =>
        <label key={label}><input type="checkbox" checked={options.enabled[index]} onChange={() =>
          refresh({ ...options, enabled: options.enabled.map((value, i) => index === i ? !value : value) })} />{label}</label>)}</div>
      <label><input type="checkbox" checked={options.excludeSimilar} onChange={event =>
        refresh({ ...options, excludeSimilar: event.target.checked })} />Exclude similar characters (0 O o 1 I l |)</label>
      {message && <p role="status">{message}</p>}
      <div className="actions">
        <button type="button" className="outline" onClick={() => dialog.current?.close()}>Cancel</button>
        <button type="button" className="primary" disabled={!preview || disabled} onClick={() => {
          if (preview) onUse(preview.password);
          dialog.current?.close();
        }}>Use password</button>
      </div>
    </dialog>
  </>;
}
