import { useState } from "react";
import { Core, VaultInfo } from "../core";
import { getPrf, passkeysSupported } from "../passkey";

export default function Unlock({ core, label, info, onUnlocked, onCancel }: {
  core: Core;
  label: string;
  info: VaultInfo;
  onUnlocked: (name: string) => void;
  onCancel: () => void;
}) {
  const [mode, setMode] = useState<"password" | "recovery">("password");
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const passkeys = info.slots.filter((s) => s.kind === "passkey" && s.rp_id === location.hostname);

  const unlock = async (f: () => Promise<string>) => {
    setError(null);
    setBusy(true);
    try {
      onUnlocked(await f());
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const withPasskey = () =>
    unlock(async () => {
      const r = await getPrf(passkeys.map((s) => ({ credentialId: s.credential_id!, salt: s.prf_salt! })));
      return core.unlock({ kind: "passkey", secret: "", credentialId: r.credentialId, prf: r.prf });
    });

  return (
    <main className="page">
      <h1>Unlock {info.label ?? label}</h1>
      <p className="muted small">The server gave this name: it is not verified.</p>
      <form
        className="form"
        onSubmit={(e) => {
          e.preventDefault();
          void unlock(() => core.unlock({ kind: mode, secret }));
        }}
      >
        <label>
          {mode === "password" ? "Password" : "Recovery key (24 words)"}
          {mode === "password" ? (
            <input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoFocus autoComplete="current-password" />
          ) : (
            <textarea value={secret} onChange={(e) => setSecret(e.target.value)} rows={4} autoCapitalize="none" autoComplete="off" spellCheck={false} />
          )}
        </label>
        {error && (
          <p role="alert" className="error">
            {error}
          </p>
        )}
        <button type="submit" disabled={busy || !secret}>
          {busy ? "Unlocking…" : "Unlock"}
        </button>
        {passkeys.length > 0 && passkeysSupported() && (
          <button type="button" className="ghost" disabled={busy} onClick={withPasskey}>
            Unlock with a passkey
          </button>
        )}
        <div className="row between">
          <button type="button" className="link" onClick={onCancel}>
            Back
          </button>
          <button
            type="button"
            className="link"
            onClick={() => {
              setMode(mode === "password" ? "recovery" : "password");
              setSecret("");
            }}
          >
            {mode === "password" ? "Use the recovery key" : "Use the password"}
          </button>
        </div>
      </form>
    </main>
  );
}
