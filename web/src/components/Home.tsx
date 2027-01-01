import { useCallback, useEffect, useState } from "react";
import { autoLockMinutes, setAutoLockMinutes } from "../autolock";
import { Vault, listVaults } from "../core";
import UpdateNotice from "./UpdateNotice";

export default function Home({ onOpen, notice }: { onOpen: (v: Vault) => Promise<void>; notice: string | null }) {
  const [vaults, setVaults] = useState<Vault[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [minutes, setMinutes] = useState(autoLockMinutes);

  const run = async (f: () => Promise<void>) => {
    setError(null);
    setBusy(true);
    try {
      await f();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const load = useCallback(() => run(async () => setVaults(await listVaults())), []);
  useEffect(() => {
    void load();
  }, [load]);

  return (
    <main className="page">
      <header className="brand">
        <img src="/icon.svg" alt="" width={44} height={44} />
        <div>
          <h1>SealDrive</h1>
          <p className="muted">Your files are decrypted on this device. Nothing can be changed here.</p>
        </div>
      </header>
      <UpdateNotice />
      {notice && (
        <p role="status" className="warn-box">
          {notice}
        </p>
      )}
      {error && (
        <div role="alert" className="error-box">
          <p>{error}</p>
          <button disabled={busy} onClick={load}>
            Try again
          </button>
        </div>
      )}
      <ul className="list" aria-label="Vaults">
        {vaults?.map((v) => (
          <li key={v.vault_id}>
            <button className="item" disabled={busy} onClick={() => run(() => onOpen(v))}>
              <span className="icon" aria-hidden>
                🔒
              </span>
              <span className="text">
                <span className="name">{v.label}</span>
              </span>
            </button>
          </li>
        ))}
        {vaults?.length === 0 && <li className="empty">The server has no vault. Check the folders of its configuration.</li>}
        {!vaults && !error && <li className="empty">Loading…</li>}
      </ul>
      <label className="inline">
        Lock an open vault after
        <select
          value={minutes}
          onChange={(e) => {
            setAutoLockMinutes(Number(e.target.value));
            setMinutes(Number(e.target.value));
          }}
        >
          {[1, 5, 15, 60].map((m) => (
            <option key={m} value={m}>
              {m === 1 ? "1 minute" : `${m} minutes`}
            </option>
          ))}
          <option value={0}>never</option>
        </select>
        without activity
      </label>
    </main>
  );
}
