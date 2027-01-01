import { useCallback, useEffect, useRef, useState } from "react";
import { useAutoLock } from "../autolock";
import { Core, CoreError } from "../core";
import Browser from "./Browser";
import { Dialog } from "./Dialog";

export type Ctx = {
  core: Core;
  /** Increments whenever the vault changed. */
  revision: number;
  notify: (msg: string, error?: boolean) => void;
  /** Reports an error, and then returns undefined. */
  run: <T>(f: () => Promise<T>) => Promise<T | undefined>;
};

type SyncReport = {
  rollback_suspected: boolean;
  needs_reunlock: boolean;
  needs_update: boolean;
  pending_txns: number;
  unreadable_logs: number;
  unreadable_checkpoints: number;
};

const SYNC_INTERVAL = 15_000;

export default function VaultView({ core, name, onLock }: { core: Core; name: string; onLock: (minutes?: number) => void }) {
  const [revision, setRevision] = useState(0);
  const [toast, setToast] = useState<{ msg: string; error: boolean } | null>(null);
  const [online, setOnline] = useState(true);
  const [displayName, setDisplayName] = useState(name);
  const [report, setReport] = useState<SyncReport | null>(null);
  const [askingToLock, setAskingToLock] = useState(false);
  const syncing = useRef(false);

  const notify = useCallback((msg: string, error = false) => {
    setToast({ msg, error });
    setTimeout(() => setToast((t) => (t?.msg === msg ? null : t)), error ? 8000 : 3000);
  }, []);

  const run = useCallback(
    async <T,>(f: () => Promise<T>) => {
      try {
        return await f();
      } catch (e) {
        if ((e as CoreError).code !== "Locked") notify((e as Error).message, true);
        return undefined;
      }
    },
    [notify],
  );

  /** Looks for what the other devices changed. */
  const sync = useCallback(async () => {
    if (syncing.current || document.hidden) return; // on a slow connection, the next one waits for this one
    syncing.current = true;
    try {
      setReport(await core.call<SyncReport>("sync"));
      setOnline(true);
      setRevision(await core.call<number>("changeCounter"));
      setDisplayName(await core.call<string>("displayName"));
    } catch (e) {
      if ((e as CoreError).code !== "Locked") setOnline(false);
    } finally {
      syncing.current = false;
    }
  }, [core]);

  useEffect(() => {
    void sync();
    const t = setInterval(sync, SYNC_INTERVAL);
    document.addEventListener("visibilitychange", sync);
    window.addEventListener("focus", sync);
    return () => {
      clearInterval(t);
      document.removeEventListener("visibilitychange", sync);
      window.removeEventListener("focus", sync);
    };
  }, [sync]);

  useAutoLock(() => core.working, onLock);
  const lock = () => (core.saving ? setAskingToLock(true) : onLock());
  const incomplete = report && (report.pending_txns > 0 || report.unreadable_logs > 0 || report.unreadable_checkpoints > 0);

  return (
    <div className="app">
      <header className="topbar">
        <img src="/icon.svg" alt="" width={28} height={28} />
        <strong className="vault-name" data-testid="vault-name">
          {displayName}
        </strong>
        <button className="ghost" onClick={sync}>
          Refresh
        </button>
        <button onClick={lock}>Lock</button>
      </header>
      <main className="content">
        {!online && (
          <p role="status" className="warn-box" data-testid="offline">
            The server can't be reached. The list of files may be out of date, and files can't be opened until it answers.
          </p>
        )}
        {report?.needs_reunlock && (
          <p role="alert" className="warn-box" data-testid="needs-reunlock">
            This vault's master key was changed on another device. To see what was added since, lock the vault and unlock it with its new password.
          </p>
        )}
        {report?.needs_update && (
          <p role="alert" className="warn-box" data-testid="needs-update">
            A newer version of SealDrive has changed this vault. Some files may be missing here until the server is updated.
          </p>
        )}
        {report?.rollback_suspected && (
          <div role="alert" className="warn-box" data-testid="rollback-suspected">
            <p>This vault looks older than last time. The copy on the server may not be up to date, or it was restored from a backup.</p>
            <button
              onClick={() =>
                run(async () => {
                  await core.call("acceptRollback");
                  await sync();
                })
              }
            >
              I know
            </button>
          </div>
        )}
        {incomplete && (
          <p role="status" className="warn-box" data-testid="incomplete">
            Some changes haven't arrived on the server or couldn't be read. Files may be missing from this view.
          </p>
        )}
        <Browser ctx={{ core, revision, notify, run }} />
      </main>
      {askingToLock && (
        <Dialog title="Lock while a file is being saved?" onClose={() => setAskingToLock(false)}>
          <p>Locking the vault stops the download.</p>
          <div className="row">
            <button onClick={() => setAskingToLock(false)}>Wait</button>
            <button className="danger" onClick={() => onLock()}>
              Lock now
            </button>
          </div>
        </Dialog>
      )}
      {toast && (
        <div role={toast.error ? "alert" : "status"} className={toast.error ? "toast error" : "toast"}>
          {toast.msg}
        </div>
      )}
    </div>
  );
}
