// UI-side client of the core worker.

import type { Failure, Progress } from "./worker/core.worker";

export type { Failure, Progress };

export type Vault = { vault_id: string; label: string };
export type NodeInfo = {
  id: string;
  parent: string;
  kind: "file" | "folder";
  name: string;
  size: number;
  mtime: number | null;
  created_ms: number;
  modified_ms: number;
  version: string | null;
  /** Versions kept, with the current one. 0 for a folder. */
  versions: number;
  flags: number;
  state: string;
};
export type VersionInfo = { id: string; size: number; mtime: number; created_ms: number; device: string; device_name: string; current: boolean; conflict: boolean };
export type SlotInfo = { id: string; kind: string; label: string | null; rp_id: string | null; credential_id: string | null; prf_salt: string | null };
export type VaultInfo = { label: string | null; slots: SlotInfo[] };

export const FLAG_NAME_CONFLICT = 4;
export const FLAG_VERSION_CONFLICT = 8;
export const FLAG_RESURRECTED = 16;

declare global {
  interface Window {
    showSaveFilePicker?(options: { suggestedName: string; id: string }): Promise<FileSystemFileHandle>;
  }
}

export class CoreError extends Error {
  constructor(
    message: string,
    public code: string,
  ) {
    super(message);
  }
}

type Pending = { op: string; resolve: (v: any) => void; reject: (e: unknown) => void; progress?: (p: Progress) => void };

/** Calls that the user did not ask for: they don't keep the vault open. */
const BACKGROUND = new Set(["call:sync", "call:changeCounter", "call:displayName"]);

const CRASHED = "The app stopped working, maybe because this device is short of memory. Reload the page.";

export class Core {
  private worker: Worker;
  private next = 1;
  private pending = new Map<number, Pending>();
  /** Once the worker stops (error or lock), no answer will ever come. */
  private broken: CoreError | null = null;
  private guarding = false;
  /** Asks for a confirmation before the page is closed or reloaded while a file is being saved to disk. */
  private onBeforeUnload = (e: BeforeUnloadEvent) => {
    e.preventDefault();
    e.returnValue = "";
  };

  constructor() {
    this.worker = new Worker(new URL("./worker/core.worker.ts", import.meta.url), { type: "module" });
    let started = false;
    // Offline, or the app was updated since this page was loaded: the script is missing.
    this.worker.onerror = (e) => {
      e.preventDefault();
      this.fail(started ? CRASHED : "The app could not be loaded completely. Check your connection, then reload the page.");
    };
    this.worker.onmessageerror = () => this.rejectAll(new CoreError("An answer from the vault could not be read. Reload the page.", "WorkerFailed"));
    this.worker.onmessage = (e) => {
      started = true;
      if (e.data.crashed) {
        console.error("The vault's worker crashed:", e.data.crashed);
        this.fail(CRASHED);
        return;
      }
      const { id, ok, result, error, progress } = e.data;
      const p = this.pending.get(id);
      if (!p) return;
      if (progress !== undefined) {
        p.progress?.(progress);
        return;
      }
      this.pending.delete(id);
      this.guardUnload();
      if (ok) p.resolve(result);
      else p.reject(new CoreError(error.message, error.code));
    };
  }

  /** Every call, running or to come, ends with this error. The keys are erased with the worker. */
  private fail(message: string, code = "WorkerFailed") {
    this.broken = new CoreError(message, code);
    this.worker.terminate();
    this.rejectAll(this.broken);
  }

  private rejectAll(e: CoreError) {
    for (const p of this.pending.values()) p.reject(e);
    this.pending.clear();
    this.guardUnload();
  }

  /** The listener is only there while needed: its presence alone can keep the page out of the back/forward cache. */
  private guardUnload() {
    const needed = this.saving;
    if (needed === this.guarding || typeof window === "undefined") return;
    this.guarding = needed;
    if (needed) window.addEventListener("beforeunload", this.onBeforeUnload);
    else window.removeEventListener("beforeunload", this.onBeforeUnload);
  }

  private send<T>(op: string, args: unknown, progress?: (p: Progress) => void): Promise<T> {
    if (this.broken) return Promise.reject(this.broken);
    const id = this.next++;
    const name = op === "call" ? `call:${(args as { method: string }).method}` : op;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { op: name, resolve, reject, progress });
      try {
        this.worker.postMessage({ id, op, args });
      } catch (e) {
        this.pending.delete(id);
        reject(e);
      }
      this.guardUnload();
    });
  }

  /** Whether something that the user started is running. */
  get working() {
    for (const p of this.pending.values()) if (!BACKGROUND.has(p.op)) return true;
    return false;
  }

  /** Whether a lock, or leaving the page, would interrupt a file being saved to disk. */
  get saving() {
    for (const p of this.pending.values()) if (p.op === "downloadTo" || p.op === "zipTo") return true;
    return false;
  }

  /** Terminates the worker: the keys are erased with the WASM memory (spec 10 WEB-SEC-06). */
  terminate() {
    this.fail("locked", "Locked");
  }

  /** Reads what is needed to unlock a vault. */
  open(vaultId: string) {
    return this.send<VaultInfo>("open", { vaultId });
  }
  /** Returns the name of the vault. */
  unlock(a: { kind: "password" | "recovery" | "passkey"; secret: string; credentialId?: Uint8Array; prf?: Uint8Array }) {
    return this.send<string>("unlock", a);
  }
  call<T = unknown>(method: string, ...args: unknown[]) {
    return this.send<T>("call", { method, args });
  }
  /** Refused (code "TooLarge") above `MEMORY_FILE_LIMIT`. */
  download(node: string, version: string | null, type: string, name: string, progress?: (p: Progress) => void) {
    return this.send<Blob>("download", { node, version, type, name }, progress);
  }
  downloadTo(node: string, version: string | null, file: FileSystemFileHandle, progress?: (p: Progress) => void) {
    return this.send<void>("downloadTo", { node, version, file }, progress);
  }
  /** Builds the ZIP in memory. Refused (code "TooLarge") above `MEMORY_ZIP_LIMIT`, before reading any file. */
  zip(node: string, name: string, progress?: (p: Progress) => void) {
    return this.send<{ blob?: Blob; failed: Failure[] }>("zip", { node, name }, progress);
  }
  zipTo(node: string, file: FileSystemFileHandle, progress?: (p: Progress) => void) {
    return this.send<{ blob?: Blob; failed: Failure[] }>("zipTo", { node, file }, progress);
  }
}

/** The vaults of the server that this page comes from (no keys involved). */
export async function listVaults(): Promise<Vault[]> {
  let res: Response;
  try {
    res = await fetch("/api/v1/vaults", { cache: "no-store" });
  } catch {
    throw new Error("The server can't be reached. Check that this device is connected to your network or VPN.");
  }
  if (!res.ok) throw new Error(`The server answered with an error (HTTP ${res.status}).`);
  return res.json();
}
