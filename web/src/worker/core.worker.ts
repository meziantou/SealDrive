// The core worker: hosts the WASM core and the keys of one unlocked vault (spec 10 §3).
// Locking the vault terminates this worker, which erases the keys with the WASM memory.

import init, { WasmLocked, WasmVault, numberedName } from "../wasm/sealdrive_wasm.js";
import { HttpBackend, IdbLocalStore } from "./backends";
import { MEMORY_FILE_LIMIT, MEMORY_ZIP_LIMIT, folderTooLargeForMemory, tooLargeForMemory } from "../limits";
import { FileSink, MemorySink, ZIP_MAX, ZipError, ZipLimitError, ZipWriter, zipSize } from "./zip";

/** A file of a folder that could not be read. The others were. */
export type Failure = { name: string; message: string };

const ready = init();
const local = new IdbLocalStore();
let backend: HttpBackend | null = null;
let locked: WasmLocked | null = null;
let vault: WasmVault | null = null;

const CHUNK = 4 << 20;
const JSON_METHODS = new Set(["sync", "list", "stat", "search", "versions"]);

function need() {
  if (!vault) throw Object.assign(new Error("the vault is locked"), { code: "Locked" });
  return vault;
}

/** Some programs treat "\\" in a ZIP entry as a folder separator: such a name could be extracted elsewhere. */
function zipName(name: string, used: Set<string>) {
  const base = name.replaceAll("\\", "_");
  let n = base;
  for (let i = 1; used.has(n); i++) n = numberedName(base, i);
  used.add(n);
  return n;
}

/** `memory`: the name of the file if it is held in memory, refused if larger than `MEMORY_FILE_LIMIT`. */
async function readAll(node: string, version: string | null, push: (c: Uint8Array<ArrayBuffer>) => void | Promise<void>, memory?: string, progress?: (p: Progress) => void) {
  const r = await need().openRead(node, version ?? undefined);
  try {
    const size = r.size();
    if (!Number.isSafeInteger(size)) throw new Error("This file is too large for the browser.");
    if (memory && size > MEMORY_FILE_LIMIT) throw Object.assign(new Error(tooLargeForMemory(memory)), { code: "TooLarge" });
    for (let off = 0; off < size; off += CHUNK) {
      const length = Math.min(CHUNK, size - off);
      const bytes = await r.readAt(off, length);
      if (bytes.length !== length) throw new Error("The file ended before all of its contents could be read.");
      await push(bytes as Uint8Array<ArrayBuffer>);
      progress?.({ done: off + length, total: size });
    }
  } finally {
    r.free();
  }
}

/** Whether every other file would fail too: nothing can be saved, or the storage can't be reached any more. */
async function isFatal(e: unknown) {
  if (!vault || (e as { name?: string })?.name === "QuotaExceededError") return true;
  if ((e as { code?: string })?.code !== "Storage") return false;
  try {
    return (await backend!.head("sealdrive.json")) === null;
  } catch {
    return true;
  }
}

/** Of a file: bytes. Of a folder: files. */
export type Progress = { done: number; total: number };

type ZipEntry = { path: string; id: string; folder: boolean; size: number; mtime: number | null };

/** Lists what goes in the ZIP of a folder, with unique names. Folder paths end with "/". */
function zipEntries(node: string) {
  const v = need();
  const out: ZipEntry[] = [];
  const walk = (folder: string, path: string) => {
    const used = new Set<string>();
    for (const c of JSON.parse(v.list(folder))) {
      const p = `${path}${zipName(c.name, used)}`;
      const mtime = c.mtime ?? c.modified_ms ?? null;
      if (c.kind === "folder") {
        out.push({ path: `${p}/`, id: c.id, folder: true, size: 0, mtime });
        walk(c.id, `${p}/`);
      } else {
        out.push({ path: p, id: c.id, folder: false, size: c.size, mtime });
      }
    }
  };
  walk(node, "");
  return out;
}

async function writeZip(zip: ZipWriter, entries: ZipEntry[], progress: (p: Progress) => void) {
  const total = entries.filter((e) => !e.folder).length;
  let done = 0;
  const failed: Failure[] = [];
  for (const e of entries) {
    if (e.folder) {
      await zip.addFolder(e.path, e.mtime);
      continue;
    }
    try {
      await zip.addFile(e.path, (push) => readAll(e.id, null, push), e.mtime);
    } catch (err) {
      if (err instanceof ZipError || (await isFatal(err))) throw err;
      failed.push({ name: e.path, message: messageOf(err) });
    }
    progress({ done: ++done, total });
  }
  await zip.finish();
  return failed;
}

const messageOf = (e: unknown) => (e as { message?: string })?.message ?? String(e);

/** Writes a file chosen by the user. If that fails, the file stays as it was. */
async function saveTo<T>(file: FileSystemFileHandle, write: (out: FileSystemWritableFileStream) => Promise<T>) {
  const out = await file.createWritable();
  try {
    const result = await write(out);
    await out.close();
    return result;
  } catch (e) {
    try {
      await out.abort();
    } catch (abortError) {
      throw new Error(`${messageOf(e)} Could not cancel the output file: ${messageOf(abortError)}`);
    }
    throw e;
  }
}

const ops: Record<string, (args: any, progress: (p: Progress) => void) => Promise<unknown>> = {
  async open({ vaultId }: { vaultId: string }) {
    await ready;
    backend = new HttpBackend(vaultId);
    locked = await WasmLocked.open(backend as never);
    return JSON.parse(locked.info());
  },
  async unlock(a: { kind: string; secret: string; credentialId?: Uint8Array; prf?: Uint8Array }) {
    if (!locked) throw new Error("no vault is open");
    vault = await locked.unlock(a.kind, a.secret, a.credentialId, a.prf, local as never);
    locked.free();
    locked = null;
    return vault.displayName();
  },
  async call({ method, args }: { method: string; args: unknown[] }) {
    const v = need() as unknown as Record<string, (...a: unknown[]) => unknown>;
    if (typeof v[method] !== "function") throw new Error(`unknown method ${method}`);
    const r = await v[method](...args);
    return JSON_METHODS.has(method) && typeof r === "string" ? JSON.parse(r) : r;
  },
  async download({ node, version, type, name }: { node: string; version: string | null; type: string; name: string }, progress) {
    const parts: BlobPart[] = [];
    await readAll(node, version, (c) => { parts.push(c); }, name, progress);
    return new Blob(parts, { type });
  },
  downloadTo({ node, version, file }: { node: string; version: string | null; file: FileSystemFileHandle }, progress) {
    return saveTo(file, (out) => readAll(node, version, (chunk) => out.write(chunk), undefined, progress));
  },
  /** Builds the ZIP of a folder in memory, after checking that its size is within `MEMORY_ZIP_LIMIT`. */
  async zip({ node, name }: { node: string; name: string }, progress) {
    const entries = zipEntries(node);
    const tooLarge = folderTooLargeForMemory(name);
    if (zipSize(entries) > MEMORY_ZIP_LIMIT) throw Object.assign(new ZipLimitError(tooLarge), { code: "TooLarge" });
    const sink = new MemorySink();
    const failed = await writeZip(new ZipWriter(sink, MEMORY_ZIP_LIMIT, tooLarge), entries, progress);
    return { blob: sink.finish(), failed };
  },
  /** Streams the ZIP of a folder to a file chosen by the user. */
  async zipTo({ node, file }: { node: string; file: FileSystemFileHandle }, progress) {
    const entries = zipEntries(node);
    if (zipSize(entries) > ZIP_MAX) throw Object.assign(new ZipLimitError(), { code: "TooLarge" });
    return { failed: await saveTo(file, (out) => writeZip(new ZipWriter(new FileSink(out)), entries, progress)) };
  },
};

// The code of the core stopped in the middle of a call (an abort of the WebAssembly code): the call never ends, and what it
// left behind can't be used. Such an error only shows here.
self.addEventListener("unhandledrejection", (e) => {
  if (e.reason instanceof WebAssembly.RuntimeError) (self as unknown as Worker).postMessage({ crashed: String(e.reason) });
});

self.onmessage = async (e: MessageEvent) => {
  const { id, op, args } = e.data;
  const progress = (p: unknown) => (self as unknown as Worker).postMessage({ id, progress: p });
  try {
    const result = await ops[op](args, progress);
    (self as unknown as Worker).postMessage({ id, ok: true, result });
  } catch (err) {
    const error = err as { message?: string; code?: string };
    (self as unknown as Worker).postMessage({ id, ok: false, error: { message: error?.message ?? String(err), code: error?.code ?? "Error" } });
  }
};
