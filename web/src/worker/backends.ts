// What the core needs, implemented in the worker (spec 07, 10 §3): the storage of a vault, which is only read, and a small
// store on this device. Errors thrown to the core carry a `code`: NotFound, Unavailable, InvalidName, TooLarge, Io.

function storageError(code: string, message: string): Error {
  return Object.assign(new Error(message), { code });
}

function statusError(status: number, name: string): Error {
  if (status === 404) return storageError("NotFound", name);
  if (status === 400) return storageError("InvalidName", name);
  if (status >= 500 || status === 429) return storageError("Unavailable", `${name}: HTTP ${status}`);
  return storageError("Io", `${name}: HTTP ${status}`);
}

/**
 * A connection that stays silent for this long is dead: the network changed, or the server is gone. Without a limit, a
 * request on it may never end, and everything after it waits.
 */
const MAX_SILENCE_MS = 60_000;

/** Requests that fail on the way (network, server error, throttling) are sent again, up to this many times in all. */
const ATTEMPTS = 3;
const FIRST_WAIT_MS = 2_000;
const MAX_RETRY_AFTER_MS = 30_000;

type Answer = { status: number; ok: boolean; headers: Headers; body: Uint8Array };

/** The wait that a 429 or 503 answer asks for, from a proxy for example. The HTTP-date form is ignored. */
function retryAfter(h: Headers) {
  const v = h.get("Retry-After")?.trim() ?? "";
  return /^\d+$/.test(v) ? Math.min(Number(v) * 1000, MAX_RETRY_AFTER_MS) : null;
}

/** Fails with `TooLarge` once the body has more than `maxLength` bytes, whatever its `Content-Length` says. */
async function send(url: string, init: RequestInit, name: string, maxLength: number): Promise<Answer> {
  const control = new AbortController();
  let timer: ReturnType<typeof setTimeout>;
  let length = 0;
  const receive = (bytes: number) => {
    length += bytes;
    if (length <= maxLength) return;
    control.abort();
    throw storageError("TooLarge", name);
  };
  const alive = () => {
    clearTimeout(timer);
    timer = setTimeout(() => control.abort(), MAX_SILENCE_MS);
  };
  alive();
  try {
    const res = await fetch(url, { ...init, cache: "no-store", signal: control.signal });
    alive();
    const progress = new TransformStream<Uint8Array<ArrayBuffer>, Uint8Array<ArrayBuffer>>({
      transform(chunk, out) {
        alive();
        receive(chunk.byteLength);
        out.enqueue(chunk);
      },
    });
    const body = res.body ? new Uint8Array(await new Response(res.body.pipeThrough(progress)).arrayBuffer()) : new Uint8Array();
    return { status: res.status, ok: res.ok, headers: res.headers, body };
  } catch (e) {
    if (length > maxLength) throw storageError("TooLarge", name);
    throw storageError("Unavailable", control.signal.aborted ? `${name}: the server doesn't answer` : `${name}: ${e}`);
  } finally {
    clearTimeout(timer!);
  }
}

/** A vault of the server that this page comes from (spec 11 §3). */
export class HttpBackend {
  private url: string;

  constructor(vaultId: string) {
    this.url = `/api/v1/vaults/${vaultId}/objects`;
  }

  /** Sends a request, again after a network failure, a server error or throttling, and returns the last answer. */
  private async request(url: string, init: RequestInit, name: string, maxLength = Infinity): Promise<Answer> {
    for (let attempt = 1; ; attempt++) {
      let wait = FIRST_WAIT_MS * 2 ** (attempt - 1);
      try {
        const r = await send(url, init, name, maxLength);
        if ((r.status !== 429 && r.status < 500) || attempt >= ATTEMPTS) return r;
        wait = retryAfter(r.headers) ?? wait;
      } catch (e) {
        if (attempt >= ATTEMPTS || (e as { code?: string }).code === "TooLarge") throw e;
      }
      await new Promise((r) => setTimeout(r, wait));
    }
  }

  async get(name: string, maxLength: number) {
    const res = await this.request(`${this.url}/${name}`, {}, name, maxLength);
    if (!res.ok) throw statusError(res.status, name);
    return res.body;
  }

  async getRange(name: string, offset: number, len: number) {
    if (len === 0) return new Uint8Array();
    const res = await this.request(`${this.url}/${name}`, { headers: { Range: `bytes=${offset}-${offset + len - 1}` } }, name);
    if (!res.ok) throw statusError(res.status, name);
    return res.status === 206 ? res.body : res.body.subarray(offset, offset + len);
  }

  async head(name: string) {
    const res = await this.request(`${this.url}/${name}`, { method: "HEAD" }, name);
    if (res.status === 404) return null;
    if (!res.ok) throw statusError(res.status, name);
    return Number(res.headers.get("Content-Length") ?? 0);
  }

  async list(prefix: string) {
    const out: { name: string; size: number }[] = [];
    let cursor: string | null = null;
    do {
      const q = new URLSearchParams({ prefix, limit: "5000" });
      if (cursor) q.set("cursor", cursor);
      const res = await this.request(`${this.url}?${q}`, {}, prefix);
      if (!res.ok) throw statusError(res.status, prefix);
      const page = JSON.parse(new TextDecoder().decode(res.body));
      out.push(...page.items);
      cursor = page.next_cursor;
    } while (cursor);
    return out;
  }
}

/**
 * What this browser remembers of the vaults, in IndexedDB (spec 02 §5): enough to notice a storage that went back in time.
 * Neither keys nor names.
 */
export class IdbLocalStore {
  private db: Promise<IDBDatabase>;

  constructor(name = "sealdrive-local") {
    this.db = new Promise((resolve, reject) => {
      const r = indexedDB.open(name, 1);
      r.onupgradeneeded = () => r.result.createObjectStore("kv");
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
  }

  private async tx<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
    const db = await this.db;
    return new Promise((resolve, reject) => {
      const t = db.transaction("kv", mode);
      const r = f(t.objectStore("kv"));
      t.oncomplete = () => resolve(r.result);
      t.onerror = () => reject(t.error);
      // Quota errors and storage eviction abort the transaction without an error event.
      t.onabort = () => reject(t.error ?? new DOMException("IndexedDB transaction aborted", "AbortError"));
    });
  }

  async get(key: string) {
    const v = await this.tx("readonly", (s) => s.get(key));
    return v ? new Uint8Array(v as ArrayBuffer) : null;
  }

  async put(key: string, value: Uint8Array) {
    await this.tx("readwrite", (s) => s.put(value.slice().buffer, key));
  }

  async delete(key: string) {
    await this.tx("readwrite", (s) => s.delete(key));
  }

  async list(prefix: string) {
    return (await this.tx("readonly", (s) => s.getAllKeys(IDBKeyRange.bound(prefix, `${prefix}\uffff`)))) as string[];
  }
}
