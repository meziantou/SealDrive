// Minimal ZIP writer (stored entries, UTF-8 names) for folder downloads. The CRC and sizes of every entry are in its
// local header (no data descriptors), which streaming unzip programs need for stored entries.

const table = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(data: Uint8Array, crc = 0): number {
  let c = crc ^ 0xffffffff;
  for (let i = 0; i < data.length; i++) c = table[(c ^ data[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

/** MS-DOS date and time (local time, 2-second precision), clamped to the years they can represent (1980 to 2107). */
export function dosDateTime(ms: number | null | undefined): { date: number; time: number } {
  const d = new Date(typeof ms === "number" && Number.isFinite(ms) ? ms : Date.now());
  if (Number.isNaN(d.getTime()) || d.getFullYear() < 1980) return { date: (1 << 5) | 1, time: 0 };
  if (d.getFullYear() > 2107) return { date: (127 << 9) | (12 << 5) | 31, time: (23 << 11) | (59 << 5) | 29 };
  return {
    date: ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate(),
    time: (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1),
  };
}

type Entry = { name: Uint8Array; crc: number; size: number; offset: number; dir: boolean; date: number; time: number };

/** The largest size or position that fits in the 32-bit fields. */
export const ZIP_MAX = 0xfffffffe;

const LOCAL = 30;
const CENTRAL = 46;
const END = 22;
const END64 = 56 + 20;

/** Problems with the ZIP itself, rather than with one of its files: the ZIP can't be completed. */
export class ZipError extends Error {}

export class ZipLimitError extends ZipError {
  constructor(message = "This folder is too large for a ZIP file (4 GiB). Download its files or subfolders separately.") {
    super(message);
  }
}

/** The exact size of a ZIP of these entries (paths of folders end with "/"). */
export function zipSize(entries: Iterable<{ path: string; size: number }>): number {
  const encoder = new TextEncoder();
  let total = END;
  let count = 0;
  for (const e of entries) {
    total += LOCAL + CENTRAL + 2 * encoder.encode(e.path).length + e.size;
    count++;
  }
  return count >= 0xffff ? total + END64 : total;
}

export interface ZipSink {
  write(b: Uint8Array): Promise<void>;
  /**
   * Overwrites bytes already written, and drops everything after a size. A sink without them gets each file once it is
   * complete, so that its header can come first: the file is then held in memory meanwhile.
   */
  seekable?: { patch(at: number, b: Uint8Array): Promise<void>; truncate(size: number): Promise<void> };
}

/** Builds the ZIP in memory. Parts are moved into a `Blob` as they come, which the browser may keep on disk. */
export class MemorySink implements ZipSink {
  private blob = new Blob([]);
  private parts: Uint8Array[] = [];
  private buffered = 0;

  async write(b: Uint8Array) {
    this.parts.push(b);
    this.buffered += b.length;
    if (this.buffered >= 64 << 20) this.flush();
  }

  private flush() {
    this.blob = new Blob([this.blob, ...(this.parts as unknown as BlobPart[])]);
    this.parts = [];
    this.buffered = 0;
  }

  finish(): Blob {
    this.flush();
    return new Blob([this.blob], { type: "application/zip" });
  }
}

/** Writes the ZIP straight to a file chosen by the user. */
export class FileSink implements ZipSink {
  private position = 0;

  constructor(private out: FileSystemWritableFileStream) {}

  async write(b: Uint8Array) {
    await this.out.write(b as Uint8Array<ArrayBuffer>);
    this.position += b.length;
  }

  seekable = {
    patch: async (at: number, b: Uint8Array) => {
      await this.out.write({ type: "write", position: at, data: b as Uint8Array<ArrayBuffer> });
      await this.out.seek(this.position);
    },
    truncate: async (size: number) => {
      // Also moves the position back to `size`.
      await this.out.truncate(size);
      this.position = size;
    },
  };
}

const messageOf = (e: unknown) => (e as { message?: string })?.message ?? String(e);

export class ZipWriter {
  private entries: Entry[] = [];
  private offset = 0;

  /** `max` is the largest size allowed, at most `ZIP_MAX`. */
  constructor(
    private sink: ZipSink = new MemorySink(),
    private max = ZIP_MAX,
    private limitMessage?: string,
  ) {}

  private check(size: number) {
    if (size > this.max) throw new ZipLimitError(this.limitMessage);
  }

  private async put(b: Uint8Array) {
    try {
      await this.sink.write(b);
    } catch (e) {
      throw new ZipError(`The ZIP file could not be written: ${messageOf(e)}`);
    }
    this.offset += b.length;
  }

  private static sizes(crc: number, size: number) {
    const d = new DataView(new ArrayBuffer(12));
    d.setUint32(0, crc, true);
    d.setUint32(4, size, true);
    d.setUint32(8, size, true);
    return new Uint8Array(d.buffer);
  }

  private static header(name: Uint8Array, date: number, time: number, crc: number, size: number) {
    const h = new Uint8Array(LOCAL + name.length);
    const v = new DataView(h.buffer);
    v.setUint32(0, 0x04034b50, true);
    v.setUint16(4, 20, true);
    v.setUint16(6, 0x0800, true); // UTF-8 names
    v.setUint16(10, time, true);
    v.setUint16(12, date, true);
    h.set(ZipWriter.sizes(crc, size), 14);
    v.setUint16(26, name.length, true);
    h.set(name, LOCAL);
    return h;
  }

  async addFolder(path: string, mtime?: number | null) {
    const name = new TextEncoder().encode(path.endsWith("/") ? path : `${path}/`);
    const { date, time } = dosDateTime(mtime);
    const offset = this.offset;
    this.check(offset + LOCAL + name.length);
    await this.put(ZipWriter.header(name, date, time, 0, 0));
    this.entries.push({ name, crc: 0, size: 0, offset, dir: true, date, time });
  }

  /**
   * Adds a file from chunks produced by `read`. If reading fails, the ZIP is as it was before. A `ZipError` means the ZIP
   * can't be completed.
   */
  async addFile(path: string, read: (push: (chunk: Uint8Array) => void | Promise<void>) => Promise<void>, mtime?: number | null) {
    const name = new TextEncoder().encode(path);
    const { date, time } = dosDateTime(mtime);
    const offset = this.offset;
    const data = offset + LOCAL + name.length;
    this.check(data);
    let crc = 0;
    let size = 0;
    const seekable = this.sink.seekable;
    if (seekable) {
      await this.put(ZipWriter.header(name, date, time, 0, 0));
      try {
        await read(async (chunk) => {
          this.check(data + size + chunk.length);
          crc = crc32(chunk, crc);
          size += chunk.length;
          await this.put(chunk);
        });
        await seekable.patch(offset + 14, ZipWriter.sizes(crc, size));
      } catch (e) {
        try {
          await seekable.truncate(offset);
        } catch (truncateError) {
          throw new ZipError(`The ZIP file could not be written: ${messageOf(truncateError)}`);
        }
        this.offset = offset;
        throw e;
      }
    } else {
      const chunks: Uint8Array[] = [];
      await read((chunk) => {
        this.check(data + size + chunk.length);
        crc = crc32(chunk, crc);
        size += chunk.length;
        chunks.push(chunk);
      });
      await this.put(ZipWriter.header(name, date, time, crc, size));
      for (const c of chunks) await this.put(c);
    }
    this.entries.push({ name, crc, size, offset, dir: false, date, time });
  }

  /** Writes the index. The ZIP is then complete. */
  async finish() {
    const start = this.offset;
    const count = this.entries.length;
    let size = 0;
    for (const e of this.entries) size += CENTRAL + e.name.length;
    this.check(start + size + (count >= 0xffff ? END64 : 0) + END);
    for (const e of this.entries) {
      const c = new Uint8Array(CENTRAL + e.name.length);
      const v = new DataView(c.buffer);
      v.setUint32(0, 0x02014b50, true);
      v.setUint16(4, 20, true);
      v.setUint16(6, 20, true);
      v.setUint16(8, 0x0800, true);
      v.setUint16(12, e.time, true);
      v.setUint16(14, e.date, true);
      v.setUint32(16, e.crc, true);
      v.setUint32(20, e.size, true);
      v.setUint32(24, e.size, true);
      v.setUint16(28, e.name.length, true);
      v.setUint32(38, e.dir ? 0x10 : 0, true);
      v.setUint32(42, e.offset, true);
      c.set(e.name, CENTRAL);
      await this.put(c);
    }
    if (count >= 0xffff) {
      // The number of entries doesn't fit in the 16 bits of the usual end record: ZIP64 end record and its locator.
      const at = this.offset;
      const e64 = new DataView(new ArrayBuffer(56));
      e64.setUint32(0, 0x06064b50, true);
      e64.setBigUint64(4, 44n, true); // size of the rest of this record
      e64.setUint16(12, 45, true);
      e64.setUint16(14, 45, true);
      e64.setBigUint64(24, BigInt(count), true);
      e64.setBigUint64(32, BigInt(count), true);
      e64.setBigUint64(40, BigInt(size), true);
      e64.setBigUint64(48, BigInt(start), true);
      await this.put(new Uint8Array(e64.buffer));
      const locator = new DataView(new ArrayBuffer(20));
      locator.setUint32(0, 0x07064b50, true);
      locator.setBigUint64(8, BigInt(at), true);
      locator.setUint32(16, 1, true);
      await this.put(new Uint8Array(locator.buffer));
    }
    const end = new DataView(new ArrayBuffer(END));
    end.setUint32(0, 0x06054b50, true);
    end.setUint16(8, Math.min(count, 0xffff), true);
    end.setUint16(10, Math.min(count, 0xffff), true);
    end.setUint32(12, size, true);
    end.setUint32(16, start, true);
    await this.put(new Uint8Array(end.buffer));
  }
}
