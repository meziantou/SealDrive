import { expect, test } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MemorySink, ZipLimitError, ZipSink, ZipWriter, dosDateTime, zipSize } from "../src/worker/zip";

const bytes = (s: string) => new TextEncoder().encode(s);

/** Builds a ZIP in memory and returns its bytes. */
async function build(add: (zip: ZipWriter) => Promise<void>, sink: ZipSink & { bytes?(): Uint8Array } = new MemorySink()) {
  const zip = new ZipWriter(sink);
  await add(zip);
  await zip.finish();
  return sink instanceof MemorySink ? new Uint8Array(await sink.finish().arrayBuffer()) : sink.bytes!();
}

/** Like a file: bytes can be overwritten and dropped. */
class SeekableSink implements ZipSink {
  private data = new Uint8Array(0);
  async write(b: Uint8Array) {
    const d = new Uint8Array(this.data.length + b.length);
    d.set(this.data);
    d.set(b, this.data.length);
    this.data = d;
  }
  seekable = {
    patch: async (at: number, b: Uint8Array) => this.data.set(b, at),
    truncate: async (size: number) => {
      this.data = this.data.slice(0, size);
    },
  };
  bytes() {
    return this.data;
  }
}

function unzipTest(data: Uint8Array) {
  const dir = mkdtempSync(join(tmpdir(), "sd-zip-"));
  writeFileSync(join(dir, "p.zip"), data);
  execFileSync("unzip", ["-tq", "p.zip"], { cwd: dir });
  return dir;
}

test("a ZIP with more than 65,535 items keeps them all", async () => {
  const count = 70_000;
  const entries = [{ path: "photos/", size: 0 }];
  const data = await build(async (zip) => {
    await zip.addFolder("photos");
    for (let i = 1; i < count; i++) {
      const content = bytes(`content ${i}`);
      entries.push({ path: `photos/${i}.txt`, size: content.length });
      await zip.addFile(`photos/${i}.txt`, async (push) => push(content));
    }
  });
  expect(data.length).toBe(zipSize(entries));
  const dir = mkdtempSync(join(tmpdir(), "sd-zip-"));
  writeFileSync(join(dir, "p.zip"), data);
  // unzip lists what it finds, but others go by the number of entries.
  expect(execFileSync("unzip", ["-Zh", "p.zip"], { cwd: dir }).toString()).toContain(`number of entries: ${count}`);
  const list = execFileSync("unzip", ["-Z1", "p.zip"], { cwd: dir, maxBuffer: 64 << 20 }).toString().trim().split("\n");
  expect(list.length).toBe(count);
  expect(execFileSync("unzip", ["-p", "p.zip", "photos/69999.txt"], { cwd: dir }).toString()).toBe("content 69999");
  // Another reader, stricter about the ZIP64 records.
  const n = execFileSync("python3", ["-I", "-c", "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1]); print(len(z.namelist()), z.read('photos/65600.txt').decode())", join(dir, "p.zip")]);
  expect(n.toString().trim()).toBe(`${count} content 65600`);
});

test("a ZIP that would be too large is refused, folders and index included", async () => {
  const large = new ZipWriter(new MemorySink(), 10_000);
  await large.addFile("a", async (push) => push(new Uint8Array(9_000)));
  await expect(large.addFile("b", async (push) => push(new Uint8Array(2_000)))).rejects.toThrow(ZipLimitError);
  const folders = new ZipWriter(new MemorySink(), 10_000);
  await expect(async () => {
    for (let i = 0; i < 1_000; i++) await folders.addFolder(`folder ${i}`);
  }).rejects.toThrow(ZipLimitError);
  const index = new ZipWriter(new MemorySink(), 10_000);
  for (let i = 0; i < 100; i++) await index.addFolder(`folder with a long name ${i}`);
  await expect(index.finish()).rejects.toThrow(ZipLimitError);
});

for (const [kind, sink] of [["in memory", () => new MemorySink()], ["streamed", () => new SeekableSink()]] as const) {
  test(`a file that fails half way leaves the rest of the ZIP intact (${kind})`, async () => {
    const data = await build(async (zip) => {
      await zip.addFile("first", async (push) => push(bytes("1")));
      const damaged = zip.addFile("damaged", async (push) => {
        await push(bytes("half"));
        throw new Error("damaged");
      });
      await expect(damaged).rejects.toThrow("damaged");
      await zip.addFile("last", async (push) => push(bytes("2")));
    }, sink());
    const dir = unzipTest(data);
    expect(execFileSync("unzip", ["-Z1", "p.zip"], { cwd: dir }).toString()).toBe("first\nlast\n");
  });

  test(`entries have their sizes and CRC in the local header and a valid date (${kind})`, async () => {
    const mtime = new Date(2024, 4, 17, 13, 45, 30).getTime();
    const data = await build(async (zip) => {
      await zip.addFolder("docs", mtime);
      await zip.addFile("docs/a.txt", async (push) => {
        await push(bytes("hello "));
        await push(bytes("world"));
      }, mtime);
    }, sink());
    const v = new DataView(data.buffer, data.byteOffset, data.byteLength);
    const file = 30 + "docs/".length;
    expect(v.getUint32(file, true)).toBe(0x04034b50);
    expect(v.getUint16(file + 6, true) & 0x08).toBe(0); // no data descriptor
    expect(v.getUint32(file + 18, true)).toBe(11);
    expect(v.getUint32(file + 22, true)).toBe(11);
    expect(v.getUint32(file + 14, true)).not.toBe(0);
    const dir = unzipTest(data);
    // A stricter reader, which compares the local header with the index, and reads the dates.
    const out = execFileSync("python3", ["-I", "-c", "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1]); print(z.read('docs/a.txt').decode(), z.getinfo('docs/a.txt').date_time, z.getinfo('docs/').date_time)", join(dir, "p.zip")]);
    expect(out.toString().trim()).toBe("hello world (2024, 5, 17, 13, 45, 30) (2024, 5, 17, 13, 45, 30)");
  });
}

test("DOS dates are clamped to the years they can represent", () => {
  expect(dosDateTime(new Date(1970, 0, 1).getTime())).toEqual({ date: (1 << 5) | 1, time: 0 });
  expect(dosDateTime(new Date(2200, 0, 1).getTime())).toEqual({ date: (127 << 9) | (12 << 5) | 31, time: (23 << 11) | (59 << 5) | 29 });
  expect(dosDateTime(new Date(1980, 0, 1, 0, 0, 3).getTime())).toEqual({ date: (1 << 5) | 1, time: 1 });
});
