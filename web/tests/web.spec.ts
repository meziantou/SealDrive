import { test } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, sign } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  PASSWORD, ROOT, Vault, appUrl, device, downloadBytes, env, expect, open, random, refresh, row, run, savedFile, select, sha256, unlock, withSavePicker, withoutSavePicker,
} from "./helpers";

const PIXEL = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==", "base64");

const filesOf = (dir: string) =>
  readdirSync(dir, { recursive: true, withFileTypes: true }).filter((e) => e.isFile()).map((e) => join(e.parentPath, e.name)).sort();
/** Every file of a vault, with its content and the date of its last change. */
const snapshot = (dir: string) => filesOf(dir).map((f) => `${f} ${sha256(readFileSync(f))} ${statSync(f).mtimeMs}`);

test("on a phone: browse, search, preview, download, and nothing changes on the server", async ({ browser }) => {
  const photo = random(300_000);
  const vault = await Vault.create("Phone", {
    "Trips/2025/Rome/ticket.txt": "Gate 12",
    "Trips/2025/a long name that does not fit on the narrow screen of a phone, not even on two lines.bin": photo,
    "Trips/dot.png": PIXEL,
    "page.html": "<script>document.title = 'hacked'</script>",
  });
  const before = snapshot(vault.folder);
  const { page, context } = await device(browser, { viewport: { width: 360, height: 740 }, isMobile: true, hasTouch: true });
  const requests: string[] = [];
  page.on("request", (r) => requests.push(r.method()));
  page.on("dialog", (d) => d.accept());
  await withoutSavePicker(page);
  await unlock(page, vault);
  await expect(page.getByTestId("vault-name")).toHaveText(vault.name);

  // Nothing is wider than the screen, nor too small for a finger.
  const fits = async () => {
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
    const small = await page.evaluate(() =>
      Array.from(document.querySelectorAll<HTMLElement>("button, input, select, summary")).filter((e) => e.checkVisibility() && e.getBoundingClientRect().height < 44).map((e) => e.outerHTML),
    );
    expect(small).toEqual([]);
  };
  await fits();

  await open(page, "Trips");
  await open(page, "dot.png");
  await expect(page.getByRole("img", { name: "dot.png" })).toBeVisible();
  await fits();
  await page.getByRole("button", { name: "Close" }).click();
  await open(page, "2025");
  await fits();
  const [long] = (await page.getByRole("list", { name: "Files" }).locator("li[data-name^='a long name']").getAttribute("data-name"))!.split("\n");
  await open(page, long);
  // The dialog of a file that can't be shown still downloads it.
  const file = await downloadBytes(page, () => page.getByRole("dialog").getByRole("button", { name: "Download" }).click());
  expect(file.name).toBe(long);
  expect(sha256(file.bytes)).toBe(sha256(photo));
  await fits();

  // The back button closes the file and goes to the previous folder. It neither leaves the page nor locks the vault.
  await page.goBack();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(row(page, "dot.png")).toBeVisible();
  await page.goBack();
  await expect(row(page, "Trips")).toBeVisible();
  await page.goForward();
  await expect(row(page, "dot.png")).toBeVisible();
  // The names of the folders are not in the history, which the browser writes to its disk.
  expect(await page.evaluate(() => JSON.stringify(history.state))).toMatch(/^\d+$/);
  await page.getByRole("button", { name: "Files" }).click();

  await page.getByLabel("Search").fill("ticket");
  await page.getByRole("list", { name: "Results" }).getByRole("button", { name: "/Trips/2025/Rome/ticket.txt" }).click();
  await expect(page.getByTestId("preview-text")).toHaveText("Gate 12");
  const ticket = await downloadBytes(page, () => page.getByRole("button", { name: "Download" }).click());
  expect(ticket.bytes.toString()).toBe("Gate 12");
  await page.getByRole("button", { name: "Close" }).click();
  await page.getByLabel("Search").fill("Rome");
  await page.getByRole("list", { name: "Results" }).getByRole("button", { name: "/Trips/2025/Rome", exact: false }).first().click();
  await expect(page.getByRole("navigation", { name: "Breadcrumbs" })).toHaveText("Files/Trips/2025/Rome");
  await page.getByLabel("Search").fill("nothing has this name");
  await expect(page.getByText("No match")).toBeVisible();
  await page.getByLabel("Search").fill("");

  // Active content is only shown as text.
  await page.getByRole("button", { name: "Files" }).click();
  await open(page, "page.html");
  await expect(page.getByTestId("preview-text")).toContainText("<script>");
  expect(await page.title()).toBe("SealDrive");
  await page.getByRole("button", { name: "Close" }).click();

  await page.getByRole("button", { name: "Lock" }).click();
  await expect(page.getByRole("heading", { name: "SealDrive" })).toBeVisible();
  await fits();
  expect(new Set(requests)).toEqual(new Set(["GET"]));
  expect(snapshot(vault.folder)).toEqual(before);
  await context.close();
});

test("unlock: wrong password, recovery key, lock erases keys, nothing readable is sent", async ({ browser }) => {
  const secret = "secret-content-marker";
  const vault = await Vault.create("Keys", { "secret-name-marker.txt": secret });
  const { page, context } = await device(browser);
  const received: Promise<string>[] = [];
  page.on("response", (r) => {
    if (r.url().includes("/api/")) received.push(r.body().then((b) => b.toString("latin1"), () => ""));
  });
  await unlock(page, vault, "not the password");
  await expect(page.getByRole("alert")).toContainText("wrong password");
  await page.getByRole("button", { name: "Use the recovery key" }).click();
  await page.getByLabel("Recovery key (24 words)").fill(vault.recoveryKey);
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await open(page, "secret-name-marker.txt");
  await expect(page.getByTestId("preview-text")).toHaveText(secret);
  expect(page.workers()).toHaveLength(1);
  await page.getByRole("button", { name: "Close" }).click();
  await page.getByRole("button", { name: "Lock" }).click();
  // The keys were in its memory.
  await expect.poll(() => page.workers().length).toBe(0);
  const bodies = await Promise.all(received);
  expect(bodies.length).toBeGreaterThan(5);
  for (const b of bodies) expect(b).not.toMatch(/secret-(name|content)-marker/);
  // Nor kept in the browser.
  const kept = await page.evaluate(async () => JSON.stringify([{ ...localStorage }, { ...sessionStorage }, await indexedDB.databases()]));
  expect(kept).not.toContain(PASSWORD);
  await page.reload();
  await select(page, vault);
  await expect(page.getByLabel("Password")).toHaveValue("");
  await context.close();
});

test("changes made on a computer appear, and versions can be downloaded", async ({ browser }) => {
  const vault = await Vault.create("Sync", { "note.txt": "first" });
  const { page, context } = await device(browser);
  await withoutSavePicker(page);
  await unlock(page, vault);
  await expect(row(page, "note.txt")).toBeVisible();
  await vault.put({ "note.txt": "second" }, ["--on-conflict", "new-version"]);
  await vault.run(["mkdir", "/Later/Deeper"]);
  // Without pressing anything.
  await expect(row(page, "Later")).toBeVisible({ timeout: 25_000 });
  await open(page, "note.txt");
  await expect(page.getByTestId("preview-text")).toHaveText("second");
  await page.getByText("2 versions").click();
  const old = page.getByRole("listitem").filter({ hasNotText: "current" }).getByRole("button", { name: "Download" });
  expect((await downloadBytes(page, () => old.last().click())).bytes.toString()).toBe("first");
  await page.getByRole("button", { name: "Close" }).click();

  // The open folder is deleted: back to the first one.
  await open(page, "Later");
  await expect(row(page, "Deeper")).toBeVisible();
  await vault.run(["rm", "/Later"]);
  await refresh(page);
  await expect(row(page, "note.txt")).toBeVisible();
  await expect(row(page, "Later")).toHaveCount(0);
  await context.close();
});

test("a large file streams to the chosen handle and a failed read preserves the previous file", async ({ browser }) => {
  const data = random((16 << 20) + 123);
  const vault = await Vault.create("Stream", { "large.bin": data });
  const { page, context } = await device(browser);
  await unlock(page, vault);
  await withSavePicker(page, "keep me");
  await open(page, "large.bin");
  await page.route("**/objects/packs/**", (route) => {
    const offset = Number(route.request().headers().range?.match(/^bytes=(\d+)/)?.[1]);
    return offset > (5 << 20) ? route.fulfill({ status: 503 }) : route.continue();
  });
  const download = page.getByRole("dialog").getByRole("button", { name: "Download" });
  await download.click();
  await expect(page.getByRole("alert")).toBeVisible({ timeout: 30_000 });
  await page.unroute("**/objects/packs/**");
  expect((await savedFile(page)).toString()).toBe("keep me");

  // Locking, or leaving the page, asks first while a file is being saved.
  let release = () => {};
  const held = new Promise<void>((r) => (release = r));
  await page.route("**/objects/packs/**", async (route) => {
    await held;
    await route.continue();
  });
  await download.click();
  await expect(page.getByRole("button", { name: "Downloading… 0%" })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Lock" }).click();
  await expect(page.getByRole("dialog", { name: "Lock while a file is being saved?" })).toBeVisible();
  await page.getByRole("button", { name: "Wait" }).click();
  release();
  await expect(page.getByRole("status")).toHaveText("Saved large.bin");
  expect(sha256(await savedFile(page))).toBe(sha256(data));
  await context.close();
});

test("a folder is downloaded as a valid ZIP", async ({ browser }) => {
  const contents: Record<string, Buffer> = { "Photos/a.bin": random(100_000), "Photos/2025/Summer/b.bin": random(10), "Photos/été.txt": Buffer.from("é") };
  const vault = await Vault.create("Zip", contents);
  // Legal in a vault, but a folder separator for some unzip programs.
  const long = "x".repeat(254);
  await vault.run(["mkdir", "/Photos/..\\outside"]);
  await vault.run(["mkdir", `/Photos/${long}\\`]);
  await vault.run(["mkdir", `/Photos/${long}_`]);
  const { page, context } = await device(browser);
  await unlock(page, vault);
  await withSavePicker(page);
  await open(page, "Photos");
  await page.getByRole("button", { name: "Download as ZIP" }).click();
  await expect(page.getByRole("status")).toHaveText("Saved Photos.zip");
  const out = mkdtempSync(join(tmpdir(), "sd-unzip-"));
  writeFileSync(join(out, "p.zip"), await savedFile(page));
  execFileSync("unzip", ["-tq", "p.zip"], { cwd: out });
  // Not with the unzip program of macOS, which can't write names with accents.
  execFileSync("python3", ["-I", "-c", "import zipfile; zipfile.ZipFile('p.zip').extractall('x')"], { cwd: out });
  const entries = execFileSync("unzip", ["-Z1", "p.zip"], { cwd: out }).toString();
  expect(entries).toContain(".._outside/");
  expect(entries).not.toContain("\\");
  expect(entries).toContain(`${long}_/`);
  expect(entries).toContain(`${"x".repeat(251)} (1)/`);
  for (const [p, c] of Object.entries(contents)) expect(sha256(readFileSync(join(out, "x", p.replace(/^Photos\//, ""))))).toBe(sha256(c));
  await context.close();
});

test("a damaged file is reported, and left out of the ZIP of its folder", async ({ browser }) => {
  const vault = await Vault.create("Damaged", { "Docs/1": "1".repeat(1000) });
  const packs = join(vault.folder, "packs");
  const before = filesOf(packs);
  await vault.run(["put", writeTemporary("2", "2".repeat(1000)), "/Docs"]);
  const damaged = filesOf(packs).filter((p) => !before.includes(p));
  await vault.run(["put", writeTemporary("3.txt", "3".repeat(1000)), "/Docs"]);
  expect(damaged.length).toBeGreaterThan(0);
  for (const p of damaged) writeFileSync(p, Buffer.alloc(readFileSync(p).length));
  const { page, context } = await device(browser);
  await withoutSavePicker(page);
  await unlock(page, vault);
  await open(page, "Docs");
  const zip = await downloadBytes(page, () => page.getByRole("button", { name: "Download as ZIP" }).click());
  await expect(page.getByRole("dialog")).toContainText("1 file(s) are missing from Docs.zip");
  await expect(page.getByTestId("failures")).toContainText("2:");
  await page.getByRole("button", { name: "Close" }).click();
  const out = mkdtempSync(join(tmpdir(), "sd-unzip-"));
  writeFileSync(join(out, "p.zip"), zip.bytes);
  execFileSync("unzip", ["-tq", "p.zip"], { cwd: out });
  expect(execFileSync("unzip", ["-Z1", "p.zip"], { cwd: out }).toString()).toBe("1\n3.txt\n");

  await open(page, "2");
  await page.getByRole("dialog").getByRole("button", { name: "Download" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await page.getByRole("button", { name: "Close" }).click();
  await open(page, "3.txt");
  await expect(page.getByTestId("preview-text")).toContainText("333");
  await context.close();
});

function writeTemporary(name: string, content: string) {
  const path = join(mkdtempSync(join(tmpdir(), "sd-file-")), name);
  writeFileSync(path, content);
  return path;
}

test("passkey with the PRF extension unlocks the vault", async ({ browser }) => {
  const vault = await Vault.create("Passkey", { "pk.txt": "passkey" });
  const { context, page } = await device(browser);
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true },
  });
  const salt = random(32);
  const [credential, prf] = await page.evaluate(async (salt) => {
    const hex = (b: ArrayBuffer) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
    const prf = { eval: { first: new Uint8Array(salt) } };
    const created = (await navigator.credentials.create({
      publicKey: {
        rp: { id: location.hostname, name: "Test" },
        user: { id: new Uint8Array(16), name: "test", displayName: "test" },
        challenge: new Uint8Array(32),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { userVerification: "required" },
        extensions: { prf } as AuthenticationExtensionsClientInputs,
      },
    })) as PublicKeyCredential;
    const got = (await navigator.credentials.get({
      publicKey: { challenge: new Uint8Array(32), allowCredentials: [{ type: "public-key", id: created.rawId }], userVerification: "required", extensions: { prf } as AuthenticationExtensionsClientInputs },
    })) as PublicKeyCredential;
    const result = got.getClientExtensionResults() as { prf: { results: { first: ArrayBuffer } } };
    return [hex(created.rawId), hex(result.prf.results.first)];
  }, Array.from(salt));
  await run(join(ROOT, "target", "release", "examples", "add_passkey"), [vault.folder, PASSWORD, "localhost", credential, salt.toString("hex"), prf]);
  await select(page, vault);
  await page.getByRole("button", { name: "Unlock with a passkey" }).click();
  await expect(row(page, "pk.txt")).toBeVisible();
  await context.close();
});

test("an idle vault locks itself, but not during a download", async ({ browser }) => {
  const vault = await Vault.create("Idle", { "a.bin": random(200_000) });
  const { context, page } = await device(browser);
  await page.clock.install();
  await page.reload();
  await withoutSavePicker(page);
  await unlock(page, vault);
  await expect(row(page, "a.bin")).toBeVisible();

  // Any activity starts the 15 minutes again.
  await page.clock.fastForward("14:00");
  await page.mouse.move(20, 20);
  await page.clock.fastForward("14:00");
  await expect(row(page, "a.bin")).toBeVisible();

  // A download that takes hours is not interrupted.
  let release = () => {};
  const held = new Promise<void>((r) => (release = r));
  await context.route(/\/objects\/packs\//, async (route) => {
    await held;
    await route.continue();
  });
  await open(page, "a.bin");
  const download = page.waitForEvent("download");
  await page.getByRole("dialog").getByRole("button", { name: "Download" }).click();
  await expect(page.getByRole("button", { name: "Downloading… 0%" })).toBeVisible();
  for (let i = 0; i < 4; i++) await page.clock.fastForward("30:00");
  await expect(page.getByTestId("vault-name")).toBeVisible();
  release();
  await download;
  await context.unrouteAll();

  // Then nothing happens for 15 minutes.
  await page.clock.fastForward("16:00");
  await expect(page.getByRole("status").filter({ hasText: "locked after 15 minutes without activity" })).toBeVisible();
  await expect(page.getByTestId("vault-name")).toBeHidden();

  // The delay is a setting of the browser.
  await page.getByLabel("Lock an open vault after").selectOption("never");
  await page.reload();
  await unlock(page, vault);
  await expect(row(page, "a.bin")).toBeVisible();
  await page.clock.fastForward("10:00:00");
  await expect(page.getByTestId("vault-name")).toBeVisible();
  await context.close();
});

test("a key changed on another device is announced", async ({ browser }) => {
  const vault = await Vault.create("Rotated", { "before.txt": "before" });
  const { page, context } = await device(browser);
  await unlock(page, vault);
  await expect(row(page, "before.txt")).toBeVisible();
  await vault.run(["rotate-key"], { SEALDRIVE_NEW_PASSWORD: "another battery staple horse" });
  await refresh(page);
  await expect(page.getByTestId("needs-reunlock")).toBeVisible();
  await page.getByRole("button", { name: "Lock" }).click();
  await unlock(page, vault, "another battery staple horse");
  await expect(row(page, "before.txt")).toBeVisible();
  await expect(page.getByTestId("needs-reunlock")).toHaveCount(0);
  await context.close();
});

test("one damaged object is no sign of a changed key, and one damaged key file doesn't refuse the password", async ({ browser }) => {
  const vault = await Vault.create("Damaged", { "before.txt": "before" });
  // A log with a key number that no unlock method has.
  const logs = join(vault.folder, "logs");
  const log = readFileSync(join(logs, readdirSync(logs)[0]));
  log.writeUInt32LE(77, 8);
  writeFileSync(join(logs, "f".repeat(32)), log);
  // A copy of the password's file with a damaged content.
  const keys = join(vault.folder, "keys");
  for (const [i, name] of readdirSync(keys).entries()) {
    const key = readFileSync(join(keys, name));
    key[key.length - 1] ^= 1;
    writeFileSync(join(keys, `${"0".repeat(31)}${i}.key`), key);
  }
  // One that is longer than any key file: its download stops, and the others are used.
  const large = join(keys, `${"e".repeat(32)}.key`);
  writeFileSync(large, "");
  truncateSync(large, 3 * 2 ** 30);
  const { page, context } = await device(browser);
  await unlock(page, vault);
  await expect(page.getByTestId("incomplete")).toBeVisible();
  await expect(page.getByTestId("needs-reunlock")).toHaveCount(0);
  await open(page, "before.txt");
  await expect(page.getByTestId("preview-text")).toHaveText("before");
  await context.close();
});

test("a vault changed by a newer version is announced", async ({ browser }) => {
  const vault = await Vault.create("Newer", { "before.txt": "before" });
  // A log with the next version of the envelope.
  const logs = join(vault.folder, "logs");
  const log = readFileSync(join(logs, readdirSync(logs)[0]));
  log[4] = 2;
  const newer = join(logs, "f".repeat(32));
  writeFileSync(newer, log);
  const { page, context } = await device(browser);
  await unlock(page, vault);
  await expect(page.getByTestId("needs-update")).toBeVisible();
  await open(page, "before.txt");
  await expect(page.getByTestId("preview-text")).toHaveText("before");
  await page.getByRole("button", { name: "Close" }).click();
  rmSync(newer);
  await refresh(page);
  await expect(page.getByTestId("needs-update")).toHaveCount(0);
  await context.close();
});

test("a storage that goes back in time is announced, also after a reload", async ({ browser }) => {
  const vault = await Vault.create("Rollback", { "before.txt": "before" });
  const backup = join(env().dir, `${vault.name}-backup`);
  cpSync(vault.folder, backup, { recursive: true });
  await vault.run(["mkdir", "/after"]);
  await vault.run(["checkpoint", "--force"]);
  const { page, context } = await device(browser);
  await unlock(page, vault);
  await expect(row(page, "after")).toBeVisible();
  await expect(page.getByTestId("rollback-suspected")).toHaveCount(0);

  rmSync(vault.folder, { recursive: true });
  cpSync(backup, vault.folder, { recursive: true });
  await refresh(page);
  await expect(page.getByTestId("rollback-suspected")).toBeVisible();
  await page.reload();
  await unlock(page, vault);
  await expect(page.getByTestId("rollback-suspected")).toBeVisible();
  await page.getByRole("button", { name: "I know" }).click();
  await expect(page.getByTestId("rollback-suspected")).toHaveCount(0);
  await expect(row(page, "before.txt")).toBeVisible();
  await context.close();
});

test("a device without enough memory, or a crash, is reported instead of waiting for ever", async ({ browser }) => {
  const vault = await Vault.create("Memory", { "a.txt": "a" });
  const { page, context } = await device(browser);
  // The password now needs 2 GiB and 2 passes, the most that is accepted: more than the WebAssembly code can have.
  let changed = 0;
  await page.route("**/objects/keys/**", async (r) => {
    const response = await r.fetch();
    const body = await response.body();
    const at = body.indexOf(Buffer.from([0x1a, 0x00, 0x02, 0x00, 0x00])); // 128 MiB, in KiB, as CBOR
    if (at > 0) {
      body[at + 2] = 0x20;
      expect(body.subarray(at + 5, at + 7)).toEqual(Buffer.from([0x02, 0x03])); // t = 3
      body[at + 6] = 0x02;
      changed++;
    }
    await r.fulfill({ response, body });
  });
  await unlock(page, vault);
  await expect(page.getByRole("alert")).toContainText("2048 MiB of free memory");
  await expect(page.getByRole("alert")).toContainText("recovery key or a passkey");
  expect(changed).toBeGreaterThan(0);
  await page.unroute("**/objects/keys/**");
  await page.getByRole("button", { name: "Back" }).click();
  await unlock(page, vault);
  await expect(page.getByTestId("vault-name")).toHaveText(vault.name);

  // The WebAssembly code crashes during a call.
  await page.route("**/objects/packs/**", () => {});
  await open(page, "a.txt");
  await expect(page.getByText("Decrypting…")).toBeVisible();
  await page.workers()[0].evaluate(() => {
    void Promise.reject(new WebAssembly.RuntimeError("unreachable"));
  });
  await expect(page.getByRole("alert").filter({ hasText: "stopped working" })).toBeVisible();
  await context.close();
});

test("a connection that is cut, or dies without an error, doesn't block the vault", async ({ browser }) => {
  const vault = await Vault.create("Silent", { "a.txt": "a" });
  const { page, context } = await device(browser);
  await unlock(page, vault);
  await expect(row(page, "a.txt")).toBeVisible();
  // The limit of 60 seconds becomes 2.
  await page.workers()[0].evaluate(() => {
    const real = self.setTimeout;
    self.setTimeout = ((f: () => void, ms: number) => real(f, ms / 30)) as typeof setTimeout;
  });
  // A short cut isn't even noticed.
  let cuts = 0;
  await page.route("**/objects/packs/**", (r) => (cuts++ === 0 ? r.abort() : r.continue()));
  await open(page, "a.txt");
  await expect(page.getByTestId("preview-text")).toHaveText("a");
  expect(cuts).toBeGreaterThan(1);
  await page.getByRole("button", { name: "Close" }).click();

  // A request for the list never gets an answer: the sync ends anyway, and the next one works.
  const lists = (u: URL) => u.pathname.endsWith("/objects");
  await page.route(lists, () => {});
  await refresh(page);
  await expect(page.getByTestId("offline")).toBeVisible();
  await page.unroute(lists);
  await refresh(page);
  await expect(page.getByTestId("offline")).toHaveCount(0);
  await context.close();
});

test("late search results don't replace the files", async ({ browser }) => {
  const vault = await Vault.create("Search", { "Docs/found.txt": "1", "other.txt": "2" });
  const { page, context } = await device(browser);
  await unlock(page, vault);
  await expect(row(page, "Docs")).toBeVisible();
  // Answers to searches come one second late.
  await page.evaluate(() => {
    const post = Worker.prototype.postMessage;
    Worker.prototype.postMessage = function (this: Worker, m: any, ...rest: any[]) {
      if (m?.args?.method === "search") setTimeout(() => (post as any).call(this, m, ...rest), 1000);
      else (post as any).call(this, m, ...rest);
    } as typeof post;
  });
  await page.getByLabel("Search").fill("found");
  await page.waitForTimeout(400);
  await page.getByLabel("Search").fill("");
  await page.waitForTimeout(1200);
  await expect(row(page, "Docs")).toBeVisible();
  await expect(row(page, "other.txt")).toBeVisible();
  await page.getByLabel("Search").fill("found");
  await expect(page.getByRole("button", { name: "/Docs/found.txt" })).toBeVisible();
  await context.close();
});

test("the app opens offline, says that the server can't be reached, and tries again", async ({ browser }) => {
  const { page, context } = await device(browser);
  const vault = await Vault.create("Offline");
  await page.evaluate(async () => {
    const r = await navigator.serviceWorker.ready;
    if (r.active!.state !== "activated") await new Promise((done) => r.active!.addEventListener("statechange", done, { once: true }));
  });
  await context.setOffline(true);
  // The files must come from the service worker, not from the HTTP cache.
  const client = await context.newCDPSession(page);
  await client.send("Network.clearBrowserCache");
  await page.reload();
  await expect(page.getByRole("alert")).toContainText("Check that this device is connected to your network or VPN");
  await context.setOffline(false);
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await unlock(page, vault);
  await expect(page.getByText("This folder is empty.")).toBeVisible();
  await context.close();
});

test("a missing worker script is reported, and a later try works", async ({ browser }) => {
  const vault = await Vault.create("Broken");
  const { page, context } = await device(browser, { serviceWorkers: "block" });
  await context.route("**/assets/core.worker-*.js", (r) => r.fulfill({ status: 404, body: "" }));
  await select(page, vault);
  await expect(page.getByRole("alert")).toContainText("could not be loaded completely");
  await context.unroute("**/assets/core.worker-*.js");
  await select(page, vault);
  await expect(page.getByLabel("Password")).toBeVisible();
  await context.close();
});

test("the installed app rejects damaged cached pages and keeps unrelated caches", async ({ browser }) => {
  const context = await browser.newContext();
  await context.addInitScript(() => { void caches.open("another-app"); });
  const page = await context.newPage();
  await page.goto(appUrl());
  await page.waitForFunction(() => !!navigator.serviceWorker.controller);
  expect(await page.evaluate(async () => {
    const manifest = await (await fetch("/asset-manifest.json")).json();
    const script = document.querySelector<HTMLScriptElement>("script[src]")!;
    const names = await caches.keys();
    const shell = await caches.open(names.find((name) => name.startsWith("sealdrive-shell-"))!);
    await shell.put("/index.html", new Response("damaged", { headers: { "Content-Type": "text/html" } }));
    return names.includes("another-app") && script.integrity.startsWith("sha256-") && manifest[new URL(script.src).pathname] === script.integrity;
  })).toBe(true);
  await page.reload();
  await expect(page.getByRole("heading", { name: "SealDrive" })).toBeVisible();
  await context.close();
});

test("the installed app takes the new security headers of the server", async ({ browser }) => {
  const { page, context } = await device(browser);
  await page.waitForFunction(() => !!navigator.serviceWorker.controller);
  /** The policy that the service worker kept for each file, null without one. */
  const kept = () => page.evaluate(async () => {
    const shell = await caches.open((await caches.keys()).find((name) => name.startsWith("sealdrive-shell-"))!);
    const responses = await Promise.all((await shell.keys()).map(async (r) => [new URL(r.url).pathname, (await shell.match(r))!.headers.get("Content-Security-Policy")]));
    return Object.fromEntries(responses) as Record<string, string | null>;
  });
  const before = await kept();
  expect(before["/index.html"]).toContain("default-src");
  // As if these files had been installed before the server had this policy.
  await page.evaluate(async () => {
    const shell = await caches.open((await caches.keys()).find((name) => name.startsWith("sealdrive-shell-"))!);
    for (const r of await shell.keys()) {
      const response = (await shell.match(r))!;
      const headers = new Headers(response.headers);
      headers.delete("Content-Security-Policy");
      await shell.put(r, new Response(await response.arrayBuffer(), { headers }));
    }
  });
  expect((await kept())["/index.html"]).toBeNull();
  await page.reload();
  await expect.poll(kept).toEqual(before);
  await expect(page.getByRole("heading", { name: "SealDrive" })).toBeVisible();
  await context.close();
});

test("a text or a search that is not shown whole says so", async ({ browser }) => {
  const files: Record<string, string> = { "long.txt": "line\n".repeat(500_000), "short.txt": "all of it" };
  for (let i = 0; i < 501; i++) files[`Many/note ${i}.md`] = "";
  const vault = await Vault.create("Cut", files);
  const { page, context } = await device(browser);
  await unlock(page, vault);
  await open(page, "long.txt");
  await expect(page.getByRole("dialog")).toContainText("Only the first 2.0 MiB are shown");
  await page.getByRole("button", { name: "Close" }).click();
  await open(page, "short.txt");
  await expect(page.getByTestId("preview-text")).toHaveText("all of it");
  await expect(page.getByRole("dialog")).not.toContainText("Only the first");
  await page.getByRole("button", { name: "Close" }).click();
  await page.getByLabel("Search").fill("note");
  await expect(page.getByText("Only 500 results are shown.")).toBeVisible();
  await page.getByLabel("Search").fill("note 50");
  await expect(page.getByRole("button", { name: "/Many/note 500.md" })).toBeVisible();
  await expect(page.getByText("Only 500 results are shown.")).toHaveCount(0);
  await context.close();
});

test("signed updates reject missing or invalid signatures and wait for other tabs", async ({ page, context }) => {
  const { preview } = await import("vite");
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const dir = mkdtempSync(join(env().dir, "signed-"));
  const key = join(env().dir, "release.pem");
  writeFileSync(key, publicKey.export({ format: "pem", type: "spki" }));
  execFileSync("npx", ["vite", "build", "--outDir", dir, "--emptyOutDir"], { cwd: join(import.meta.dirname, ".."), env: { ...process.env, SEALDRIVE_WEB_PUBLIC_KEY: key } });
  const worker = join(dir, "sw.js");
  const release = readFileSync(worker);
  const signature = sign(null, readFileSync(join(dir, "asset-manifest.json")), privateKey);
  const signaturePath = join(dir, "asset-manifest.sig");
  // Start with the unsigned build, without modifying the server used by the other tests.
  writeFileSync(worker, readFileSync(join(import.meta.dirname, "../dist/sw.js")));
  const server = await preview({ build: { outDir: dir }, preview: { host: "127.0.0.1", port: 0 } });
  try {
    const url = server.resolvedUrls!.local[0];
    await page.goto(url);
    await page.waitForFunction(() => !!navigator.serviceWorker.controller);
    const other = await context.newPage();
    await other.goto(url);
    await other.waitForFunction(() => !!navigator.serviceWorker.controller);
    const original = await page.evaluate(async () => {
      await caches.open("another-app");
      return (await caches.keys()).find((name) => name.startsWith("sealdrive-shell-"));
    });
    const update = () => page.evaluate(async () => {
      const registration = await navigator.serviceWorker.ready;
      const outcome = new Promise<string>((resolve) => {
        registration.addEventListener("updatefound", () => {
          const installing = registration.installing!;
          installing.addEventListener("statechange", () => {
            if (installing.state === "installed" || installing.state === "redundant") resolve(installing.state);
          });
        }, { once: true });
      });
      await registration.update();
      return outcome;
    });
    writeFileSync(worker, release);
    expect(await update()).toBe("redundant");
    writeFileSync(signaturePath, Buffer.alloc(64));
    expect(await update()).toBe("redundant");
    await expect(page.getByText(/could not be verified/)).toBeVisible();
    expect(await page.evaluate(() => caches.keys())).toContain(original);
    writeFileSync(signaturePath, signature);
    expect(await update()).toBe("installed");
    const activate = page.getByRole("button", { name: "Update and reload" });
    await activate.click();
    await expect(page.getByText(/Close the other SealDrive tabs/)).toBeVisible();
    expect(await page.evaluate(() => caches.keys())).toContain(original);
    await other.close();
    await Promise.all([page.waitForEvent("load"), activate.click()]);
    await expect(activate).toHaveCount(0);
    const cachesAfter = await page.evaluate(() => caches.keys());
    expect(cachesAfter).toContain("another-app");
    expect(cachesAfter).not.toContain(original);
    expect(cachesAfter.filter((name) => name.startsWith("sealdrive-shell-"))).toHaveLength(1);
    await context.setOffline(true);
    await page.reload();
    await expect(page.getByRole("heading", { name: "SealDrive" })).toBeVisible();
  } finally {
    await server.close();
  }
});

// The native code checks more of it: crates/sealdrive-core/tests/reference.rs.
test("the browser opens the reference vault, and doesn't change it", async ({ browser }) => {
  const reference = join(ROOT, "crates", "sealdrive-core", "tests", "vaults", "v1");
  const folder = join(env().vaults, "reference");
  cpSync(join(reference, "vault"), folder, { recursive: true });
  const before = snapshot(folder);
  const { page } = await device(browser);
  await page.getByRole("list", { name: "Vaults" }).getByRole("button", { name: "Reference vault" }).click();
  await page.getByLabel("Password").fill("reference password é");
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(page.getByTestId("vault-name")).toHaveText("Référence");
  await expect(row(page, "same name.txt")).toBeVisible();
  for (const name of ["Documents", "日本語", "deep"]) await open(page, name);
  // Its content is in many parts, and its key is the older of two.
  await open(page, "random.bin");
  const { bytes } = await downloadBytes(page, () => page.getByRole("dialog").getByRole("button", { name: "Download" }).first().click());
  const expected = /version \/Documents\/日本語\/deep\/random\.bin .* content=(\w+)/.exec(readFileSync(join(reference, "content.txt"), "utf8"))![1];
  expect(sha256(bytes).slice(0, 16)).toBe(expected);
  expect(snapshot(folder)).toEqual(before);
});
