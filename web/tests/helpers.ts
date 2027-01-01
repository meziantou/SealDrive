import { expect, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { execFile } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { promisify } from "node:util";

export const ROOT = resolve(import.meta.dirname, "../..");
export const PASSWORD = "correct horse battery staple";

export type Env = { url: string; dir: string; vaults: string };
export const env = (): Env => JSON.parse(readFileSync(join(ROOT, "web", "test-results", "e2e-env.json"), "utf8"));
/** localhost, not 127.0.0.1: an IP address cannot be a WebAuthn relying party ID. */
export const appUrl = () => env().url.replace("127.0.0.1", "localhost");

export const sha256 = (b: Buffer | Uint8Array) => createHash("sha256").update(b).digest("hex");
export const random = (n: number) => randomBytes(n);
export const run = promisify(execFile);

/** A vault in the folder that the server serves, changed with the CLI as an app on a computer would. */
export class Vault {
  private readonly stateDir = mkdtempSync(join(tmpdir(), "sd-cli-"));
  readonly name: string;
  readonly folder: string;
  recoveryKey = "";

  private constructor(name: string) {
    this.name = `${name}-${randomBytes(3).toString("hex")}`;
    this.folder = join(env().vaults, this.name);
  }

  /** `files`: paths and contents. */
  static async create(name: string, files: Record<string, Buffer | string> = {}) {
    const v = new Vault(name);
    v.recoveryKey = JSON.parse(await v.run(["--format", "json", "create", "--name", v.name, "--recovery-key"])).recovery_key;
    if (Object.keys(files).length) await v.put(files);
    return v;
  }

  async run(args: string[], extra: Record<string, string> = {}) {
    const vars = { ...process.env, SEALDRIVE_VAULT: this.folder, SEALDRIVE_STATE_DIR: this.stateDir, SEALDRIVE_DEVICE_NAME: "CLI", SEALDRIVE_PASSWORD: PASSWORD, ...extra };
    return (await run(join(ROOT, "target", "release", "sealdrive"), args, { env: vars })).stdout;
  }

  async put(files: Record<string, Buffer | string>, args: string[] = []) {
    const dir = mkdtempSync(join(tmpdir(), "sd-files-"));
    const top = new Set<string>();
    for (const [path, content] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, path)), { recursive: true });
      writeFileSync(join(dir, path), content);
      top.add(join(dir, path.split("/")[0]));
    }
    await this.run(["put", ...args, ...top, "/"]);
  }
}

export async function device(browser: Browser, options: Parameters<Browser["newContext"]>[0] = {}): Promise<{ context: BrowserContext; page: Page }> {
  const context = await browser.newContext(options);
  const page = await context.newPage();
  page.on("pageerror", (e) => console.error("page error:", e));
  await page.goto(appUrl());
  return { context, page };
}

export async function select(page: Page, vault: Vault) {
  await page.getByRole("list", { name: "Vaults" }).getByRole("button", { name: vault.name }).click();
}

export async function unlock(page: Page, vault: Vault, password = PASSWORD) {
  await select(page, vault);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
}

export const row = (page: Page, name: string) => page.getByRole("list", { name: "Files" }).locator(`li[data-name="${name}"]`);

/** Opens a folder, or the dialog of a file. */
export async function open(page: Page, name: string) {
  await row(page, name).getByRole("button").click();
}

export async function refresh(page: Page) {
  await page.getByRole("button", { name: "Refresh" }).click();
}

/** Like Firefox and Safari. */
export async function withoutSavePicker(page: Page) {
  await page.evaluate(() => Object.defineProperty(window, "showSaveFilePicker", { value: undefined }));
}

/** The save picker "chooses" a file that the test can read. */
export async function withSavePicker(page: Page, before = "") {
  await page.evaluate(async (before) => {
    const file = await (await navigator.storage.getDirectory()).getFileHandle("output", { create: true });
    const w = await file.createWritable();
    await w.write(before);
    await w.close();
    Object.defineProperty(window, "showSaveFilePicker", { value: async () => file });
  }, before);
}

export async function savedFile(page: Page) {
  const base64 = await page.evaluate(async () => {
    const file = await (await (await navigator.storage.getDirectory()).getFileHandle("output")).getFile();
    const url = await new Promise<string>((done) => {
      const r = new FileReader();
      r.onload = () => done(r.result as string);
      r.readAsDataURL(file);
    });
    return url.slice(url.indexOf(",") + 1);
  });
  return Buffer.from(base64, "base64");
}

export async function downloadBytes(page: Page, trigger: () => Promise<void>) {
  const [d] = await Promise.all([page.waitForEvent("download"), trigger()]);
  return { name: d.suggestedFilename(), bytes: readFileSync((await d.path())!) };
}

export { expect };
