import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

export const ROOT = resolve(import.meta.dirname, "../..");
const SERVER = join(ROOT, "server", "src", "SealDrive.Server");
export const ENV_FILE = join(ROOT, "web", "test-results", "e2e-env.json");

export default async function globalSetup() {
  if (!process.env.SD_E2E_SKIP_BUILD) {
    execFileSync("cargo", ["build", "--release", "-p", "sealdrive-cli", "-p", "sealdrive-core", "--bins", "--example", "add_passkey"], { cwd: ROOT, stdio: "inherit" });
    execFileSync("dotnet", ["build", "--configuration", "Release"], { cwd: SERVER, stdio: "inherit" });
    execFileSync("npm", ["run", "wasm"], { cwd: join(ROOT, "web"), stdio: "inherit" });
    execFileSync("npx", ["vite", "build"], { cwd: join(ROOT, "web"), stdio: "inherit" });
  }
  const dir = mkdtempSync(join(tmpdir(), "sealdrive-e2e-"));
  const vaults = join(dir, "vaults");
  mkdirSync(vaults);
  const config = join(dir, "server.json");
  writeFileSync(config, JSON.stringify({ SealDrive: { Listen: "127.0.0.1:0", Folders: [vaults], WebDir: join(ROOT, "web", "dist") } }));
  const server = spawn("dotnet", [join(SERVER, "bin", "Release", "net11.0", "SealDrive.Server.dll")], {
    stdio: ["ignore", "pipe", "inherit"],
    env: { ...process.env, SEALDRIVE_CONFIG: config, Logging__LogLevel__Default: "Warning" },
  });
  const url = await new Promise<string>((res, rej) => {
    let buf = "";
    server.stdout!.on("data", (d) => {
      buf += d.toString();
      const m = /LISTENING (\S+)/.exec(buf);
      if (m) res(`http://${m[1]}`);
    });
    server.on("exit", (code) => rej(new Error(`server exited with ${code}`)));
    setTimeout(() => rej(new Error("server did not start")), 20_000);
  });
  server.stdout!.resume();
  mkdirSync(join(ROOT, "web", "test-results"), { recursive: true });
  writeFileSync(ENV_FILE, JSON.stringify({ url, dir, vaults, pid: server.pid }));
  server.unref();
}
