import { existsSync, readFileSync, rmSync } from "node:fs";
import { ENV_FILE } from "./global-setup";

export default async function globalTeardown() {
  if (!existsSync(ENV_FILE)) return;
  const env = JSON.parse(readFileSync(ENV_FILE, "utf8"));
  try {
    process.kill(env.pid, "SIGTERM");
  } catch {
    // already stopped
  }
  if (!process.env.SD_E2E_KEEP) rmSync(env.dir, { recursive: true, force: true });
}
