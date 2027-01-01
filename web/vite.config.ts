import { createHash, createPublicKey } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { defineConfig, type Plugin } from "vite";

const isolation = {
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Embedder-Policy": "require-corp",
};

/** Pin one complete shell, including the lazy core worker and WASM. Signing, if enabled, happens outside the build. */
function precache(): Plugin {
  return {
    name: "precache",
    apply: "build",
    writeBundle({ dir }) {
      const sw = join(dir!, "sw.js");
      const code = readFileSync(sw, "utf8");
      const assets = readdirSync(join(dir!, "assets")).sort();
      if (!assets.some((a) => a.endsWith(".wasm"))) throw new Error("the WASM file is not in the assets");
      const integrity = (path: string) => `sha256-${createHash("sha256").update(readFileSync(join(dir!, path))).digest("base64")}`;
      const paths = ["/icon.svg", "/manifest.webmanifest", ...assets.map((a) => `/assets/${a}`)];
      const hashes = Object.fromEntries(paths.map((path) => [path, integrity(path)]));
      const index = join(dir!, "index.html");
      const html = readFileSync(index, "utf8").replace(/\b(?:src|href)="(\/assets\/[^"]+)"/g, (attr, path) => {
        if (!hashes[path]) throw new Error(`Asset not found: ${path}`);
        return `${attr} integrity="${hashes[path]}"`;
      });
      writeFileSync(index, html);
      hashes["/index.html"] = integrity("/index.html");

      const keyPath = process.env.SEALDRIVE_WEB_PUBLIC_KEY;
      const key = keyPath ? createPublicKey(readFileSync(keyPath)) : null;
      if (key && key.asymmetricKeyType !== "ed25519") throw new Error("SEALDRIVE_WEB_PUBLIC_KEY must be an Ed25519 public key");
      const publicKey = key?.export({ type: "spki", format: "der" }).toString("base64") ?? null;
      const config = JSON.stringify({ hashes, publicKey });
      const version = createHash("sha256").update(code).update(config).digest("hex");
      if (!code.includes("const BUILD = null;")) throw new Error("sw.js has no build placeholder");
      writeFileSync(sw, code.replace("const BUILD = null;", `const BUILD = ${JSON.stringify({ hashes, publicKey, version })};`));
      writeFileSync(join(dir!, "asset-manifest.json"), JSON.stringify({ ...hashes, "/sw.js": integrity("/sw.js") }));
    },
  };
}

export default defineConfig({
  plugins: [precache()],
  worker: { format: "es" },
  build: { target: "es2022", sourcemap: false },
  server: { headers: isolation, proxy: { "/api": "http://127.0.0.1:8080" } },
  preview: { headers: isolation },
});
