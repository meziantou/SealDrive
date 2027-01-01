// Vite embeds the digest of each app-shell file. Vault data never goes into this cache.
const BUILD = null;
const PREFIX = "sealdrive-shell-";
const CACHE = PREFIX + BUILD.version;

function request(path, integrity) {
  return new Request(path, { cache: "no-store", redirect: "error", integrity });
}

async function verifyRelease() {
  const spki = Uint8Array.from(atob(BUILD.publicKey), (c) => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("spki", spki, "Ed25519", false, ["verify"]);
  const [manifest, signature] = await Promise.all([fetch(request("/asset-manifest.json")), fetch(request("/asset-manifest.sig"))]);
  if (!manifest.ok || !signature.ok) throw new Error("Missing signed asset manifest");
  const bytes = await manifest.arrayBuffer();
  if (!(await crypto.subtle.verify("Ed25519", key, await signature.arrayBuffer(), bytes))) throw new Error("Invalid asset manifest signature");
  const signed = JSON.parse(new TextDecoder().decode(bytes));
  if (!signed["/sw.js"] || Object.entries(BUILD.hashes).some(([path, hash]) => signed[path] !== hash)) throw new Error("Mismatched release");
  if (!(await fetch(request("/sw.js", signed["/sw.js"]))).ok) throw new Error("Missing release worker");
}

self.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    if (BUILD.publicKey) await verifyRelease();
    const cache = await caches.open(CACHE);
    // addAll commits the group only if every request succeeds, including the browser's integrity checks.
    await cache.addAll(Object.entries(BUILD.hashes).map(([path, hash]) => request(path, hash)));
  })());
});

// Otherwise wait for all tabs of the previous version to close. Never interrupt an unlocked vault in another tab.
self.addEventListener("message", (event) => {
  if (event.data !== "activate-update" || event.source?.type !== "window") return;
  event.waitUntil((async () => {
    const tabs = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
    if (tabs.some((tab) => tab.id !== event.source.id)) {
      event.source.postMessage("other-tabs-open");
      return;
    }
    await self.skipWaiting();
  })());
});

self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter((k) => k.startsWith(PREFIX) && k !== CACHE).map((k) => caches.delete(k)));
    await self.clients.claim();
  })());
});

const POLICIES = ["Content-Security-Policy", "Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy", "Cross-Origin-Resource-Policy", "Permissions-Policy", "Referrer-Policy", "X-Content-Type-Options"];
const policies = (response) => JSON.stringify(POLICIES.map((name) => response.headers.get(name)));

// The files kept here also have the headers of the day they came. A server that only changed its security headers has the same
// files, so nothing else replaces them. The page being opened keeps the old ones: the next one gets the new ones.
async function refreshPolicies() {
  const path = "/index.html";
  const cache = await caches.open(CACHE);
  const [kept, current] = await Promise.all([cache.match(path), fetch(request(path, BUILD.hashes[path]))]);
  if (!kept || !current.ok || policies(kept) === policies(current)) return;
  await cache.addAll(Object.entries(BUILD.hashes).map(([file, hash]) => request(file, hash)));
}

async function shell(path) {
  const integrity = BUILD.hashes[path];
  const cache = await caches.open(CACHE);
  const hit = await cache.match(path);
  if (hit) {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", await hit.clone().arrayBuffer()));
    if (`sha256-${btoa(String.fromCharCode(...digest))}` === integrity) return hit;
    await cache.delete(path);
  }
  const response = await fetch(request(path, integrity));
  if (!response.ok) throw new Error(`Missing app file: ${path}`);
  await cache.put(path, response.clone());
  return response;
}

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" || url.origin !== self.location.origin || url.pathname.startsWith("/api/")) return;
  const path = event.request.mode === "navigate" ? "/index.html" : url.pathname;
  if (Object.hasOwn(BUILD.hashes, path)) event.respondWith(shell(path));
  // Offline, or a server with other files (an update, installed on its own): nothing to do.
  if (event.request.mode === "navigate") event.waitUntil(refreshPolicies().catch(() => {}));
});
