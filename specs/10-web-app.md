# 10 — Web application

## 1. Scope

A single-page application to **read** vaults from anywhere, first of all from a phone: unlock, browse, search, preview, download. It changes nothing: no upload, no new folder, no settings, no maintenance. The apps and the CLI do that, on the computers that have the vault's folder.

It is served by the SealDrive server ([11](11-server.md)), and opens the vaults of that server only. Decryption happens in the browser: neither keys nor plaintext leave it.

**Opening a vault writes nothing to the storage.** The core takes a storage that refuses every write, and the server has no way to write either. In particular, a lost marker is not written again, and no checkpoint is made.

## 2. Technology

| Concern | Choice |
|---------|--------|
| Language and build | TypeScript (strict), Vite |
| UI | React 19, plain components and CSS, light and dark themes |
| Core | `sealdrive-wasm` (Rust → WASM via `wasm-bindgen`), with the calls that read only |
| Tests | Playwright on Chromium, against the real server and the CLI |

## 3. Process architecture

The page has one dedicated worker per open vault. The worker has the core and the keys; the page only gets names, previews and downloads. Locking terminates the worker, which erases the keys with its memory. Several tabs can open the same vault: none of them writes.

The worker lists the storage again every 15 seconds, when the page comes back to the front, and when the user asks (**Refresh**).

## 4. What the browser keeps

| Where | Content |
|-------|---------|
| IndexedDB | For each vault, what is needed to notice a storage that went back in time ([06](06-index-and-wal.md) §9): checkpoint generation and ID, and a device identity that is never published. No name, no key. |
| `localStorage` | The delay before the lock. |
| Cache storage | The app itself (§9), never an object of a vault. |

Passwords, recovery keys and unwrapped keys are never stored. The browser's history only has a depth, not the names of the folders.

## 5. Screens

Everything is usable with a thumb on a screen of 360 px: one column, targets of at least 44 px, no horizontal scrolling, no action that needs a hover, a right click or a keyboard.

### 5.1 Vault list (home)

The vaults of the server, by label, or by the name of their folder. If the server can't be reached, the page says to check the network or the VPN, with a button to try again. The page also has the delay before an open vault locks.

### 5.2 Unlock

Password, recovery key (24 words), or a passkey if the vault has one for this domain (§8). A wrong password gives a generic message. A device without enough memory for the check gets an error that suggests the recovery key or a passkey ([04](04-cryptography.md) §3).

### 5.3 Files

- The folder's items: name, size, last change, and whether there is a conflict. The path above leads back to each parent folder. The **back button** of the phone goes to the previous folder, or closes the file; it doesn't leave the vault.
- **Search** looks for names in the whole vault (case- and accent-insensitive; `*` and `?` match the whole name, as in `*.txt`), and shows the path of each result. Late answers to an earlier query are ignored.
- A folder can be downloaded as a ZIP. Files that can't be read are left out and listed.

### 5.4 A file

Its preview (§7 for the rules), a **Download** button, and its versions, each with a download button. A file with a conflict says so: choosing a version is for the apps.

| Type | Preview |
|------|---------|
| Images, SVG | `<img>` from a `blob:` URL (scripts never run in `<img>`) |
| PDF | The browser's viewer, in a frame |
| Audio, video | `<audio>`, `<video>` from a `blob:` URL |
| Text, code, HTML, Markdown | The first 2 MiB, as text, never rendered |
| Other | None |

Files over 20 MiB are only shown when the user asks: the phone may be on a mobile connection.

### 5.5 Lock

The vault locks after 15 minutes without activity (a setting; or never), and when the page is closed. Dates are compared, not timers, so a device that slept locks when it wakes up. Downloads and playing media count as activity. "Lock" asks first while a file is being saved to disk.

### 5.6 Failures

- A request without any data for 60 seconds is abandoned. A long transfer that makes progress is never cut. A request is sent up to 3 times after a network error, a silent connection, a `5xx` or a `429`.
- When the server can't be reached any more, the page says so and stays usable for what it already has.
- If the WebAssembly code crashes, the worker is ended: every pending and later call fails with a message, and the vault must be unlocked again.
- An incomplete storage, a rollback, a key changed on another device and a vault changed by a newer version are announced separately.

## 6. Downloads and ZIP

- A file of at least 16 MiB, or a folder, is written straight to the file chosen in `showSaveFilePicker()`, where the browser has it. At most 4 MiB are read and authenticated at a time. The file is only replaced on success.
- Without a save picker (Firefox, Safari, phones), the download is held in memory until it is complete. It is refused above 1 GiB, checked before anything is read (`web/src/limits.ts`).
- A ZIP is limited to 4 GiB (no Zip64 sizes; ZIP64 is only used for more than 65 535 entries). Entries are stored (no compression) with UTF-8 names, the file's modification time as DOS date and time (clamped to 1980–2107), and the CRC and sizes in the local header (no data descriptors), so streaming unzip programs can read them.
- Closing or reloading the page while a file is being saved to disk asks for a confirmation (`beforeunload`).

## 7. Security requirements specific to the web app

| ID | Requirement |
|----|-------------|
| WEB-SEC-01 | CSP: `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self'; frame-src 'self' blob:; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` |
| WEB-SEC-02 | `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy: require-corp`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, a `Permissions-Policy` without camera, microphone, location, USB and payment. |
| WEB-SEC-03 | No third-party scripts, fonts, analytics or CDNs. Subresource Integrity on scripts and stylesheets, and the complete installed shell is pinned by hash. |
| WEB-SEC-04 | Decrypted content is never interpreted as active content in the app's origin (§5.4). `blob:` URLs are revoked once used. |
| WEB-SEC-05 | Decrypted names are rendered as text (React escaping), without `dangerouslySetInnerHTML`. |
| WEB-SEC-06 | Locking terminates the core worker (keys erased with the WASM memory) and clears decrypted data in the UI. |
| WEB-SEC-07 | Requests go to the server of the page only, with `GET` and `HEAD` only. |
| WEB-SEC-08 | Publish the asset hash manifest. Deployments requiring publisher verification must enable signing and publish the detached signature (§9; [03](03-threat-model.md) §5). |

## 8. Passkeys in the browser

- Unlock: `get()` with `allowCredentials` = the credential IDs of the vault's passkey slots for the domain of the page (their `rp_id`), and the PRF extension with the salt of the slot.
- Browsers only offer passkeys over HTTPS, or on `localhost` ([11](11-server.md) §4).
- **Adding a passkey is not possible any more in any app:** only the web app did it, while it could write. Existing ones still work. Once an app adds them again, enrolment must check that `getClientExtensionResults().prf.enabled` is `true`, then call `get()` to obtain the PRF output, as some authenticators only return it there.

## 9. Installed app and offline shell

Production builds write `dist/asset-manifest.json` with SHA-256 hashes of the app shell, including the core worker, WebAssembly, HTML and emitted service worker. The HTML pins its scripts and stylesheets with Subresource Integrity. The service worker embeds the shell hashes and uses a build-specific `sealdrive-shell-` cache.

Installation fetches the shell without using the HTTP cache and requires every file to pass integrity checks. A failed update leaves the current installation active. On navigation, serve the installed version's HTML. Check cached bytes before serving them and replace damaged entries only with a verified response. Requests to the API never go through this cache: without the server, the app opens, but no vault does.

An update waits for the old tabs to close. **Update and reload** on the locked home screen requests earlier activation only if no other window is open. Activation removes older SealDrive shell caches, not unrelated caches.

### Optional signed releases

The default build checks hashes but does not authenticate a publisher. To require a detached Ed25519 signature:

1. On the build host, set `SEALDRIVE_WEB_PUBLIC_KEY` to the path of an Ed25519 public key in PEM format when building the production app. Only the public key goes into the worker.

   ```sh
   cd web
   SEALDRIVE_WEB_PUBLIC_KEY=/path/to/public.pem npm run build
   ```

2. With a separate trusted signer, sign the **exact bytes** of `dist/asset-manifest.json` using the matching private key. Do not reformat the JSON or append a newline. Keep the private key out of the build, repository and web root. For example, on the signing host with OpenSSL 3:

   ```sh
   openssl pkeyutl -sign -rawin -inkey /path/to/private.pem -in asset-manifest.json -out asset-manifest.sig
   ```

3. Deploy the raw signature as `dist/asset-manifest.sig` alongside the unchanged manifest and matching build. Publish the server with `-p:BuildWebApp=false`, which doesn't build them again. Serve the files together over HTTPS. The installing worker requires Web Crypto Ed25519 support, a valid signature, matching shell hashes and a matching served `/sw.js`. Missing or invalid signatures prevent installation.

This verifies a release against the key embedded in the worker, not the trustworthiness of the worker itself. An origin able to replace the application can also replace the verifier ([03](03-threat-model.md) §5).

## 10. Performance targets

See NFR-PERF-02 in [01](01-requirements.md). The UI thread never handles file content except to display it.
