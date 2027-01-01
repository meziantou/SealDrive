# 11 — Server

## 1. Role

`sealdrive-server` is a small ASP.NET Core application (`server/`). It gives access to the vaults of a computer from a browser, for example from a phone. It:

1. Gives the encrypted objects of the vaults in the configured folders, through a minimal HTTP API (§3).
2. Serves the web app ([10](10-web-app.md)), which decrypts them in the browser.

**It only reads.** It has no code that creates, changes or deletes anything in a vault. Vaults are created and changed by the apps and the CLI, which use the folder directly, or through a sync service. It never receives keys, passwords or plaintext, and shares no code with the crypto core.

**It has no login.** Whoever can reach the server can list the vaults and copy their encrypted objects, as someone who has the folder can. The password of the vault is the only protection of its content (§4).

## 2. Folders

`Folders` (§6) lists the folders to serve, for example one that OneDrive synchronizes.

- Each folder is a vault (it has a marker, `sealdrive.json`), or directly contains vaults, whatever their folder names. Deeper folders are not searched.
- **Links.** A configured folder can be a symbolic link. Those inside are not followed, at any level: what is behind one is neither listed nor served (`404`), and a folder whose marker is a link is not a vault. On Linux and macOS, the server opens each folder relative to the previous one, so a link that takes the place of a folder meanwhile is not followed either. On Windows, it checks each level just before it opens the file: a link made between the two would be followed. Files that OneDrive has not downloaded yet are not links.
- **Regular files only.** Named pipes, sockets and devices are neither listed nor served (`404`). The server finds out without waiting for them.
- **Small files.** The server reads only the marker and the public labels itself. One larger than 64 KiB is ignored, like one that is not valid JSON; they take less than 1 KiB.
- The vault ID comes from the marker. The server looks for vaults at startup, when a client lists the vaults, and when a request names an unknown vault: no restart is needed after adding a vault or connecting a drive.
- If two folders have the same vault (a backup, for example), the server uses the first one it found and logs a warning. Backups should not be in a configured folder.
- When a known folder can't be reached, has another vault in its place, or has lost its marker, requests for its vault fail with `503`, never `404`: a disconnected drive must not look like deleted objects. The vault is not listed meanwhile. An app or the CLI writes the marker again when it opens the folder ([05](05-vault-format.md) §2).
- A folder synchronized by OneDrive or a similar service must be kept entirely on the server's computer ("Always keep on this device"). Otherwise, reading an object waits for its download, or fails.

Other programs change the vaults meanwhile. Objects are immutable and appear complete, so the server needs no lock.

## 3. HTTP API (v1)

Base path `/api/v1`. All responses are JSON except object bodies. Errors: `{ "error": "<code>", "message": "…" }`.

| Method & path | Description |
|---------------|-------------|
| `GET /api/v1/vaults` | `[{ "vault_id", "label" }]`. `label` is the current public label ([05](05-vault-format.md) §2.1), if any; otherwise the name of the folder. |
| `GET /api/v1/vaults/{vault_id}/objects?prefix=&cursor=&limit=` | `{ "items": [{ "name", "size" }], "next_cursor": "…" \| null }`, in name order. `limit` ≤ 5 000 (default 1 000). |
| `HEAD /api/v1/vaults/{vault_id}/objects/{name}` | `200` with `Content-Length`, or `404` (also when `{name}` is a folder). |
| `GET /api/v1/vaults/{vault_id}/objects/{name}` | Body; supports a single `Range: bytes=a-b` → `206`, `416` if it starts past the end. An invalid or multi-range `Range` is ignored (`200`, RFC 9110 §14.2). Headers: `Cache-Control: private, max-age=31536000, immutable`, `ETag` = `"<name>"` (objects never change). |

Rules:

- There is no other method: `POST`, `PUT` and `DELETE` do nothing, and get a `404` or a `405`.
- `{name}` is validated: segments `^[a-z0-9][a-z0-9._-]{0,63}$`, ≤ 4 segments, ≤ 255 characters, never `tmp/…`. The server does not otherwise know the layout, so layout upgrades need no server change.
- Every response carries `Cache-Control: no-store`, except object `GET`s and `HEAD`s.
- Objects are streamed; the server never holds a whole one in memory.
- An unknown path under `/api/` is a `404`, never the web app.

## 4. Who can reach the server

The server is made for a private network or a VPN, and **must not be published on the internet**. Without a login:

| Someone who can reach it | |
|---|---|
| can | Copy the encrypted vaults, and then try passwords on their own computer, with no limit but the cost of Argon2id. See the public labels, the number and sizes of the objects, and when they change. |
| can't | Read a name or a content without a password, recovery key or passkey. Change or delete anything. |

So a vault served this way needs a password that resists such an attack: several random words, for example.

The protections that don't need a login:

- **Loopback by default.** Another address is a deliberate choice, in `Listen`.
- **Known host names only.** A request whose `Host` is not `localhost`, `127.0.0.1`, `[::1]` or one of `HostNames` gets a `400`. Otherwise, any web site could make its own name lead to the server (DNS rebinding) and read the vaults through the browser of a visitor who has access. `*` and other wildcards are refused. `X-Forwarded-Host` is ignored: anyone can send it.
- **Nothing for other sites.** No CORS header, and `Cross-Origin-Resource-Policy: same-origin` on every response.

**HTTPS** is still useful over a VPN that already encrypts: browsers only offer passkeys, the installed app and the offline shell ([10](10-web-app.md) §8, §9) to pages served over HTTPS, or from `localhost`. The rest works over plain HTTP. The server has no built-in TLS: put a proxy in front, on the same computer. Tailscale, for example, provides the certificate (`tailscale serve`). The proxy must send the original `Host`, with a name of `HostNames`.

## 5. Serving the web app

- Static files from the folder `web` next to the server, or from `WebDir`, with long-cache headers for hashed assets and `no-cache` for `index.html` and the service worker. Only a file that exists gets the long-cache headers: a missing one under `/assets/` is a 404 with `no-store`, never `index.html` (a browser would keep that page as the script for a year). Other unknown paths get `index.html`.
- Security headers from [10](10-web-app.md) §7 (CSP, COOP/COEP, …).

## 6. Configuration

`sealdrive-server.json` (path from the environment variable `SEALDRIVE_CONFIG`; by default in the current folder, where it is optional). Comments are allowed. Every option can be set or overridden by an environment variable, with `__` between the levels: `SealDrive__Folders__0=/vaults`. The server has no command-line arguments. An unknown option or an invalid value stops it at startup.

```json
{
  "SealDrive": {
    "Folders": ["/home/me/OneDrive/Vaults"], // required: each one is a vault, or contains vaults (§2)
    "Listen": "127.0.0.1:8080", // default; in the container image: 0.0.0.0 and the port of ASPNETCORE_HTTP_PORTS (8080)
    "HostNames": ["vault.example.com"], // names or addresses typed in the browser, without a port; those of this computer are always accepted (§4)
    "WebDir": "/srv/sealdrive/web" // default: the folder `web` next to the server
  }
}
```

## 7. Operations

- **Deployment:** a framework-dependent .NET application, or an OCI image for Linux x64, built by `dotnet publish -t:PublishContainer` on the chiseled ASP.NET Core image: no shell, non-root, works with a read-only root file system and without capabilities. It serves the folder `/vaults`, to mount read-only. The user of the container must be allowed to read it (`--user`). Each release publishes both: the application as a file of the GitHub release, and the image as `ghcr.io/meziantou/sealdrive-server` (`.github/workflows/ci.yml`).
- **Health:** `GET /alive` (liveness), `GET /health` (`503` if a configured folder can't be read). Restart the server on the first one only. Both check the host name too.
- **Telemetry:** metrics and traces go to an OpenTelemetry collector when `OTEL_EXPORTER_OTLP_ENDPOINT` is set.
- **Logs:** structured JSON on the standard output. The levels are in the `Logging` section of the configuration.
- **State:** none. There is nothing to back up but the vaults.
- **Shutdown:** on SIGINT or SIGTERM the server stops accepting connections and lets requests in flight finish, for at most 30 s.

## 8. Security requirements specific to the server

| ID | Requirement |
|----|-------------|
| SRV-SEC-01 | Path handling only through the validated `ObjectName` and `VaultId` types; no user input reaches the file system unvalidated (path traversal tests). Only regular files are opened, and no link inside a configured folder is followed (§2). |
| SRV-SEC-02 | Never writes to a configured folder. The container gets it mounted read-only. |
| SRV-SEC-03 | Listens on the loopback address unless another one is configured, and only answers to configured host names (§4). |
| SRV-SEC-04 | Resource limits: request headers within 10 s, list page sizes, size of the files that are read whole (§2). Opening a file never waits for another program. |
| SRV-SEC-05 | Runs as an unprivileged user; works without any capability. |
| SRV-SEC-06 | The restore fails on packages with known vulnerabilities (NuGet audit); minimal dependency tree. |
| SRV-SEC-07 | The TLS proxy, or the VPN, SHOULD offer the hybrid post-quantum key exchange X25519MLKEM768: otherwise a recording of today's traffic can be decrypted later ([04](04-cryptography.md) §9). It only contains encrypted objects and their access pattern. |
