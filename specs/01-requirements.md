# 01 — Requirements

## 1. Goals

1. Let a user keep files in storage they do not fully trust (cloud drives, object stores, a NAS) without that storage learning anything useful about the files.
2. Make the vault safe to use from several devices at once, including through sync services that deliver files late, out of order, or twice.
3. Never lose data because of a crash, a power cut, an interrupted upload or a concurrent edit.
4. Keep the format future-proof: algorithms and layouts can be upgraded and existing data re-encrypted without downtime.
5. Offer native macOS and Windows experiences (files visible in Finder and File Explorer), and a web app (no install) to read files from a phone or another computer.

## 2. Non-goals (v1)

- Sharing a vault, or part of one, with other users. The key slot design leaves room for it.
- Hiding that a vault exists, hiding its approximate total size, or hiding when it is written to.
- Protection against malware on an unlocked client device.
- Deniable encryption or hidden volumes.
- Windows, Linux, iOS and Android native apps (the web app lets them read; native apps come later).
- Server-side processing of any kind (thumbnails, search, virus scanning): the server never has keys.
- Symbolic links, hard links, special files, ACLs.

## 3. Personas and use cases

| Persona | Use case |
|---------|----------|
| Privacy-minded individual | Keeps a vault inside their OneDrive folder; uses it from Finder on a Mac, and from the web app on a phone. |
| Self-hoster | Keeps the vaults on a NAS; the apps use the shared folder. Away from home, reads files on a phone through a VPN, with the SealDrive server. |
| Power user | Has several vaults (personal, work, archive) on different backends; occasionally rotates keys and migrates to a new cipher suite. |

## 4. Functional requirements

IDs are stable and referenced from other documents.

### 4.1 Vaults

| ID | Requirement |
|----|-------------|
| FR-V-01 | A user MUST be able to create a vault on any supported backend. Creation writes the marker, at least one key slot and an initial empty checkpoint. |
| FR-V-02 | A client MUST support several vaults at once, each with its own lock state. |
| FR-V-03 | A client MUST be able to add an existing vault by pointing at its folder. |
| FR-V-04 | A user MUST be able to lock a vault manually; a vault MUST auto-lock after a configurable idle time (default 15 min on web, configurable on macOS, including "never"). Locking erases keys from memory. |
| FR-V-05 | A user MUST be able to give a vault a display name. The name is stored encrypted in the vault, and cached locally so the vault list can show it while locked. A user MAY also set an optional **public label**, stored in plaintext ([05](05-vault-format.md) §2.1), so that a new device can show a name before the first unlock. The UI MUST state that the label is visible to the storage provider. |
| FR-V-06 | A user MUST be able to see vault statistics: logical size, stored size, file and folder counts, recycle bin size, version history size, number of objects, migration progress. |
| FR-V-07 | A user MUST be able to remove a vault from a client without deleting it. Deleting a vault's storage is a separate, explicit, confirmed action. |

### 4.2 Unlocking and keys

| ID | Requirement |
|----|-------------|
| FR-K-01 | A vault MUST be unlockable with a password (Argon2id). |
| FR-K-02 | Vault creation MUST offer to generate a recovery key (24 words). The user MAY skip it after an explicit warning. |
| FR-K-03 | A user MUST be able to add a passkey unlock (WebAuthn PRF extension), if the authenticator supports PRF. (Not possible in any app today: [10](10-web-app.md) §8.) |
| FR-K-04 | On macOS, a user MUST be able to remember a vault's key in the Keychain, protected by Touch ID or the login password. On Windows, protected by Windows Hello ([16](16-windows-app.md) §4.2). |
| FR-K-05 | A user MUST be able to list, add and remove unlock methods (key slots). Removing the last remaining slot MUST be refused. |
| FR-K-06 | A user MUST be able to change a password. This MUST write the new slot before deleting the old one. |
| FR-K-07 | A user MUST be able to rotate the vault master key (new key epoch). All data is then re-encrypted in the background ([09](09-maintenance.md)). |

### 4.3 Files and folders

| ID | Requirement |
|----|-------------|
| FR-F-01 | Create, rename, move and delete folders and files; copy files and folders (copies deduplicate). |
| FR-F-02 | Upload files and whole folder trees; download files and folders (folders as a streamed ZIP on web). |
| FR-F-03 | Read any byte range of a file without downloading the whole file (streaming previews, Finder on-demand reads). |
| FR-F-04 | Files up to at least 1 TiB; folders with at least 100 000 direct children; vaults with at least 1 M nodes and 10 TB. |
| FR-F-05 | Keep file attributes: modification time, creation time, POSIX mode bits (optional), and an extensible attribute map (for example macOS Finder tags in a later version). |
| FR-F-06 | Names: any Unicode except `/` and NUL, not `.` or `..`, at most 255 UTF-8 bytes after NFC normalization. Names are case-preserving; two siblings whose names differ only by case are treated as a conflict ([08](08-file-operations.md)). Names written by other clients are not trusted: see [06](06-index-and-wal.md) §10. |
| FR-F-07 | Empty folders and empty files MUST be supported. |
| FR-F-08 | Search by name (substring, or pattern with `*` and `?` for the whole name; case- and diacritic-insensitive) across the whole vault, client-side. |

### 4.4 Recycle bin

| ID | Requirement |
|----|-------------|
| FR-R-01 | Deleting a file or folder MUST move it to the recycle bin. Folders keep their content. |
| FR-R-02 | The recycle bin MUST list deleted items with original path, deletion date, size and deleting device. |
| FR-R-03 | A user MUST be able to restore an item to its original location, or to a chosen folder. Name clashes are resolved by renaming ("name (restored).ext"). If the original parent no longer exists, the UI MUST offer to restore to the vault root or to recreate the path. |
| FR-R-04 | A user MUST be able to permanently delete selected items, or empty the whole recycle bin (confirmed). |
| FR-R-05 | A vault setting `trash.retention_days` (default 30, `0` = keep forever) MUST purge older items automatically during maintenance. |
| FR-R-06 | Permanently deleted data MUST become unrecoverable from the vault once garbage collection has run and the grace period has passed. The UI MUST state that copies may remain in the storage provider's own version history. |

### 4.5 File versions

| ID | Requirement |
|----|-------------|
| FR-H-01 | Overwriting a file MUST keep the previous content as a version. |
| FR-H-02 | A user MUST be able to list a file's versions (date, size, device) and preview, download or restore any version. Restoring creates a new current version; it does not delete newer ones. |
| FR-H-03 | Retention settings: `versions.max_count` (default 20) and `versions.max_age_days` (default 90). A version is removed when it violates either limit and is not the current version. `0` means unlimited. |
| FR-H-04 | A user MUST be able to delete a specific version, or all non-current versions of a file or folder tree. |
| FR-H-05 | Concurrent edits from different devices MUST be kept as separate versions and flagged as a conflict ([06](06-index-and-wal.md)). |

### 4.6 Sync and multi-device

| ID | Requirement |
|----|-------------|
| FR-S-01 | Several devices MUST be able to read and write the same vault at the same time without a lock. |
| FR-S-02 | Changes from other devices MUST appear without reopening the vault (polling; change notifications where the backend offers them). |
| FR-S-03 | Conflicts (concurrent edit, concurrent rename into the same name, concurrent moves forming a cycle) MUST be resolved deterministically. All devices reach the same state, and no content is discarded silently. |
| FR-S-04 | A user MUST be able to see the devices that wrote to a vault (name, last activity) and to forget a device. |
| FR-S-05 | Clients SHOULD detect and warn when the storage appears rolled back (older state than previously seen). |

### 4.7 Maintenance

| ID | Requirement |
|----|-------------|
| FR-M-01 | Checkpointing, retention, garbage collection and compaction MUST run automatically in the background on the macOS and Windows apps (with a setting to disable). They MUST be safe to run concurrently on several devices. |
| FR-M-02 | A user MUST be able to start maintenance manually and see its progress. |
| FR-M-03 | Verify: a quick check (every referenced object exists with the expected size) and a full check (download, decrypt and authenticate everything). |
| FR-M-04 | Migration: when the target suite or key epoch changes, all objects MUST be rewritten incrementally; the vault stays usable; progress is shown; the job resumes after interruption. |

### 4.8 Applications

| ID | Requirement |
|----|-------------|
| FR-A-01 | Web app: browse, search, preview and download, with decryption only in the browser, usable on a phone. It MUST NOT change a vault. |
| FR-A-02 | Web app: in-browser previews of images, PDF, text and code, audio and video. |
| FR-A-03 | Web app: installable (PWA). |
| FR-A-04 | Web app: folder download as ZIP. |
| FR-A-05 | Server: gives read access to the encrypted objects of the vaults in configured folders, and serves the web app. It MUST NOT be able to write to a vault, and never sees keys or plaintext. |
| FR-A-06 | macOS: each unlocked vault appears in Finder as a File Provider location; files download on demand; changes upload automatically. |
| FR-A-07 | macOS: a menu bar app to add, create, unlock and lock vaults, and to show sync and maintenance status. |
| FR-A-08 | Windows: each unlocked vault appears in File Explorer as a Cloud Files sync root; files download on demand; changes upload automatically; deleting in Explorer moves items to the vault's recycle bin. |
| FR-A-09 | Windows: an app to add, create, unlock and lock vaults, browse them, manage the recycle bin, versions and settings. |
| FR-A-10 | macOS and CLI: an optional full encrypted copy of a vault on the device, usable for reading and writing while the storage cannot be reached, and synchronized with it afterwards ([06](06-index-and-wal.md) §13). |

## 5. Non-functional requirements

| ID | Requirement |
|----|-------------|
| NFR-SEC-01 | Only well-reviewed primitives from audited libraries (RustCrypto, `ring`/`aws-lc-rs`, Web Crypto, CryptoKit). No home-made primitives. |
| NFR-SEC-02 | Secrets MUST be zeroized when no longer needed (Rust `zeroize`); keys MUST never be written to logs, crash reports or unencrypted caches. |
| NFR-SEC-03 | Every byte read from storage MUST be authenticated before use; parsers MUST be fuzzed. |
| NFR-SEC-04 | The web app MUST run with a strict Content Security Policy and without third-party scripts at runtime. |
| NFR-REL-01 | No object is ever modified in place. A crash at any point leaves the vault readable at its last committed state ([08](08-file-operations.md) §9). |
| NFR-REL-02 | A failing or slow backend MUST never corrupt the vault; operations retry with exponential backoff and resume. |
| NFR-CLOUD-01 | Object count and size suit sync services: default pack size 32 MiB; about 1 300 objects per pack directory at 10 TB (about 320 000 packs over 256 shard directories); object names are short, lowercase, ASCII. |
| NFR-PERF-01 | Native: encrypt and upload at ≥ 300 MB/s on Apple silicon with a local backend; open (unlock + load root folder) a 1 M-file vault in < 3 s with a warm cache. |
| NFR-PERF-02 | Web (WASM): encrypt at ≥ 80 MB/s in desktop Chromium; list a 10 000-entry folder in < 500 ms; video previews start in < 1 s on a LAN. |
| NFR-PERF-03 | Unlock (Argon2id) takes 0.5–2 s on the device that created the slot. |
| NFR-MEM-01 | Memory use MUST not grow with vault size. The index loads lazily, by page; the web app works with a 1 M-file vault within a 512 MiB tab budget. |
| NFR-COMP-01 | Browsers: the latest two versions of Chrome, Edge, Firefox and Safari. macOS 15 or later on Apple silicon and Intel. Windows 10 2004 or later (Windows 11 recommended) on x64 and ARM64. |
| NFR-A11Y-01 | Web, macOS and Windows UIs meet WCAG 2.2 AA; full keyboard navigation. |
| NFR-I18N-01 | UI strings externalized; English first. |
| NFR-OSS-01 | MIT license for the whole project (core, server, web app, macOS and Windows apps); reproducible builds for the web app and the server. |
