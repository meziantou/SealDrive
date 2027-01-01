# 03 — Threat model

## 1. Assets

| Asset | Sensitivity |
|-------|-------------|
| File content | High |
| File and folder names, folder structure | High |
| Individual file sizes, file count, timestamps | Medium–High |
| Version history, recycle bin content | High (same as content) |
| Vault master keys, passwords, recovery phrase, passkey PRF outputs | Critical |
| Which files are accessed and when | Medium |
| Device names | Low–Medium |

## 2. Trust boundaries

- **Trusted:** the client device while a vault is unlocked, the SealDrive code running on it, the OS keychain, the user's authenticator (passkey).
- **Untrusted:** storage providers (cloud drives, object stores, a NAS), whoever can reach the SealDrive server, the network, sync clients, other users of a shared storage account.
- **Partially trusted:** the web server that delivers the web app's code. It cannot read stored data, but it could deliver malicious JavaScript (§5).

## 3. Adversaries

| ID | Adversary | Capabilities |
|----|-----------|-------------|
| A1 | Passive storage observer | Reads every stored object at any time, sees object names, sizes, creation and deletion times, access patterns (for example the provider, a cloud admin, a thief of the disk or backup, or anyone who can reach the SealDrive server: it has no login). |
| A2 | Active storage attacker | A1, plus: modify, delete, truncate, reorder, duplicate, replay old objects, serve different views to different devices, inject crafted objects. |
| A3 | Network attacker | Observes or tampers with traffic. For the web app: mitigated by the VPN, or by TLS (with post-quantum key exchange when it supports it, [04](04-cryptography.md) §9); afterwards equivalent to A1/A2. Over plain HTTP without a VPN, equivalent to A4: it can change the code of the page. |
| A4 | Malicious web-app host | Serves modified front-end code. |
| A5 | Thief of a locked device | Has the local store and caches, but not the password. |
| A6 | Malware on an unlocked device | Out of scope (can read plaintext and keys). |
| A7 | Offline password guesser | Has the key slot files and runs dictionary attacks. Anyone who can reach the SealDrive server can get them (§5.1). |
| A8 | Web site visited by a user | Tries to reach the SealDrive server through the browser of someone who has access to it. |

## 4. Security goals and how they are met

| Goal | Against | Mechanism |
|------|---------|-----------|
| G1 Confidentiality of content | A1–A3, A5 | AES-256-GCM with per-object keys derived from the VMK ([04](04-cryptography.md)). |
| G2 Confidentiality of metadata (names, tree, per-file sizes, file count) | A1–A3 | Metadata lives only inside encrypted index pages and log segments. Content is chunked and packed with other files' chunks. Objects get random names and Padmé padding. **Limit:** a file added alone, or above 1 MiB, has its own packs, so its size shows within about 2 % (§6). |
| G3 Integrity and authenticity of every object | A2 | AEAD with the header, object ID and vault ID as associated data: a modified, truncated, renamed or cross-vault object fails authentication. |
| G4 Integrity of the file tree | A2 | Chunk IDs are a keyed MAC of the plaintext and are checked on every read. Chunk lists and the tree are inside authenticated index data. A blob cannot be swapped for another one. |
| G5 Atomic, crash-safe updates | Crashes, A2 partially | Immutable objects; a transaction commits when all its authenticated log parts are durable ([06](06-index-and-wal.md)). The local journal can retry publication, not recreate missing file bytes. |
| G6 Resistance to password guessing | A7 | Argon2id with 128 MiB memory (minimum at creation, on every device) and a per-slot salt; new passwords have at least 12 characters and are checked against common patterns; the recovery key has 256 bits of entropy. |
| G7 Rollback / freezing detection (best effort) | A2 | Clients remember the highest checkpoint generation, the last checkpoint they used and their own committed log IDs; a regression, including a storage that shows no checkpoint at all or another branch of the vault, raises `RollbackSuspected` ([06](06-index-and-wal.md) §9). A device that never saw the newer state cannot detect it. |
| G8 Key-compromise recovery | Leaked VMK | Rotation changes the write epoch; migration re-encrypts older data ([09](09-maintenance.md) §6.2). Devices stop writing with retired keys once they see the new epoch. Old objects remain valid and the deduplication keys do not change. After a VMK leak, revoke storage access and copy the files to a new vault. |
| G9 Locked device safety | A5 | Caches hold only ciphertext; keys are only in memory (or in a biometric-protected Keychain item on macOS, at the user's choice). |
| G10 No path escape | A malicious or modified client | A name chosen by another client is always one path component where it is shown or exported ([06](06-index-and-wal.md) §10). |

## 5. Web delivery risk (A4)

End-to-end encryption in a web app depends on the code that the server delivers. A malicious or compromised host can deliver code that exfiltrates keys. Mitigations:

1. The server is self-hosted, on a computer that has the vault's folder.
2. The production build emits a SHA-256 manifest and adds Subresource Integrity to the HTML's scripts and stylesheets. Operators can require an Ed25519 signature at service worker installation ([10](10-web-app.md) §9).
3. Use a strict CSP, no third-party scripts and, unless the VPN already protects the traffic, HTTPS.
4. The service worker verifies the app shell at installation and checks cached files before serving them. Updates wait until existing tabs close or the user approves an update from the locked home screen.

These checks detect damaged files and mixed releases. An unsigned manifest does not authenticate a publisher. Even with signing enabled, an origin that replaces the page or the service worker can replace the verifier and its public key. This applies to updates as well as the first load. Use an independently distributed native client if you cannot trust the web host.

### 5.1 The server has no login

The SealDrive server ([11](11-server.md)) is made for a private network or a VPN. **The password of a vault is the only protection of its content**: whoever reaches the server can copy the encrypted vault, then guess the password on their own computer (A7), without the server noticing or limiting anything. It is the same exposure as giving read access to the vault's folder. Consequences:

- The server must not be published on the internet. It listens on the loopback address unless told otherwise.
- The password must resist an offline attack. Argon2id makes each try expensive ([04](04-cryptography.md) §4.1), which does not save a short or common password.
- Changing the password does not help against someone who copied the vault before ([§7](#7-explicit-non-guarantees)).
- Nobody can change or delete a vault through the server: it has no code for it.
- Other web sites (A8) can't use a visitor's browser to read the vaults: the server only answers to the host names it is configured with (which stops DNS rebinding), and sends no CORS header.

## 6. Accepted leakage

What a passive storage observer (A1) can still learn:

| Leak | Detail | Notes |
|------|--------|-------|
| Existence and format of a vault | `sealdrive.json`, magic bytes, directory names | Not hidden by design. |
| Public label, if the user sets one | `labels/*.json` ([05](05-vault-format.md) §2.1) | Optional, off by default; the UI warns that it is visible. |
| Approximate total stored size | Sum of object sizes (Padmé padding: ≤ 12 % overhead, so the true size is known within ~12 %) | |
| Size of single files | A file above 1 MiB, or added alone, is alone in its packs: the size of the new objects gives its size within about 2 %. Small files added together share packs, and only their total shows. | Accepted, and said in the README. |
| Write activity | When objects are created or deleted, how many, and their padded sizes. A large upload creates many packs at once; a rename creates one small log segment. | Mitigation (optional, later): batching writes, cover traffic. |
| Read activity (web app, network share) | Which packs and byte ranges are read, and when. Repeated reads of the same ranges reveal "same file read again". | Local caches reduce it. Full ORAM is out of scope. |
| Object type | Directories `packs/`, `logs/`, `checkpoints/`, `keys/` | Data and index pages share the pack format and are not distinguishable by type. |
| Number of unlock methods | One file per key slot in `keys/` | Slot types (password, passkey, recovery) are visible; passkey slots show the RP ID and credential ID. |
| Number of writers (approx.) | Not directly: log segment names are random. Timing patterns can still hint at several devices. | |
| Small-file vs large-file workloads | Number of blobs per pack is hidden, but compaction and upload patterns can hint at it. | |
| Compressibility of content | Chunks are compressed before encryption, so stored sizes depend on the content. Pack padding hides most of it, but a server also sees the byte ranges that are read, hence the compressed size of single chunks: a hint about the kind of data, or a clue that a known file is stored. Chunks are compressed separately: content from one file never changes the size of another file's chunks. | Accepted. Can be disabled per vault (`compression.enabled = false`), but chunk sizes stay visible in the ranges. |
| Dedup events | Uploading content that already exists creates no pack (only a small log segment). An observer who can make the user store a known file could learn that the user already has it, by watching for missing pack writes. | Accepted for a single-user vault. Can be disabled per vault (`dedup.enabled = false`). |

## 7. Explicit non-guarantees

- **Availability:** the storage provider can delete or withhold data. Keep independent, versioned backups of the complete vault and test restores. A backup of the vault alone does not include interrupted saves held only in a device's journal.
- **Offline copies** ([06](06-index-and-wal.md) §13): a copy is encrypted like the storage, but it is on the device. Someone who takes the device gets the key slots and can guess the password offline (A7), as someone who reads the storage can. Removing an unlock method or rotating the key does not reach a copy that has not been synchronized since: the old password still opens what it contained then. A copy is not a backup: deletions reach it too. Changes made offline exist only on that device until it is unlocked with the storage in reach.
- **Freshness:** a provider that consistently shows an old, valid state to a device that has never seen a newer one cannot be detected. Rollback evidence is device-local. A copied local state gets a new device identity ([02](02-architecture.md) §5), but two clones of a whole system (disk image, virtual machine) can't be told apart: use only one of them as a writer.
- **Forward secrecy:** a stolen VMK decrypts everything written under that epoch, including old copies kept by the provider's version history. Rotation protects only data written after the rotation, plus data that is re-encrypted and whose old copies are really deleted.
- **Revocation without rotation:** changing the password or removing an unlock method only replaces slot objects. Someone with the old password and an old copy of the slot (provider history, backup), or with a device's saved key bundle, still has the current keys and everything written later. Revoking requires a master-key rotation, then migration ([04](04-cryptography.md) §4.4).
- **Secure deletion on the provider:** sync services and object stores may keep deleted objects (version history, backups). Purging removes data from the vault, not from those copies.
- **Traffic analysis resistance** beyond padding.

## 8. Implementation security requirements

| ID | Requirement |
|----|-------------|
| SEC-01 | Decryption failures MUST be reported as integrity errors and MUST NOT reveal partial plaintext. Streaming readers MUST authenticate each segment before releasing it. |
| SEC-02 | Parsers MUST validate every length and count before allocating, cap allocations (for example 64 MiB per blob, 4 MiB per log payload) and reject trailing data. |
| SEC-03 | Untrusted file content MUST never be rendered as active content in the web app's origin (no HTML, no SVG as document, no PDF viewer that runs in the app's origin). See [10](10-web-app.md) §7. |
| SEC-04 | Keys stay inside the WASM worker's memory (web) or in Rust-owned memory (native), zeroized on lock. JavaScript never receives key bytes, except PRF outputs and passwords, which are passed in once and wiped right after. |
| SEC-05 | Random numbers come only from the OS CSPRNG (`getrandom`; `crypto.getRandomValues` in browsers). |
| SEC-06 | Constant-time comparison for MACs and tags. |
| SEC-07 | Dependencies are pinned, audited (`cargo audit`, `cargo vet`, `npm audit`); the crypto dependency set is kept minimal. |
| SEC-08 | Logs and telemetry MUST contain no names, paths, keys or plaintext. Object IDs are allowed. No telemetry by default. |
