# 02 — Architecture

## 1. Overview

```
 Computer (Mac, PC)                                         Phone, another computer
 ┌───────────────────────────────────────────┐              ┌───────────────────────────────┐
 │ macOS app + File Provider, Windows app,   │              │ Web app (React/TS)            │
 │ CLI                                       │              │  page ◄──► worker             │
 │           │                               │              │            sealdrive-core     │
 │ sealdrive-core (native): reads, writes    │              │            (WASM): only reads │
 └───────────┬───────────────────────────────┘              └───────────────┬───────────────┘
             │ files                                                        │ HTTP(S), through a VPN
     ┌───────▼────────────────────────────┐                       ┌─────────▼─────────┐
     │ Vault folder (local, OneDrive,     │ ◄──────only reads──── │ SealDrive         │
     │ iCloud, Dropbox, NAS share…)       │                       │ server (.NET)     │
     └────────────────────────────────────┘                       └───────────────────┘
```

All cryptography, chunking, indexing and conflict resolution happen in one Rust library, `sealdrive-core`. Front-ends call a high-level API. Storage is reached only through the `StorageBackend` trait ([07](07-storage-backends.md)). The server gives the encrypted files of the folder as they are, and does not link the crypto code.

## 2. Repository layout

```
sealdrive/
├── crates/
│   ├── sealdrive-format/      # Byte-level codecs: envelope, pack, log, checkpoint, key slot. No I/O. Fuzzed.
│   ├── sealdrive-crypto/      # Suites, key schedule, AEAD/HKDF/HMAC/Argon2id, CryptoProvider trait, zeroize
│   ├── sealdrive-index/       # CRDT state model, ops, B+tree pages, log application, checkpoint builder
│   ├── sealdrive-storage/     # StorageBackend trait, LocalFs backend, test backends (fault, sim)
│   ├── sealdrive-core/        # Vault engine: unlock, read/write paths, chunker, packer, sync, maintenance, public API
│   ├── sealdrive-wasm/        # wasm-bindgen bindings to read a vault, with a JS-implemented backend (fetch)
│   ├── sealdrive-ffi/         # C ABI for native apps: static library for Swift, DLL for .NET (Windows)
│   └── sealdrive-cli/         # Command-line client: files (ls, stat, put, write, get, rm...) and administration (create, verify, maintenance...)
├── server/                    # ASP.NET Core server (read-only HTTP API, web app), tests; shares no code with the crates
├── web/                       # React + TypeScript + Vite SPA, service worker, PWA manifest
├── apple/                     # Xcode project: macOS app + File Provider extension
├── windows/                   # .NET solution: SealDrive.Kit wrapper, WinUI 3 app + Cloud Files provider, tests
├── spec/                      # This specification + test vectors (JSON)
└── fuzz/                      # cargo-fuzz targets
```

`sealdrive-cli` is for people and scripts that work with the files of a vault, and for administration, testing and debugging. It is also the reference "third client" for interop tests.

## 3. Layers inside the core

| Layer | Responsibility |
|-------|----------------|
| **Crypto** | Suite registry; key derivation; AEAD seal/open of envelope segments; key slot wrap/unwrap. Bulk AEAD goes through a `CryptoProvider` trait, so the WASM build can use Web Crypto if it is faster than pure Rust (decided by benchmark, see [14](14-roadmap.md)). |
| **Format** | Pure encode/decode of all on-disk structures ([05](05-vault-format.md)). No I/O, no keys (takes already-derived keys). |
| **Storage** | `StorageBackend` implementations; retries; request concurrency limits; local encrypted-object cache. |
| **Index** | CRDT registers, operation application, B+tree page reading and copy-on-write writing, derived views (directory entries, trash, conflicts). |
| **Engine** | Vault lifecycle (create, open, unlock, lock); transactions; chunker (FastCDC) and packer; read path with prefetch; sync loop; maintenance scheduler; local journal. |
| **API** | Async, front-end-agnostic facade (below) and change events. |

## 4. Core API (sketch)

All calls are `async`. Errors are typed (`VaultLocked`, `NotFound`, `NameConflict`, `StorageUnavailable`, `IntegrityError`, `Unsupported{feature}` …).

```rust
// Vault lifecycle
Vault::create(backend, CreateOptions { display_name, password, recovery_key: bool, settings }) -> (Vault, Option<RecoveryPhrase>)
Vault::open(backend, LocalStore) -> LockedVault          // reads marker + key slots, no secrets needed
LockedVault::key_slots() -> Vec<KeySlotInfo>             // type, id; label only after unlock
LockedVault::unlock(Credential) -> Vault                 // Password | RecoveryPhrase | PasskeyPrf(bytes) | CachedKeyBundle
Vault::lock(self)

// Browsing
vault.root() -> NodeId
vault.stat(node) -> NodeInfo                             // kind, name, size, times, current version, flags (conflict, pending)
vault.list(folder, ListOptions { cursor, limit, sort }) -> Page<NodeInfo>
vault.resolve_path("/a/b/c.txt") -> NodeId
vault.search(query, SearchOptions) -> Stream<NodeInfo>

// Content
vault.open_read(node, version: Option<VersionId>) -> FileReader      // read_at(offset, len), size()
vault.write_file(parent, name, source: AsyncRead + size hint, WriteOptions { mtime, on_conflict, based_on }) -> NodeId
vault.replace_content(node, source, WriteOptions) -> VersionId

// Tree operations (each one transaction unless batched)
vault.create_folder(parent, name) -> NodeId
vault.rename(node, new_name)
vault.move_node(node, new_parent, new_name: Option)
vault.copy(node, new_parent, new_name) -> NodeId                     // deep copy, dedup: no data upload
vault.batch(|tx| { ... }) -> TxResult                                // several ops in one atomic log segment

// Recycle bin and versions
vault.trash(nodes)
vault.list_trash(ListOptions) -> Page<TrashItem>
vault.restore(node, RestoreTarget::Original | Folder(id))
vault.purge(nodes) / vault.empty_trash()
vault.versions(node) -> Vec<VersionInfo>
vault.restore_version(node, version) -> VersionId
vault.delete_versions(node, VersionSelector)

// Keys and settings
vault.add_key_slot(KeySlotSpec) / remove_key_slot(id) / change_password(old_slot, new)
vault.rotate_master_key()
vault.settings() / set_setting(key, value)
vault.devices() / forget_device(id)

// Sync and maintenance
vault.sync_now() -> SyncReport
vault.events() -> Stream<VaultEvent>        // NodeChanged, FolderChanged, Conflict, SyncState, MaintenanceProgress, RollbackSuspected
vault.run_maintenance(MaintenanceOptions) -> Progress stream
vault.verify(VerifyLevel) -> Progress stream
vault.stats() -> VaultStats
```

## 5. Local store (per device)

Each client keeps a **local store** for each vault, separate from the vault itself:

| Item | Purpose |
|------|---------|
| `device_id`, device display name | Identity of this installation in the vault. A state that was copied (restored from a backup, moved to another computer) gets a new one. |
| Last `device_seq` | Never used twice, also by two sessions of the device that overlap, such as a vault locked during a long import, then unlocked before its end. |
| HLC state | Last issued timestamp, so a backward clock never produces older timestamps. |
| Local journal | Transactions in flight: uploaded packs, pending log segment, source references (for resume and cleanup) — [08](08-file-operations.md) §9. |
| Object cache | Encrypted objects or byte ranges (index pages, recent chunks), LRU, size-capped. Cached data stays encrypted. |
| Applied-log set and high-water marks | IDs of log segments already applied; highest checkpoint generation seen; last checkpoint used; own committed log IDs (rollback detection); key epochs that a newer one replaced. |
| Display name cache | Vault display name, shown while locked. |
| Offline queue | Transactions created offline, waiting to be published. |
| Offline copy | Optional (native clients): every object of the vault, used instead of the storage ([07](07-storage-backends.md) §8). |

Implementations: IndexedDB (web, which only needs the high-water marks), and an SQLite database plus a cache directory in the app group container (macOS). The local store holds no plaintext key material, except the macOS Keychain items described in [12](12-macos-app.md).

## 6. Main data flows

### 6.1 Unlock

1. Read `sealdrive.json`, if it isn't lost ([05](05-vault-format.md) §2), and list `keys/`.
2. Derive a key-encryption key from the credential and unwrap the key bundle ([04](04-cryptography.md) §4).
3. Derive the vault keys from each VMK epoch.
4. List `checkpoints/` and `logs/`, pick the winning checkpoint, fetch its root page, apply pending log segments ([06](06-index-and-wal.md) §6).
5. Emit `SyncState::Ready`. The UI lists the root folder (one or two page fetches).

### 6.2 Upload a file

1. Stream the source through FastCDC → chunks → chunk IDs (HMAC).
2. For each chunk not already in the index (dedup), compress, encrypt as a blob, and append to the open pack.
3. When a pack reaches its target size, seal it and upload it (`put` create-new).
4. When the source is done and its packs are uploaded, add `AddPack`, `AddChunks`, `CreateNode`/`AddVersion` ops to the transaction.
5. Publish the transaction as one log segment: the **commit point**. Apply it locally and emit events.

### 6.3 Read a file range

1. Look up the version's chunk list and binary-search the chunks that cover the range.
2. For each chunk, look up its locations (`C` records) and pick a pack that is present and not condemned.
3. Range-read the blob, decrypt, decompress, and verify the chunk ID (HMAC of the plaintext).
4. Return the bytes and prefetch the next chunks (sequential read detection).

### 6.4 Sync loop

Every *N* seconds (default 30 s; 5 s while the UI is visible; immediately on a backend change notification):
list `logs/` and `checkpoints/` → fetch unseen segments → apply them (CRDT merge) → emit change events → maybe start maintenance.

## 7. Threading and concurrency model

- **Native:** Tokio runtime; CPU work (chunking, hashing, compression, AEAD) on a Rayon pool; a semaphore bounds concurrent backend requests (default 4).
- **WASM:** the core runs single-threaded in one dedicated Web Worker, and only reads.
- The engine serializes **commits** per vault per device (one log segment at a time, in local order). Uploads of packs run in parallel.

## 8. Versioning of the software against the format

| Version | Where | Meaning |
|---------|-------|---------|
| Layout version | `sealdrive.json` `layout` | Directory layout and object naming. Changes only with a new marker file. |
| Envelope version | Byte 4 of every envelope | Binary framing of encrypted objects. |
| Suite ID | Envelope and key slots | Algorithms ([04](04-cryptography.md) §8). |
| Key epoch | Envelope | Which VMK encrypted the object. |
| Index schema version | Checkpoint and log payloads | Record shapes in the B+tree and in ops. |
| Required features | Vault settings `required_features.<name>` | What a client must know before it writes to the vault. |

**A client only reads a vault that a newer version has changed** (`UpdateRequired`). Otherwise it would delete what it doesn't know: cleanup removes what its state doesn't use, and its next checkpoint only holds the records that it understands. It writes no object of any kind and runs no maintenance as soon as it finds one of these:

- a setting `required_features.<name>` that it doesn't know, with a value other than `false`;
- a `crypto.write_suite` that it doesn't implement;
- a log or a checkpoint with a greater envelope version, suite ID or schema version, or one that the vault's keys authenticate but that it can't decode (an unknown operation, for example);
- a marker with a greater `layout`.

It tells the user to update it. It still shows what it can read, from an older checkpoint if needed. It refuses to open a vault where it can't read any checkpoint: the vault would look empty.

**Every change to the storage MUST be backward compatible** (since 1 January 2027): a newer version opens, reads, changes and migrates all the vaults of older ones. The [storage format](../docs/storage-format.md#compatibility) has the rules.

**Rules for newer versions.** In the other direction, installed versions only know the rules above, so:

1. Before a client uses something that an older version would damage, it publishes `required_features.<name> = true`, in a transaction of its own that older versions can read. This includes a new optional field in a record: older versions ignore it, then leave it out of their next checkpoint.
2. Each feature has its own setting. With a single list, two devices that add a feature at the same time would lose one of them.
3. Objects can still arrive from older versions that haven't seen the setting. They are valid, and don't use the feature.
4. `required_features.<name> = false` lets older versions write again. Set it only when nothing in the vault needs the feature any more.
5. A new layout needs a required feature too, published at least `G` before the old marker is deleted: older versions write a lost marker again ([05](05-vault-format.md) §2).

**Limit.** The envelope version and the suite are read before anything is authenticated. Damage in these three bytes of a log or a checkpoint looks like a newer version: the vault stays read-only until that object is restored or deleted by hand. An open session notices a restored one once it is locked and unlocked. Whoever can do this on purpose can also delete the vault.
