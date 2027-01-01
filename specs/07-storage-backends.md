# 07 — Storage backends

## 1. Principles

- A backend stores **opaque, immutable, named objects**. It knows nothing about encryption, packs or the index.
- The engine needs only: create a new object, read it (whole or a byte range), list a prefix, delete. It **never** overwrites or appends.
- Backends may be eventually consistent and may expose partial objects ([06](06-index-and-wal.md) §8 deals with that).
- The trait is implemented in Rust and, for the browser, by a JavaScript adapter that the WASM core calls.

## 2. The `StorageBackend` trait

```rust
#[async_trait]
pub trait StorageBackend: Send + Sync {
    fn capabilities(&self) -> Capabilities;

    /// Create `name` with `data`. MUST NOT replace an existing object.
    /// Returns AlreadyExists if the backend can detect it (create_exclusive capability).
    /// The object becomes visible only when complete (atomic_create capability), or the reader must cope.
    async fn put(&self, name: &ObjectName, data: Bytes) -> Result<(), StorageError>;

    /// Like `put`, then reads the object back. `false` if it differs: nothing may refer to it.
    async fn put_verified(&self, name: &ObjectName, data: Bytes) -> Result<bool, StorageError>;

    /// Streaming variant for large packs (default impl buffers).
    async fn put_stream(&self, name: &ObjectName, len: u64, data: BoxStream<Bytes>) -> Result<(), StorageError>;

    async fn get(&self, name: &ObjectName) -> Result<Bytes, StorageError>;
    async fn get_range(&self, name: &ObjectName, offset: u64, len: u64) -> Result<Bytes, StorageError>;
    async fn head(&self, name: &ObjectName) -> Result<Option<ObjectMeta>, StorageError>;

    /// Lists objects whose name starts with `prefix` ("logs/", "packs/3f/"). Paginated, unordered.
    async fn list(&self, prefix: &str, cursor: Option<String>) -> Result<ListPage, StorageError>;

    /// Deleting a missing object is a success.
    async fn delete(&self, name: &ObjectName) -> Result<(), StorageError>;

    /// Whether objects of a vault are there, even without its marker (default impl lists the prefixes).
    async fn holds_objects(&self) -> Result<bool, StorageError>;

    /// Optional change notifications (local FS watcher, future cloud delta APIs).
    fn watch(&self) -> Option<BoxStream<ChangeHint>> { None }
}

pub struct Capabilities {
    pub create_exclusive: bool,     // put fails with AlreadyExists instead of overwriting
    pub atomic_create: bool,        // readers never see a partial object
    pub range_reads: bool,
    pub strong_list_after_write: bool,
    pub max_object_size: u64,
    pub recommended_concurrency: usize,
}

pub struct ObjectMeta { pub size: u64 }
pub struct ListPage  { pub items: Vec<(ObjectName, ObjectMeta)>, pub next_cursor: Option<String> }

pub enum StorageError {
    NotFound, AlreadyExists, Unavailable { retry_after: Option<Duration> },
    PermissionDenied, QuotaExceeded, InvalidName, TooLarge, Io(String),
}
```

`ObjectName` is validated: `/`-separated segments matching `^[a-z0-9][a-z0-9._-]{0,63}$`, at most 4 segments, no `..`.

**A listing is complete or it fails.** An entry that can't be read (network share cut off, drive with errors) is an error for the whole call, never a shorter list: the engine takes a missing name for a missing object. Only an object deleted during the listing is left out.

**A vault is only created where there is none**: no marker, and no key slot, log, checkpoint or pack either (`holds_objects`). A vault whose marker was lost, or has not been synchronized yet, would otherwise pass for the leftovers of the new one.

**`get` has a limit**: an object longer than any of its kind ([05](05-vault-format.md) §10) is `TooLarge`, and at most one byte more than the limit is read, even if the object grows meanwhile. The engine treats it as a damaged object, not as a problem of the storage. An offline copy does not download it, and is complete without it. In the browser, the download stops at the limit, whatever `Content-Length` says.

**`put` succeeds only when every byte is stored.** A full disk can show up at the last write, or only when the file is flushed: both are checked before the object gets its final name.

The engine does not rely on modification times, ETags or metadata other than size. Many sync services rewrite them.

### 2.1 Engine-side wrapper

Every backend is wrapped by `ResilientBackend`:

- retries `Unavailable` and transient I/O errors with exponential backoff (200 ms → 60 s, jitter), up to a configurable budget;
- bounds concurrency (semaphore);
- checks the size after `put` when `atomic_create` is false (`head` must return the expected size);
- counts bytes and requests for statistics;
- feeds the object cache for `get`/`get_range`.

Because names are random 128-bit IDs, `put` collisions do not happen in practice. On `AlreadyExists` the engine draws a new ID and retries.

## 3. Local folder backend (`LocalFs`, native)

Used by the macOS and Windows apps and the CLI.

### 3.1 Atomic create

```
1. tmp = <root>/tmp/<random>.part
2. write data to tmp, fsync(tmp)                                          // macOS: F_FULLFSYNC, or fsync where unsupported
   // put_verified: read tmp back, and stop here if it differs
3. mkdir -p parent of final name (fsync parent dir on first creation)
4. renameat2/renamex_np(tmp, final, RENAME_NOREPLACE / RENAME_EXCL)   // fails if final exists
   fallback where unavailable: link(tmp, final) + unlink(tmp)            // link fails if final exists
   fallback when link reports that hard links are unsupported (exFAT, some network and cloud drives); any other
   error (disk full, I/O) fails the put:
     create final exclusively, empty, then rename(tmp, final)                // never replaces the object of another writer
5. fsync(directory of final)
```

- `put_verified` must read from the drive, not from the memory of the system. On macOS, the file is written and read with `F_NOCACHE` (a file written without it is still read from memory); on Linux, `POSIX_FADV_DONTNEED` follows the `fsync`. On Windows, the file is read with `FILE_FLAG_NO_BUFFERING`, or normally where that is refused. All are best effort, mostly on network shares. The cache of the drive itself can't be avoided.
- Readers never see a partial object written by this device, except with the last fallback: a crash or a concurrent read can then see an empty one, never a part of it. Readers treat it as not there yet, like an object that a sync client is still downloading; a log is uploaded again from the journal, and maintenance deletes an empty pack like any orphan.
- Leftover `tmp/*.part` files older than 24 h are deleted by maintenance ([09](09-maintenance.md) §7), and when an offline copy is opened.
- On a crash between 2 and 4 the object does not exist and the transaction is not committed. The local journal resumes or cleans up ([08](08-file-operations.md) §9).

**Missing drive.** When a drive or a network share is disconnected, its folder may be gone, or be an empty mount point. If an object can't be found, or before a folder is created, the backend checks that the vault's marker (`sealdrive.json`), or its `keys` folder if the marker is lost, is there; if not, the operation fails with `Unavailable`. It never creates the vault's folder again and never reports an empty vault. A share that is still mounted, but whose server no longer answers (timeout, lost connection, unreachable network), is `Unavailable` too, not an I/O error. Only operations on the marker itself are exempt (creating a vault, looking for one).

### 3.2 Sync-service friendliness

- No file is ever rewritten, so sync services never create "conflicted copy" files of vault objects. If one appears anyway (for example `abc (1)`), its name does not match the layout, so it is ignored and reported in verify.
- Write and fsync whole files before rename. Sync clients upload a file once it is closed, so they see only complete objects in final directories.
- `tmp/` holds short-lived files. The documentation recommends excluding it from sync where the client allows it; syncing it is harmless.
- Deletion uses plain `unlink`. The sync service may move it to its own recycle bin, which is fine.
- Online-only/placeholder files (OneDrive Files On-Demand, iCloud "optimize storage", Dropbox online-only): reading triggers a download. The backend reports `Unavailable` with a retry hint when the OS returns an error for a placeholder that is not yet downloaded.
- `watch()` uses FSEvents (macOS) or `notify` to trigger syncs when other devices' objects arrive.

Capabilities: `create_exclusive = true`, `atomic_create = true` (for this device's writes; objects written by other devices through a sync client may still appear partial), `range_reads = true`, `strong_list_after_write = true`.

## 4. Read-only HTTP backend (web app)

Implemented in JavaScript (`fetch`), in the worker of the web app. It maps onto the server API ([11](11-server.md) §3):

| Trait call | HTTP |
|------------|------|
| `get` / `get_range` | `GET …/objects/{name}` (+ `Range: bytes=a-b`) → `200` / `206` |
| `head` | `HEAD …/objects/{name}` |
| `list` | `GET …/objects?prefix=logs/&cursor=…&limit=5000`, page after page |
| `put`, `delete` | Always `PermissionDenied`, without a request |

- A request is sent up to 3 times in all after a network error, a silent connection (60 s), a `5xx` or a `429` (waiting the `Retry-After` seconds, at most 30 s, or a short backoff). After that, the storage is `Unavailable`.
- If a page of a list fails, the whole list fails.

## 5. Read-only storage

A storage may refuse every write: a read-only share, or the web app. A vault then opens and reads as usual: what an engine would write on its own when it opens a vault (a lost marker, an interrupted save) is skipped.

## 6. Test backends

| Backend | Purpose |
|---------|---------|
| `MemoryBackend` | Unit tests. |
| `FaultBackend<B>` | Wraps a backend and injects failures: error on the n-th call, crash (panic/abort) between steps, partial writes, slow calls. Used for crash-consistency tests ([13](13-testing.md) §4). |
| `SimSyncBackend` | Simulates N replicas of an eventually consistent sync service: each device has its own view; objects propagate with random delays, out of order, sometimes partially; deletions propagate late. Drives multi-writer tests. |

## 7. Future backends (not in v1)

The trait is designed so these need no engine change:

| Backend | Notes |
|---------|-------|
| S3 and compatible (MinIO, R2, B2) | `PutObject` with `If-None-Match: *` (supported by S3 since 2024) → `create_exclusive`; `ListObjectsV2`; range `GetObject`. Strongly consistent. |
| WebDAV (Nextcloud) | `PUT` + `If-None-Match: *`; `PROPFIND` for listing; range `GET`. |
| OneDrive / SharePoint (Graph API) | Upload sessions for large objects, `conflictBehavior=fail`; delta queries for `watch()`. |
| Google Drive API | Names are not unique on Drive: the backend keeps a name → file-ID map, uses `appProperties` for the object name, and treats duplicates as the same object (the first one wins, the others are deleted). |
| Dropbox API | `mode=add, autorename=false`; `list_folder/longpoll` for `watch()`. |
| SFTP | Write to a temp file, then plain SFTPv3 `rename`, which fails if the target exists (the no-replace behaviour needed). Never `posix-rename@openssh.com`, which overwrites. |

## 8. Offline copy backend (`ReplicaBackend`, native)

Wraps another backend and a local folder used only for this ([06](06-index-and-wal.md) §13):

| Path | Content |
|------|---------|
| `objects/` | Encrypted objects, in the layout of `LocalFs`. |
| `listing` | Names and sizes in the storage at the last replication. Replaced atomically. |
| `pending/` | One file per object that the storage doesn't have yet, created *before* the object. That of a log is empty until the log is first sent: the storage can then have it, even if the answer was lost. |
| `carry` | Encrypted names of the items that pending changes were made on. |
| `offline` | Present while the user works offline: every use of the storage fails with `Unavailable`, for all the processes that share the copy. Created and deleted by the applications. |
| `sync.lock`, `listing.lock`, `download.lock` | File locks between the processes that share the copy. |

- `put` writes to the copy only. `list` returns the listing and the pending objects.
- `get` reads the copy, then the storage for an object that is not copied yet. Without it, the result is `Unavailable`.
- `delete` is refused for what the storage has: only a replication removes it.
- **Damage in the copy:** when a pack fails to authenticate or to be read, the engine authenticates the whole pack in the copy, then the one of the storage, and replaces the first by the second. Without the storage, the result is `Unavailable`, with a message about the copy: the content is not lost. A pack that can't be repaired is not tried again before the next replication. Credentials that no slot of the copy accepts are tried on the slots of the storage, and a slot that opens the vault replaces the one of the copy.
- A new copy needs an empty folder, as removing the copy deletes these paths.

Processes that share a copy (the app and its Finder extension) are different devices of the vault, with their own local stores. The local store of a device that uses a copy belongs with the copy: used without it, it would report pending changes as lost.
