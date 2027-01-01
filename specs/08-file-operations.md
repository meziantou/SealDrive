# 08 — File operations

This document describes how the engine turns user actions into chunks, packs and operations. Op semantics are in [06](06-index-and-wal.md) §4.

## 1. Transactions

Every user action becomes one transaction (one atomic log segment, possibly in several parts). Bulk actions are batched:

| Action | Transaction size |
|--------|------------------|
| Rename, move, create folder, trash, restore, purge | One transaction per user action (any number of selected items). The folders of an upload are created together, before its files, by up to 1 000. |
| Upload of many files | Files of at most 1 MiB are committed in groups of at most 256 files and 4 MiB. The other files are committed one by one. A file becomes visible when its group commits. If a group can't be saved, its files are saved one by one, so that one bad file stops only itself. |
| Copy of a large tree | Split into transactions of ≤ 50 000 nodes; the destination folder is created in the first one. |

## 2. Chunking

- **Algorithm:** FastCDC (Xia et al., 2016/2020) with normalized chunking level 2.
- **Parameters:** min 512 KiB, average 1 MiB, max 8 MiB. Files smaller than the minimum are one chunk. Empty files have zero chunks.
- **Keyed gear table:** the 256 × u64 gear table is `HKDF-Expand(PRK_d, "SealDrive/v1/cdc-gear", 2048)` read as little-endian u64 values ([04](04-cryptography.md) §2). Chunk boundaries therefore depend on a secret, so an attacker cannot predict them for a known file.
- **Chunk ID:** `HMAC-SHA-256(K_chunk_d, chunk)`.
- With `dedup.enabled = false`, chunk IDs are still computed for integrity, but the writer skips reuse from storage. Identical chunks within the same transaction still share one upload.

## 3. Write path

### 3.1 Upload a new file or a new version

```
for each source file (streamed, never fully in memory):
    chunk_list = []
    for chunk in fastcdc(source):
        id = hmac(K_chunk, chunk)
        chunk_list.push((id, len(chunk)))
        if txn.has_pending_or_verified(id, data_chunk): continue
        if dedup and storage.has_authenticated_copy(id, data_chunk): continue
        payload, codec = maybe_zstd(chunk, level = compression.level)
        packer.add_blob(type = data_chunk, id, codec, payload)    // seals and uploads full packs in the background
    content = inline(chunk_list) if len ≤ 64
              else split into chunk-list blobs of ≤ 65 536 entries, each added to the packer (deduplicated by list id)
    ops += CreateNode (new file) | nothing (existing file)
    ops += AddVersion { version_id = random, size, mtime, content, based_on = current version (if any), make_current = true }
packer.seal_and_upload_open_pack()
ops = [AddPack…, AddChunkLocations…, RemoveChunkLocations for replaced copies…] ++ ops
publish(ops)                                                      // 06 §5: packs first, then log parts
```

- Deduplication checks **storage**, not just the index or plaintext cache. For each distinct `(chunk_id, blob_type)` try non-removed locations in live, non-condemned packs. Authenticate the blob, check type, length and keyed ID. Apply the same rule to external lists. Headers and successful checks may be reused within this transaction.
- If every eligible copy is missing or damaged, write a new immutable copy from the source. Read back a replacement pack and compare its SHA-256 with the bytes sent before retiring the specific old locations in the same transaction. A transient read failure is not proof of damage: if no copy can be confirmed, fail and retry rather than retire locations.
- With `writes.verify`, every pack of content is read back and compared in the same way before the operations that use it are published. If one differs, the transaction fails and nothing is published; the pack is an orphan, if it was stored at all. It costs one more read of all that is added. An offline copy checks what it writes, then what it sends ([06](06-index-and-wal.md) §13). Log parts are not read back.
- For data blobs of at least 64 KiB, try compressing four 2 KiB samples spread across the chunk. If that sample does not shrink, store the chunk raw. Otherwise the normal savings threshold applies. This changes neither chunk IDs nor the available codecs.
- An interrupted or failed write invalidates the batch. Start again from the source; do not finish the partial file. Recheck long-running transactions as described in [06](06-index-and-wal.md) §12.
- **A source that changes while it is read** would give a version that never existed. The client compares its size and modification time before and after, and the number of bytes read, before it publishes anything. On a difference, nothing is saved (`SourceChanged`).
- `mtime` comes from the source (`File.lastModified` on web; file metadata on macOS). `btime` is set at creation.

### 3.2 Name clash on upload

The UI picks a `WriteOptions.on_conflict` policy when the target folder already has an Active node with the same `name_key`:

| Policy | Effect |
|--------|--------|
| `NewVersion` (default for files, "Replace") | `AddVersion` on the existing file. The old content stays in version history. |
| `KeepBoth` | New node named `stem (1).ext` (next free number). |
| `Skip` | Nothing. |
| `Fail` | Error `NameConflict` (API default). |

Uploading a folder over an existing folder merges the trees, applying the policy to each file. Skipped files
do not count as uploads. Generated names (including copies, restores and conflicts) keep the suffix within
255 UTF-8 bytes by shortening the stem at a character boundary, preserving the extension when it fits.

### 3.3 Packer

- One open pack per writer task. Blobs are encrypted as they arrive (`nonce(1, i)`), and the ciphertext is streamed to a temporary buffer (memory on web, a temp file natively).
- Sealing: write the directory and footer, pad to `padme(len)`, then `put_stream` to `packs/<xx>/<object_id>`.
- A failed pack upload is retried. If the transaction is abandoned, the pack is an orphan, which garbage collection removes ([09](09-maintenance.md) §4).

## 4. Read path

```
read_at(version, offset, len):
    entries = chunk list (inline, or by loading the chunk-list blobs that cover the range: binary search on bytes_covered)
    for each chunk overlapping [offset, offset+len):
        loc = pick location (cached pack first, then any present and non-condemned)
        ct = backend.get_range(pack, loc.offset, loc.ct_len)       // through the object cache
        plain = aead_open(object_key(pack), nonce(1, loc.blob_index), ct, AAD)
        payload = decompress(plain)
        assert hmac(K_chunk, payload) == chunk_id                    // constant time
        copy the needed slice
    prefetch the next 2–8 chunks when access is sequential
```

If no location can be used, try those that a compaction has retired, while their packs are still there: the pack that replaced them can be damaged, or not have arrived yet.

**Blob index.** The nonce needs the blob's index in its pack. `ChunkLocation` stores the offset, and the blob index is derived by the writer. To avoid a directory fetch on every read, `AddChunkLocations` entries carry the blob index:

`[chunk_id, blob_type, offset, ct_len, plain_len, blob_index]` (and `ChunkLocation` field `6: uint blob_index`).

The object key depends on the pack's header (salt, suite, epoch). Readers fetch and cache the 48-byte header of each pack they read from (one extra small range read per pack, cached for the session and in the object cache).

Validate every external list's entry count and covered bytes. Sum lengths with checked arithmetic and require the total to match the version's size. Cached chunks must also match the requested length.

Errors:

| Error | Meaning | UI |
|-------|---------|----|
| `ContentPending` | Pack not present yet | "Waiting for sync" |
| `IntegrityError` | Authentication or chunk-ID mismatch | "File damaged"; try other locations of the chunk first |
| `StorageUnavailable` | Backend down | Retry |

## 5. Tree operations

| User action | Ops | Notes |
|-------------|-----|-------|
| Create folder | `CreateNode(kind=folder)` | Name clash with an Active sibling → `NameConflict`, or auto-number in the UI. |
| Rename | `SetPlacement(node, same parent, new name)` | |
| Move | `SetPlacement(node, new parent, name)` | Refuse moving a folder into its own subtree (checked in the current view; concurrent cases are handled by the cycle rule in [06](06-index-and-wal.md) §10). |
| Copy file | `CreateNode` + `AddVersion` reusing the same content (chunk list) | Authenticate the stored content first. No data upload. |
| Copy folder | Recursive `CreateNode` / `AddVersion` | Copies only current versions; history is not copied. |
| Edit attributes | `SetAttrs` | |

## 6. Recycle bin

### 6.1 Delete (move to bin)

`SetLifecycle(node, Trashed, TrashInfo { original_parent, original_name, original_path_hint, size_estimate, item_count })`

- Only the selected nodes get an explicit Trashed state. Their descendants keep `Active` and are implicitly trashed (and so are restored together).
- `original_path_hint` (the path at deletion time) and `size_estimate`/`item_count` are computed by the deleting client, for display only.
- The placement register is not changed: the node stays under its parent, hidden from normal listings.

### 6.2 List the bin

Read the `T` range (newest first). Each entry shows name, original path, deletion date (`Ts.hlc`), deleting device and size estimate. The user can open a trashed folder to browse, preview or restore individual items inside it.

### 6.3 Restore

| Case | Ops |
|------|-----|
| Explicitly trashed node, original parent Active | `SetLifecycle(Active)`; if the name now clashes, also `SetPlacement(original parent, "stem (restored).ext")`. |
| Original parent trashed or purged | UI asks: restore to the root, to a chosen folder, or recreate the original path (creates missing folders with `CreateNode`). Then `SetPlacement` + `SetLifecycle(Active)`. |
| Item inside a trashed folder | `SetPlacement(item, target folder, name)`. The item is Active itself, so it becomes visible as soon as it has an Active parent. |

### 6.4 Permanent deletion

- Delete from the bin: `SetLifecycle(node, Purged)` for each selected node (explicitly trashed, or inside a trashed folder).
- Empty the bin: `SetLifecycle(Purged)` for every `T` entry, in one transaction (split into parts if large).
- Auto-purge: maintenance purges entries older than `trash.retention_days` ([09](09-maintenance.md) §3).
- After purge, the nodes disappear from every view. Their data stays in storage until garbage collection deletes the packs after the grace period. If another device edited a purged file concurrently, the file comes back to the bin ([06](06-index-and-wal.md) §10).

## 7. File versions

| Action | Ops |
|--------|-----|
| Overwrite (upload, save from Finder) | `AddVersion(make_current = true, based_on = previous current)` |
| List versions | `V` range of the node; removed ones are hidden. |
| Restore version *v* | `AddVersion(new version_id, content = v.content, size/mtime of v, based_on = current, make_current = true)`. History stays linear and newer versions are kept. |
| Delete one version | `RemoveVersion(v)`. The current version cannot be deleted (delete the file instead). |
| Delete all old versions of a file or tree | `RemoveVersion` for every non-current version, except the newest `N − 1` when the user keeps `N` versions. Files with an unresolved conflict are skipped and reported; items in the recycle bin are not touched. |
| Resolve a conflict | While a conflict is unresolved, the user picks the current version or a live conflicting branch tip to keep: it is made current (if needed) and the other conflicting versions get `AckConflict`, or are removed, or are saved as a separate file (`KeepBoth` → `CreateNode` reusing the content). |

Before publishing a copy, a restored version or a new version for conflict resolution, verify that the destination is active or created by this transaction and that all referenced lists and chunks are readable from storage. A warm cache is not evidence that another device can restore the result.

## 8. Key slot operations

Key slots live in `keys/`, outside the index. Every change is add-then-remove:

| Action | Steps |
|--------|-------|
| Add slot (password, recovery, passkey) | Vault unlocked → build, parse and unwrap the slot with the derived wrapping key → `put keys/<new_slot_id>.key` → read back and require identical bytes. |
| Change password | Add the new password slot (as above, verified) → `delete` the old slot. |
| Remove slot | Refuse if no other slot is known to work: one that is damaged, or that is no longer in the storage, does not count (§8.1 of [09](09-maintenance.md)). Confirm (and require re-authentication with another slot). `delete keys/<slot_id>.key`. |
| Rotate master key | See [09](09-maintenance.md) §6. |

If a later step fails, nothing is left half done: a new slot whose label can't be saved is removed again, and when the old slot can't be deleted the user is told that the old password still works.

Slot labels live inside the wrapped bundle. A label change rewrites the slot (add-then-remove).

## 9. Crash safety and the local journal

After uploading packs and before publishing any log part, the engine saves the part IDs and their encrypted bytes at `vault/<vault_id>/journal/<txn_id>` in the device's local store. This journal is **not** a copy of the source files or a general offline upload queue.

| Crash or failure point | State in storage | Recovery on restart |
|-------------------------|------------------|---------------------|
| Before the journal is saved | no committed change, possibly orphan packs | Retry the upload from the source. Unreferenced packs can be collected after `G`. |
| Journal saved but not all parts uploaded | incomplete transaction (invisible to readers) | Validate the transaction and publish the missing or torn parts with the same IDs and ciphertext. |
| Journal can't be written | no committed change | Remove what was written of it: the change is not made later. If that fails too, the outcome is unknown. |
| Journal can't be deleted after the change was published | committed | The save succeeds: it must not be made again. The next sync finds the change published and deletes the entry. |
| All parts uploaded | committed | Compare the stored parts with the journal. Persist local rollback evidence before removing the entry; no write access to storage is needed for an exact match. |
| Already incorporated into a checkpoint | committed, possibly with expired log IDs | Recognize inclusion by part IDs or an authenticated device sequence receipt ([06](06-index-and-wal.md) §9). Clear the entry without republishing pruned changes. |
| During checkpoint creation | partial or no checkpoint | Ignored by readers; maintenance retries later. |
| During deletions (GC) | some objects deleted | GC is idempotent; the next run continues. |
| First log upload refused for lack of permission | no committed change | Remove the new entry. A change explicitly refused before publication is not retried later. If the entry can't be removed, the outcome is unknown. |

**Outcome unknown.** A save that fails after its journal entry is written (a part upload failed, possibly after being stored, or the local state could not be saved, or a refused change stays in the journal) is not undone: recovery publishes it later. The error keeps its kind (for example `Unavailable`) and its message says that the change may still be applied; `Error::is_outcome_unknown` tells it apart. Clients should not repeat such a save blindly: it could be made twice.

**Late recovery.** On unlock and sync, first load a fresh storage view. Authenticate every journal part and check the transaction ID, device, sequence, timestamp, part count and ordering. Before completing publication check the active destinations, uploaded pack sizes and contents, shared chunks, external lists and complete file lengths. Never publish an interrupted version over a file that has since been purged.

Keep unsafe entries under `vault/<vault_id>/recovery/<txn_id>` instead of discarding them. A failed publication can also remain in the active journal. Sync reports `recovery_pending` and `recovery_error`; a replay failure need not prevent reading the vault. Pending saves block checkpointing, destructive maintenance, migration and key rotation on this device.

Other devices cannot see these entries and may collect unreferenced packs. Keep the affected device's local state and the original files. Restore missing objects from a backup and sync on that device to retry. Missing bytes cannot be reconstructed from a log, and an invalid entry or a permanently removed destination may remain unresolved.

## 10. Changes made in an offline copy

With an offline copy ([06](06-index-and-wal.md) §13), the operations of this document work without the storage, and are durable once stored in the copy. The local journal protects the write to the copy; the `pending` markers protect the way to the storage. A chunk whose only location is in a pack that was not copied yet can't be checked while offline: the content is stored again instead of being reused, and the old location is kept.
