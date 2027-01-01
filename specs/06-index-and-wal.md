# 06 — Index and write-ahead log

The **index** is the vault's metadata database: the file tree, versions, chunk locations, packs, settings and devices. It is stored only as immutable objects:

- **Log segments** (`logs/`): the write-ahead log. Each one holds one transaction of operations from one device. Publishing a log segment is the commit point.
- **Checkpoints** (`checkpoints/`): a snapshot of the whole state as a copy-on-write B+tree whose pages are blobs in packs. A checkpoint lets clients avoid replaying all logs, and lets old logs be deleted.

The state is a **CRDT**: the vault state is a pure function of the *set* of applied operations, whatever their order and however often each one is applied. This is what makes lock-free multi-writer use and eventually consistent sync safe.

## 1. Timestamps

### 1.1 Hybrid Logical Clock

`hlc: u64 = (unix_ms << 16) | logical` (48 bits of milliseconds, 16-bit counter).

Each device keeps `last_hlc` in its local store:

```
now():      pt = wall_clock_ms() << 16
            last_hlc = max(last_hlc + 1, pt)
            return last_hlc
observe(h): last_hlc = max(last_hlc, h)       // for every hlc read from other devices' logs and checkpoints
```

A device whose wall clock is behind still produces timestamps after everything it has seen.

### 1.2 Total order

`Ts = (hlc, device_id)`, compared by `hlc` first, then by `device_id` as bytes. Every register update carries a `Ts`. Two different updates never share a `Ts`, because a device never issues the same `hlc` twice.

**Clock-skew rule.** When a client sees a `Ts` more than 24 h ahead of its own clock, it emits a `ClockSkewDetected` warning naming the device. The CRDT still accepts the value (rejecting it would make the result depend on the reader). Later changes of any device get later dates, so one wrong clock moves the dates of the whole vault: maintenance decides on ages with the day when it first saw them ([09](09-maintenance.md) §3).

## 2. State model

### 2.1 Records

The state is a sorted key-value map. Keys start with a one-byte ASCII table tag. Integers inside keys are big-endian, so that byte order equals numeric order.

| Tag | Key | Value | Kind |
|-----|-----|-------|------|
| `N` | `N ‖ node_id(16)` | `NodeRecord` | primary |
| `D` | `D ‖ parent_id(16) ‖ name_key ‖ 0x00 ‖ node_id(16)` | `DirEntry` | derived from `N` |
| `V` | `V ‖ node_id(16) ‖ version_id(16)` | `VersionRecord` | primary |
| `C` | `C ‖ chunk_id(32) ‖ pack_id(16)` | `ChunkLocation` | primary |
| `P` | `P ‖ pack_id(16)` | `PackRecord` | primary |
| `T` | `T ‖ trashed_hlc(u64) ‖ node_id(16)` | `TrashEntry` | derived from `N` |
| `X` | `X ‖ device_id(16)` | `DeviceRecord` | primary |
| `S` | `S ‖ utf8(setting_key)` | `SettingRecord` | primary |
| `O` | `O ‖ object_id(16)` | `OrphanRecord` | primary |

`name_key = UTF-8(casefold(NFC(name)))` with Unicode default full case folding. Case-insensitive duplicates are therefore adjacent, and a folder listing comes out in a stable order.

Derived records are recomputed whenever the primary record they come from changes. They exist so that listing a folder or the recycle bin reads a contiguous key range.

The root folder has `node_id = 00…00` and is implicit: it always exists, is always Active, and has no placement.

### 2.2 Value schemas (CBOR)

```
Ts = [uint hlc, bstr .size 16 device_id]

NodeRecord = {
  1: uint,                          ; kind: 1 folder, 2 file (immutable; absent while only partial ops are known)
  2: Ts,                            ; created
  3: [bstr .size 16, tstr, Ts],     ; placement register: [parent_id, name (NFC), ts]
  4: Lifecycle,                     ; lifecycle register (plain LWW over all lifecycle ops, for older readers)
  ? 5: [bstr .size 16, Ts],         ; current-version register (files)
  6: [Attrs, Ts],                   ; attributes register
  ? 7: Lifecycle,                   ; live register: LWW over Active / Trashed only
  ? 8: Lifecycle                    ; purge register: the Purged op with the highest (bound, ts)
}
Lifecycle = [0, Ts]                                              ; Active
          / [1, Ts, TrashInfo]                                   ; Trashed (explicitly)
          / [2, Ts, ? Ts observed]                               ; Purged; observed = live ts it deleted
TrashInfo = { 1: bstr .size 16 original_parent, 2: tstr original_name, 3: tstr original_path_hint,
              4: uint size_estimate, 5: uint item_count }
Attrs = { ? 1: int mtime_ms, ? 2: int btime_ms, ? 3: uint mode, ? 4: { * tstr => bstr } ext }

VersionRecord = {
  1: Ts,                            ; created
  2: uint,                          ; size (bytes)
  3: int,                           ; mtime_ms of the content
  4: Content,
  ? 5: bstr .size 16,               ; based_on: version the writer started from (conflict detection)
  ? 6: Ts,                          ; removed (tombstone); present ⇒ version deleted
  ? 7: Ts                           ; conflict acknowledged by the user
}
Content = [0, [* [bstr .size 32, uint]]]                         ; inline chunk list (≤ 64 entries)
        / [1, [* [bstr .size 32, uint, uint]]]                   ; chunk-list blobs: [list_id, entry_count, bytes_covered]

ChunkLocation = {
  1: uint,                          ; blob_type (1 data chunk, 2 chunk list)
  2: uint,                          ; offset in pack
  3: uint,                          ; ct length
  4: uint,                          ; plaintext length (decompressed payload)
  ? 5: Ts,                          ; removed (tombstone): the blob in this pack must no longer be used
  6: uint                           ; blob index in the pack (needed for the nonce)
}

PackRecord = {
  1: uint,                          ; object size
  2: Ts,                            ; added
  ? 3: Ts,                          ; condemned register (absent = live)
  ? 4: Ts,                          ; uncondemned register (LWW against 3)
  ? 5: Ts,                          ; forgotten: deleted from storage (tombstone)
  6: uint,                          ; suite_id of the pack (migration progress without reading headers)
  7: uint                           ; key_epoch of the pack
}

DeviceRecord = {
  ? 1: [tstr, Ts],                  ; name register
  ? 2: Ts,                          ; first_seen
  ? 3: Ts,                          ; last_seen
  4: uint,                          ; last_checkpoint_generation_seen
  ? 5: Ts,                          ; forgotten
  ? 6: [* [uint, uint]]             ; included_sequences: inclusive ranges of complete device_seq values
}
SettingRecord = [any value, Ts]
OrphanRecord = { 1: uint object_type, 2: Ts first_seen }

DirEntry = { 1: tstr name, 2: uint kind, 3: uint size, 4: int mtime_ms, 5: uint lifecycle_state, 6: uint flags }
TrashEntry = { 1: tstr name, 2: tstr original_path_hint, 3: uint size_estimate, 4: uint item_count, 5: bstr .size 16 trashed_by_device }
```

### 2.3 Settings (keys of `S` records)

| Key | Type | Default |
|-----|------|---------|
| `vault.display_name` | text | set at creation |
| `crypto.write_suite` | uint | `1` |
| `required_features.<name>` | bool | absent; one per feature ([02](02-architecture.md) §8) |
| `dedup.enabled` | bool | `true` |
| `writes.verify` | bool | `false`; read content back before publishing it ([08](08-file-operations.md) §3.1) |
| `compression.enabled` | bool | `true` |
| `compression.level` | uint | 3 (1 to 19); zstd level of new chunks |
| `pack.target_size` | uint | 33 554 432 (1 MiB to 256 MiB) |
| `trash.retention_days` | uint | 30 (`0` = forever; at most 36 500) |
| `versions.max_count` | uint | 20 (`0` = unlimited; at most 1 000 000) |
| `versions.max_age_days` | uint | 90 (`0` = unlimited; at most 36 500) |
| `gc.grace_days` | uint | 14 (7 to 3 650) |
| `slots.<slot_id>.check` | text | what the check of the vault expects of this unlock method ([09](09-maintenance.md) §8.1) |
| `compaction.min_live_ratio` | float | 0.5 (0 to 0.8) |
| `maintenance.claim` | map `{device_id, task, until_hlc}` | none (advisory, [09](09-maintenance.md) §1) |
| `stats.*` | maps | written by GC ([09](09-maintenance.md) §9) |

A client refuses to store a value outside these limits, and applies the nearest limit when it reads one (written by an older version). Without them, a huge retention overflows into a short one and purges data, and a huge pack size or ratio makes every maintenance run rewrite the vault.

## 3. Copy-on-write B+tree

- Leaf and internal pages as defined in [05](05-vault-format.md) §8. Pages are immutable blobs in packs; a `PageRef` names the pack, offset, length and page ID.
- A checkpoint names one root page. Writing a new checkpoint rewrites only the pages on paths to changed keys (path copying) and reuses every other page by reference, including pages in packs written by older checkpoints.
- Reading: descend from the root, fetching pages through the object cache. With 64 KiB pages and ~100-byte entries, a 1 M-node / 10 M-chunk vault has about 3 levels. Hot pages (root, upper levels, the current folder) stay in memory. Pages that are close to each other in a pack are read with one range request (at most 1 MiB, with gaps of at most 64 KiB). A native client keeps the encrypted pages of the last index it used in its local store, and authenticates them again each time: an unlock only reads the pages that changed. The headers of the packs are still read from the storage, so an index whose packs are gone is not used.
- **Memtable.** Log operations not included in the current checkpoint are applied to an in-memory sorted overlay. Reads merge overlay and tree. The memtable is rebuilt when the base checkpoint changes and is bounded by the checkpoint triggers (§7).

## 4. Operations

Every op is idempotent and commutative with all others. `apply(op)` merges into the state:

| # | Op | Fields | Apply rule |
|---|----|--------|------------|
| 1 | `CreateNode` | node_id, kind, parent, name, attrs, ts | Create `N` if absent; set `kind` and `created`; merge placement `(parent, name, ts)`, lifecycle `Active@ts`, attrs `@ts` as LWW registers. |
| 2 | `SetPlacement` | node_id, parent, name, ts | LWW merge of the placement register. Used for rename, move, restore, conflict repair. |
| 3 | `SetLifecycle` | node_id, state, trash_info?, ts | Merged into the live register (Active / Trashed, LWW) or the purge register (Purged); see §10 for the effective lifecycle. |
| 4 | `AddVersion` | node_id, version_id, VersionRecord, make_current, ts | Insert `V` (union; an existing record keeps its tombstones). If `make_current`, LWW merge current-version register `(version_id, ts)`. |
| 5 | `RemoveVersion` | node_id, version_id, ts | Set tombstone `V.6 = max(existing, ts)`. Creates a placeholder `V` if the version is not known yet. |
| 6 | `AckConflict` | node_id, version_id, ts | Set `V.7`. |
| 7 | `SetAttrs` | node_id, attrs, ts | LWW merge of attrs register (whole map). |
| 8 | `AddPack` | pack_id, size, suite_id, key_epoch, ts | Insert `P` if absent. |
| 9 | `AddChunkLocations` | pack_id, [[chunk_id, blob_type, offset, ct_len, plain_len, blob_index]] | Insert `C` records (union). |
| 10 | `RemoveChunkLocations` | pack_id, [chunk_id], ts | Tombstone the `C` records (placeholder if unknown). |
| 11 | `CondemnPack` | pack_id, ts | LWW merge `P.3`. |
| 12 | `UncondemnPack` | pack_id, ts | LWW merge `P.4`. The pack is condemned iff `P.3` exists and (`P.4` absent or `P.3 > P.4`). |
| 13 | `ForgetPack` | pack_id, ts | Set `P.5` (tombstone). |
| 14 | `SetSetting` | key, value, ts | LWW merge `S`. |
| 15 | `SetDevice` | device_id, name, ts | LWW merge name; `last_seen = max`. Every log segment also implicitly updates `last_seen` of its device. |
| 16 | `ForgetDevice` | device_id, ts | Set `X.5`. |
| 17 | `RecordOrphan` | object_id, object_type, ts | Insert `O` if absent (keeps the earliest `first_seen`: merge = min). |
| 18 | `ClearOrphan` | object_id, ts | Remove `O` (the object was deleted, or turned out to be referenced). |

Op encoding: `Op = [uint op_number, ...fields in table order]`. Unknown op numbers make the whole segment unreadable for that client, which then only reads the vault. Adding op types is therefore a **required feature** change ([02](02-architecture.md) §8).

**Register merge.** Keep the value with the greater `Ts`. `Ts` values are unique, so the result does not depend on the order of application.

## 5. Transactions and log segments

A transaction is a list of ops produced by one device that must be applied atomically (for example: create folder + 1 000 files + their versions, or move + rename).

1. A transaction gets a random `txn_id`, a per-device, per-vault `device_seq` and the commit `hlc`. All parts share these values. A `device_seq` is never used twice, whatever becomes of the transaction.
2. It is serialized into one or more log segments (parts) of ≤ 4 MiB each.
3. **Atomicity:** readers apply a transaction only when all `part_count` parts with the same `txn_id` are present and authentic. Parts are uploaded in any order; the transaction is committed once the last one is durable.
4. Each part is an independent object with a random `object_id`. Nothing is ever appended to an existing object.
5. **Ordering inside a transaction:** ops are applied in list order. Across transactions no order is needed (CRDT).

Write order for every transaction (the WAL rule: *data before references, references before deletion*):

```
1. Upload every new pack the ops reference              (put, create-new)
2. Save the encrypted log parts in the local journal
3. Upload every log segment part                        (put, create-new)      ◄── commit
4. Apply locally, persist rollback evidence, then remove the journal entry
5. (later, maintenance only) delete superseded objects after the grace period
```

## 6. Opening and syncing

### 6.1 Choosing the base checkpoint

1. List `checkpoints/`. Fetch and decrypt any checkpoint not seen before (they are small).
2. Order candidates by `(generation, hlc, device_id)`, highest first. The **winner** is the first candidate whose root page can be fetched and authenticated. When a better candidate is not available yet (its pack has not synced), the client uses the next one and retries later. Its view of the vault is **incomplete** until then (§8).
3. If the winner's generation is lower than the highest generation this device has seen before (local store) → raise `RollbackSuspected` (§9).

### 6.2 Applying logs

1. List `logs/`. Logs the winner's state holds are skipped without being downloaded: those in `winner.included_logs` and `winner.retired_logs`, and in the same lists of its ancestors that this device has. The retired list matters when this device's view of storage lags: it may see the winner before the checkpoint that listed a log, and before the deletion of that log. Applying the log again would bring back records the winner pruned (a purged file, for example).
2. Download and decrypt every other log not already applied locally (cache decrypted segment metadata by `object_id`).
3. Group parts by `txn_id`; apply complete transactions to the memtable and record their `device_seq` in `DeviceRecord.6`. Keep incomplete transactions pending, without recording a sequence. A transaction is **abandoned** once it has been incomplete here for at least `G` and its newest part's `hlc` is at least `G` old: it is still not applied, but it no longer blocks checkpoints, maintenance or writes (§8). Its parts are never deleted, nor the packs that the visible ones name ([09](09-maintenance.md) §4.4): if the others arrive after all, it is applied. A device that comes back later finds its save in its local journal and, if the data is gone, keeps the journal entry for recovery ([08](08-file-operations.md) §9).
4. `observe()` every `hlc` seen.
5. Emit change events for the affected nodes and folders.

When a new winner appears (another device checkpointed), the client loads it, rebuilds the memtable from the logs that winner does not include, and diffs the visible folders to emit events.

### 6.3 Polling cost

Listing `logs/` and `checkpoints/` is one or two list calls. Clients remember object IDs already processed and prune checkpoint metadata that is no longer listed. The engine overlaps up to eight independent reads at a time for checkpoints, logs and index traversal. Each tree walk reads a pack's header once; a failed walk does not populate the session header cache. Log application order does not depend on download order.

## 7. Checkpoint creation

Any device MAY create a checkpoint. Triggers (any one):

- more than 10 000 ops in the memtable, or
- more than 256 log segments not included, or
- more than 16 MiB of log data (stored size) not included, or
- more than 24 h since the winner was created and at least one log not included.

After an import the CLI checks these triggers locally. If one fired, it refreshes the storage view and checks again before writing. A failed checkpoint is reported separately: already committed uploads do not need to be repeated.

Algorithm:

1. List storage again (fresh view, required). Determine the winner `W` and the complete transactions not included in it.
2. Starting from `W`'s tree, apply those transactions, then the **pruning rules**:
   - Remove tombstoned `V`, `C`, `P` records whose tombstone is older than `G` (grace period, `gc.grace_days`). Keep known locations in condemned packs until GC can recheck their replacements.
   - Remove `N` records (and their `V`, `D`, `T`) for nodes whose effective state is *Purged* for longer than `G` and whose data is no longer referenced.
   - Remove `X` records forgotten more than `G` ago.
3. Write the changed pages as index-page blobs into new packs. Index-only packs and pages have no `P` or `C` records: they are reachable through retained checkpoints.
4. Build the checkpoint payload: `generation = W.generation + 1`, `parent = W`, `included_logs = (known included logs ∪ applied logs) ∩ logs currently listed`. A transaction's parts are included all together or not at all: a part listed alone is left out. Keep unexpired `retired_logs` at their original timestamps. Only IDs in `W.included_logs` that are now absent are **newly** retired. Do not reintroduce expired IDs from ancestors. Add a `blob_type 4` copy to the last index pack if it fits ([09](09-maintenance.md) §8.4).
5. Upload the index packs, read every page back, reused ones included, then upload the checkpoint object (data before references). If a reused page can't be read any more, start again without reusing any: the state in memory still holds them all. A checkpoint with an unreadable page would replace those that can be used.

Two devices may create a checkpoint of the same generation at the same time. Both are valid; the tie-break makes one the winner. Logs that the winner does not include are not eligible for cleanup ([09](09-maintenance.md) §7), so they are re-applied on top of the winner.

**Base rule.** A new checkpoint MUST be built on the current winner, from a storage listing less than 10 minutes old. A device whose view is incomplete (§8) writes none: its checkpoint would have the generation of the one it can't read, a later time, and win over it, and every change between the two would be lost.

Unresolved local journal recovery also prevents checkpointing. While clock uncertainty defers automatic deletion, a separately requested checkpoint can proceed without age-based pruning.

## 8. Partial availability (sync in progress)

Sync services deliver objects in any order and may expose partially written files.

| Situation | Behaviour |
|-----------|-----------|
| Log segment fails authentication or is truncated, or has an unknown key epoch that no key slot explains ([09](09-maintenance.md) §6.2) | Treat as "not yet available". Retry on later polls. If it still fails after `G`, report it as corrupt in verify and ignore it. |
| Some parts of a transaction missing | Keep it pending; apply when complete. After `G`, treat it as abandoned (§5) and report it. |
| A version references a chunk whose pack is not present | The version is *content-pending*: listing works, reads return `ContentPending`, the UI shows a "syncing" badge. After `G` it is reported as *damaged*. |
| A chunk has several locations | Use any location in a present, non-condemned pack. Prefer the one already cached. |
| Checkpoint root or a page unavailable | Fall back to an older checkpoint (base) plus logs; retry later. |
| Log segment or checkpoint written by a newer version | The vault is read-only until the client is updated ([02](02-architecture.md) §8), even after `G`. The object is never reported as corrupt. |
| Checkpoint object listed as empty | It is not there yet: some programs create a file before its content (a sync client, the web app of earlier versions), and may be stopped in between. Ignored, except one that this session has already read. |
| An op refers to an unknown node (for example `SetPlacement` before `CreateNode`) | Store a partial `N` record without `kind`; it is invisible until `CreateNode` arrives. |

**Incomplete view.** A device's view is incomplete while a listed log, or a checkpoint better than its base, has been unreadable for less than `G`. The device records when it first saw each of them (it may be restarted every day). Until the object can be read, disappears, or is included in the base, or until `G` has passed, checkpoints, maintenance, migration and key rotation are refused with `ContentPending`: what the missing object refers to looks unused. Reading and ordinary changes go on.

## 9. Rollback detection

The local store remembers, per vault: the highest checkpoint generation seen, the last checkpoint used, and the `object_id`s of this device's own committed log segments, also those that a checkpoint has included since. When the device lists storage it raises `RollbackSuspected` if:

- every available checkpoint has a lower generation than the remembered one (no readable checkpoint counts as generation 0: a vault has one from its creation), or
- one of its own committed logs is missing and not included in the winner, or
- the last checkpoint it used is missing, and the winner doesn't descend from it.

The last two are needed because generations alone prove nothing: a storage provider can show each device another branch of the vault, whose generation catches up. A checkpoint, or a log that a checkpoint includes, may be deleted once that checkpoint is older than `G` ([09](09-maintenance.md) §7), so its absence counts until `G` minus one day (clocks differ) after the creation of the checkpoint. A device that was away for longer can't tell a rollback from a cleanup this way. Once noticed, the loss is remembered until the objects are back or the user accepts it, however long that takes. An own log that the winner no longer includes, but that is still in storage, is tracked again like a new one.

**Returning after log cleanup.** For its outstanding log IDs the writer also remembers the transaction sequence. If the ID and its retirement entry are gone, the authenticated winner's `DeviceRecord.6` can still confirm that exact sequence was incorporated. For a change that waits to be published, its `hlc` must also be no later than the device's `last_seen` there: a device whose disk was put back to an earlier state can use a number again, for a later change. Ranges are sorted, disjoint and merged only when adjacent or overlapping. Seeing sequence 12 does not establish that 11 arrived. Missing field 6 on an older checkpoint means no such evidence. The writer advances its sequence counter past observed commits and interrupted local saves. This assumes a single writer per device identity and intact local state; it is not independent proof of freshness.

The UI shows a warning ("This vault looks older than last time. Your sync service may not be up to date, or the storage was restored from a backup.") and offers to accept the current state.

- The check is made again at every sync: the warning goes away by itself when the missing objects come back.
- Until then the device writes no checkpoint and runs no maintenance or migration (`RollbackSuspected`): a checkpoint of the older state would become the newest one and hide the loss, and maintenance would delete data that only looks unused. Ordinary changes are still saved.
- A checkpoint made by a newer version, which the vault's keys authenticate but this one can't decode, explains older ones that are gone: no warning is shown. The device keeps what it remembers, and checks again once it is updated.
- **Accepting** makes the device forget the newer state it remembers, and rebuild its state from the checkpoint and the logs that are really there: what only the missing objects said is gone, and never comes back through this device's next checkpoint. Each device decides for itself.

## 10. Effective view (derived, deterministic)

The UI never shows raw registers. It shows the **effective view**, a deterministic function of the state, so every device displays the same thing.

Clients refuse to write an invalid name (FR-F-06), but a name read from a log may come from a modified client. The view replaces `/` and NUL with `_`, an empty name or `.` with `_`, and `..` with `__`. The operation itself is not rejected: devices would no longer agree on the state. A client that creates local files from vault names maps them to **one valid file name** of its system, resolves collisions between mapped names, and never sends the mapped name back to the vault. On Windows, control characters and `<>:"/\|?*` become `_`, so do trailing dots and spaces, and a device name (`CON`, `NUL`, `COM1`…) gets a leading `_`.

1. **Effective lifecycle** of a node:
   - A purge deletes only what its author saw. A Purged op records `observed`: the later of the live register's ts (Active / Trashed) and the bound of the purge register on its device, so a purge made after seeing an older one (of an item an edit rescued, for example) supersedes it. Its *bound* is `observed`, or its own ts when absent (older clients: plain LWW). The node's register is the purge register when the live register's ts ≤ the purge's bound, else the live register. So a restore (or a new move to the bin) that the purging device had not seen wins over "Empty recycle bin", a purge, or the automatic expiry; a purge made after seeing it still applies. The result depends only on the set of ops. A record from an older checkpoint has only field 4: before applying an op, its value is moved to the live or purge register it belongs to. Limit: a purge of an item that was only implicitly in the bin (inside a trashed folder) is not cancelled by a concurrent restore of that folder.
   - If its lifecycle register is *Purged* and some version has `created > purge ts` → *Trashed* (reason: "restored because it was edited on another device while being deleted").
   - Otherwise, its own register.
   - The same applies **below a purged folder**: a node that has a version with `created > purge ts` of that folder is *Trashed*, not purged, so an edit or a new file made on a device that had not seen the purge is never lost.
   - A node whose own state is Active but which has a Trashed or Purged ancestor is *implicitly* trashed or purged.
2. **Parent resolution.** A node whose placement parent is unknown, purged, or not a folder is attached to the root (shown with the flag "recovered").
3. **Cycles.** Concurrent moves can create a cycle (A moved into B on one device, B into A on another). For each cycle, the node whose placement `Ts` is greatest is attached to the root with its own name and flagged "moved because of a conflict". All other nodes keep their placement.
4. **Name conflicts.** Among Active siblings with the same `name_key`, the one with the smallest placement `Ts` keeps its name. Each other one is shown as `stem (conflict <device name> <YYYY-MM-DD>).ext`, using the date of its placement `Ts`. If that name also clashes, ` 2`, ` 3`… is appended.
5. **Current version.** The current-version register's value, unless that version is removed or unknown. In that case, the non-removed version with the greatest `created`.
6. **Version conflicts.** A file is *in conflict* when there is a non-acknowledged version `v`, not current, that has the same `based_on` as the current version (or as an ancestor of it) and was created by a different device. Ancestors are found by following `based_on` from the current version, so saving again on either device doesn't hide the conflict. The UI lists those versions as "conflicting copy from <device>".
7. **Repair.** When a writable client detects cases 2, 3 or 4, it SHOULD write the repair as ops (`SetPlacement` with the displayed parent and name), so later readers no longer need the rule. Every device computes the same repair, so concurrent repairs agree.

## 11. Invariants

1. A log segment, checkpoint or pack is never modified after creation.
2. An object is referenced only after it is durable (§5).
3. An object is deleted only after (a) it is no longer referenced by the winner state, and (b) the grace period `G` has passed since it became unreferenced ([09](09-maintenance.md)).
4. Applying the same set of complete transactions in any order, any number of times, on any base checkpoint that includes a subset of them, gives the same state.
5. Every write by a device carries a `Ts` greater than everything that device has observed.

## 12. Assumptions

- **Sync delay bound:** any object written to storage becomes visible to every active device within `G` (default 14 days). A writer must **rejoin** when its listing is at least two days old or its clock has gone backwards past the listing time. Older versions allowed a grace period of two days, and a disconnected device may have missed a shorter setting. The minimum grace period is now 7 days: a sync client may upload data files but not the log before the device sleeps, and other devices would delete them as orphans after `G`. It refreshes the view and checks for rollback, unreadable changes and retired keys. A stream that outlives its original listing rechecks its destinations and stored references before publishing, even if a background sync refreshed the view. A stale sync client that pretends to be up to date cannot be detected reliably.
- **Clock sanity:** clock skew affects conflict ordering and age-based deletion. Local elapsed-time observations reduce the risk of premature deletion but are not a trusted time source ([09](09-maintenance.md) §3).

## 13. Offline copies

A native client can keep a full copy of a vault on the device ([07](07-storage-backends.md) §8). The engine then works on the copy, as on any storage: a commit is local and immediate. A separate step, **replication**, exchanges objects with the real storage. The format does not change, and other devices cannot tell the difference.

The copy keeps a *listing*: what the storage held at the last replication. The engine sees this listing plus the objects made here and not sent yet (*pending*), never the raw folder. Deletions made in the storage are therefore seen as such, and rollback detection (§9) works unchanged.

**Replication**, one at a time per copy:

1. Check that the storage answers and has the marker of the same vault. An empty mount point or another vault stops here. If the marker is lost ([05](05-vault-format.md) §2), a key slot or a checkpoint that the copy knows, still in the storage, proves as much, and the marker is written again. The first copy of a vault needs the marker.
2. List and copy the metadata: key slots, labels, logs and checkpoints, *then* list the packs, so that those a listed log needs are listed too. Copy the index packs of the newest checkpoint. An object that the storage has cut short doesn't replace the one of the copy. If the storage has no key slot that can be used, keep those of the copy and tell the user: they may be the last ones. The copy doesn't put them back by itself, as an unlock method that was just removed could come back.
3. Save the new listing, then sync as in §6. If a rollback is suspected, the master key changed, or a newer version changed the vault, stop: nothing is sent or deleted.
4. Forget that a change is pending if the checkpoint includes it: it was sent just before an interruption. The checkpoint lists its logs, or its sequence number counts (§9). For a change of this device, the number only counts if sending its logs was started: what was never sent can't be there. Then repair the other pending changes (below).
5. Send them, one transaction at a time: packs, then log parts. The object stops being pending only once the whole transaction is stored, so a pack collected as an orphan in between is sent again. An incomplete object left by an interrupted attempt is replaced. With `writes.verify`, each pack is read back from the storage before the log parts are sent, also one that an earlier attempt has sent: if it differs, it is deleted, and the change stays pending.
6. Delete from the copy what the storage no longer has, unless the state or a pending change still uses it.

The content packs are copied separately, and the copy can be used before this ends.

**Late changes.** The sync delay bound of §12 does not hold for a copy: its changes can arrive long after `G`. A client MUST check each pending transaction against the merged state before sending it, instead of relying on the rejoin rule:

- *It refers to a chunk whose locations were removed or condemned.* The chunk is stored again, in a new pack, from the copy. The pack that has it is found through the packs' own directories, as the index may have forgotten it.
- *It changes an item that was permanently deleted and forgotten.* The item is created again in the recycle bin, as for any edit that meets a permanent deletion. Its name and parent are saved, encrypted, before the new listing is used.
- *Its data is nowhere any more.* The change stays pending and is reported. It is never sent, as other devices would see a damaged file.

The repair is sent before the changes that need it.

Operations that must see the storage itself (checkpoints, maintenance, migration, verification, key slots, rotation, the public label) are preceded and followed by a replication and run on the storage, as a second device. They fail with `Unavailable` without it.
