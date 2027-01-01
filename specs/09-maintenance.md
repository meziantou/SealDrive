# 09 — Maintenance

Maintenance keeps the vault compact and fast and applies retention policies. All of it goes through the same immutable-object rules as normal writes.

## 1. Principles

- **Maintenance can run on different devices concurrently.** The engine serializes maintenance locally, not across devices. Two devices can produce duplicate compacted copies of the same blobs.
- **Nothing is deleted before the grace period `G`** (`gc.grace_days`, default 14 days, minimum 7) has passed since it became unreferenced. This covers sync delays and devices working on old views ([06](06-index-and-wal.md) §12).
- **Fresh and complete view.** Sync before maintenance, migration or rotation. Require current keys, a vault that no newer version has changed ([02](02-architecture.md) §8), a readable base checkpoint, no suspected rollback, no missing changes still within the sync window ([06](06-index-and-wal.md) §8), no incomplete transactions (abandoned ones excepted, [06](06-index-and-wal.md) §5; they are counted in the maintenance and verification reports) and no unresolved local journal recovery ([08](08-file-operations.md) §9). Verification can still report what is visible.
- **One bad object doesn't stop the rest.** Each step checks what it needs. An error about one object (damaged, missing, access refused) goes into the `problems` of the report, and the next steps run: otherwise the storage would only grow, and opening the vault would get slower and slower. What concerns the whole storage or vault (unreachable, keys replaced, incomplete view) ends the run. A run with problems counts as the daily one; the automatic one then ends with an error, so once a day.

## 2. Tasks and schedule

| Task | Trigger | Heavy? |
|------|---------|--------|
| Checkpoint | [06](06-index-and-wal.md) §7 triggers | No |
| Retention (trash, versions) | Daily | No (ops only) |
| Garbage collection: mark, condemn, delete | Daily, or when > 5 % of stored bytes may be garbage | Medium (reads the whole index) |
| Compaction | After GC, when candidates exist | Yes (reads and rewrites blobs) |
| Log and checkpoint cleanup | After each checkpoint | No |
| Migration (re-encryption) | When `crypto.write_suite` or the write epoch changes | Yes |
| Verify (structural) | Manual | Medium |
| Verify (full) | Manual | Yes |

- **macOS:** enabled by default for unlocked vaults. Runs in the background (`NSBackgroundActivityScheduler`) on AC power, outside Low Power Mode, throttled to leave bandwidth for the user. Can be turned off in Settings.
- **Web:** never. The web app only reads.
- **Windows:** background maintenance runs on AC power for unlocked vaults when enabled. A deferred run does not count as the successful daily run.
- **CLI:** `sealdrive maintenance` (optionally `--no-gc` or `--no-compact`), run by the user on a client machine they control, with the vault unlocked interactively.
- **Never on the server.** The SealDrive server never holds keys, never writes, and does not run maintenance. The documentation recommends against storing a key bundle on the server machine to automate the CLI, because it would let that machine decrypt the vault.

## 3. Retention

Computed on the current effective view, written as ordinary ops in one transaction (split into parts when large):

- **Trash:** every explicitly Trashed node whose lifecycle `Ts.hlc` is older than `trash.retention_days` → `SetLifecycle(Purged)`.
- **Versions:** for each file, the non-current, non-removed versions, newest first. A version is removed (`RemoveVersion`) when its position ≥ `versions.max_count − 1` (the current version counts toward the limit), or when it is older than `versions.max_age_days`. Unacknowledged conflict versions are kept for at least 30 days regardless of these limits.
- **Dates in the future.** When the newest change of a device is dated more than 24 h ahead, remember that date and the day it was first seen. Whatever that device dated up to there is as old as that day, if that is older than its own date: in retention, in the collection of packs, logs and checkpoints, and even after the wall clock catches up. Devices that saw such a change date theirs after it, so the rule applies to each of them. Conflict ordering still uses the original timestamps.

**Uncertain clocks.** Each device saves a wall-clock observation per vault and compares subsequent readings with monotonic elapsed time while running. Start a new observation period if the two differ by more than a day, if the first reading is over a day ahead of the latest checkpoint or device activity, or if the clock differs from the saved reading by more than 14 days on restart, or is behind it.

**Absences.** Across a restart, nothing tells an absence from a clock that was moved. So an absence counts for one day at most: what exceeds it is remembered with its date, and subtracted from every age that spans it. Otherwise a clock 13 days ahead would delete a condemned pack that another device has just used again, before its change arrives. The price is that data is kept longer when no device opens the vault every day: opened once a week, `G` takes 14 weeks. `confirm_date` also ends this.

During this period maintenance reports `maintenance_deferred` and skips deletion for `G`. A deferred run does not advance the daily schedule. Trash and version ages count from no earlier than the start of the observation period. The device reports future-dated activity in `clock_skew_devices` on sync. Without trusted time, a genuinely idle vault, or one that is rarely opened, also triggers this delay. So the user can say that the date is right (`confirm_date`): the observation period ends, and the next run deletes what is due. The apps show today's date and ask first. The CLI never runs maintenance by itself: it says so when the recycle bin has items that should have been deleted a week ago.

## 4. Garbage collection

### 4.1 Mark

Stream through the winner state (tree + memtable):

1. **Live data blobs:** for every node whose effective lifecycle is not Purged (Active and Trashed nodes both keep their data), for every non-removed version: the chunk IDs in its content, and the chunk-list blob IDs plus the chunks they list.
2. **Live index pages:** every page reachable from each **retained checkpoint**: the winner, its parent for fallback, and every checkpoint created less than `G` ago.
3. For each data pack, compute `live_bytes` (sum of `ct_len` of live blobs in it) and `total_bytes` (sum of `ct_len` of all known blobs in it). The compaction ratio excludes headers, directories and padding: rewriting a fully live pack cannot reclaim that overhead.

The in-memory live set uses both chunk ID and blob type. A blob is *live in pack p* if a matching non-removed `C` record points to `p`. An unreadable external list or inconsistent file length stops compaction and the collection of known packs: the live set is unknown. Orphans (§4.4), checkpoints and cleanup (§7) don't need it.

The initial mark can overlap uploads. Before changing or deleting packs, exclude local commits and sync, check the maintenance conditions again and repeat the mark if the visible state changed. Keep that view stable through deletion and publication of the results.

### 4.2 Condemn

In one transaction:

- Packs with `live_bytes = 0`, not condemned, and added more than `G` ago → `CondemnPack`. Keep the locations: another device may still publish a reference made on an older view.
- If any live blob lacks a non-condemned alternative, keep the condemned packs that still hold it → `UncondemnPack`. Compute these packs once per mark, not once per candidate.

### 4.3 Delete

For each pack condemned more than `G` ago:

1. Confirm it is still condemned. For every live blob known to have a location there, including locations retired by compaction, authenticate a non-condemned replacement directly from storage. A replacement was read back when it was made, but can be damaged or lost since. Then:
   - read the blob from the old pack, store it again in a new one, retire the locations that can't be read, and condemn the old pack again: it waits for another `G`;
   - if the old pack can't be read either, keep it and report the problem.

   The other packs are not concerned.
2. `backend.delete(pack)`. One that can't be deleted (I/O error, access refused) doesn't keep the others. The same applies to orphans, logs and checkpoints. If the first 100 are all refused, stop there until the next run: this client may not be allowed to delete.
3. Publish `ForgetPack` for the deleted packs (batched).

Read the replacements **before** taking the locks that saving needs: after a key change, this is the whole vault. With the locks, use the state as it is then, and read again only the replacements that were moved, condemned or not read. The orphan sweep (§4.4) and the check of the winner (§7) do the same: what was read stays true, because objects never change, but whether something refers to a pack is decided with the locks.

A crash between 2 and 3 leaves a forgotten-but-not-recorded pack. The next run sees `delete` succeed on a missing object and records `ForgetPack`.

### 4.4 Orphan objects

Objects in storage that no state references:

| Object | Detection | Action |
|--------|-----------|--------|
| Pack without `P` record (abandoned upload) | Listing `packs/` | `RecordOrphan` (first seen); if still unreferenced after `G`, and made with the keys of this vault → delete + `ClearOrphan`. |
| Log segment of an incomplete transaction | Parts missing | Keep pending; do not collect packs while the transaction is incomplete. Once abandoned, stop waiting for it, but never delete its parts: the device that wrote them may have saved everything, and forgotten its journal, while a sync client delivers only some of them here. The packs named in the visible parts count as referenced. A pack named only in a missing part becomes an ordinary orphan: beyond the sync delay bound ([06](06-index-and-wal.md) §12), nothing here tells that it is used. |
| Log or checkpoint that never authenticates | Auth failure | Report in verify. Delete only on explicit user action (it may be a sign of tampering, kept for inspection). |
| Unknown files (`desktop.ini`, sync conflict copies) | Name does not match the layout | Report; never delete automatically. |

Orphan age is measured from `first_seen` recorded in the vault, never from file modification times (sync services rewrite them).

Exclude page and copy packs of retained checkpoints. If the winner names a fallback that is not available, report `orphan_cleanup_deferred` and skip the orphan sweep, not checkpoint creation. A later sync or a new checkpoint can restore a usable fallback. Failure to read a retained index stops the sweep. Its leaves are not read: the level above names their packs. A damaged leaf is found by the integrity check (§8), or when the page is needed.

Before deleting an orphan, read its header and its footer, and authenticate the footer. **Never delete a pack that the keys of this vault don't authenticate**: it may be the data of a device that replaced the master key at the same time as another one (§6.2), or of another vault in the same folder. Such packs are counted in `orphans_kept`. The only exception is an empty file, which a browser stopped in the middle of a write leaves behind.

## 5. Compaction

Candidates:

- data packs with `live_bytes / total_bytes < compaction.min_live_ratio` (default 0.5);
- small packs (less than ¼ of `pack.target_size`) older than 1 h, when at least enough of them exist to fill a target-size pack;
- packs written with a suite or epoch other than the current write suite/epoch (migration, §6).

Algorithm for data packs:

1. Group live locations by candidate pack in one pass. Read, decrypt and verify the live blobs, from any location that still has them.
2. Re-encrypt them into new packs (new object IDs, salts, current suite and epoch). Read the packs back and compare their SHA-256 with the bytes sent.
3. One transaction: `AddPack` + `AddChunkLocations` for the new packs, `RemoveChunkLocations` only for the locations copied by this run, `CondemnPack` for the old packs. A pack with a blob that can't be read anywhere is not condemned: only what was copied leaves it, so that the next run doesn't copy it again.
4. The old packs are deleted by GC after `G`.

Copy each distinct live blob at least once in this run, even when another pack also holds it: another device may be compacting that other pack at the same moment. The candidates are processed in **batches** (8 × `pack.target_size`), one transaction each, so an interrupted compaction or migration keeps what it finished and the next run continues from there.

**Index packs** are not relocated blob by blob, because checkpoints reference pages by location. Instead, the next checkpoint is built with the option "rewrite pages stored in packs {…}". Those pages are copied into new packs. The old packs become unreferenced when the older checkpoints are no longer retained.

## 6. Migration and key rotation

### 6.1 Suite migration

1. A user (or a release that deprecates a suite) sets `crypto.write_suite = new`. Clients that don't implement it only read the vault from then on ([02](02-architecture.md) §8).
2. From then on all new objects use the new suite.
3. Compaction treats every pack with an old suite as a candidate (`P` records store suite and epoch, so progress is known without reading headers).
4. A forced checkpoint rewrites all index pages in the new suite.
5. Old log segments disappear through normal cleanup (§7). Old checkpoints expire after `G`.
6. Progress = bytes in packs with the target suite and epoch / total bytes. It is shown in vault stats and resumes naturally: the state of the vault *is* the progress.

### 6.2 Master key rotation (new epoch)

1. Generate a VMK for a new epoch `m`: the newest one, `n`, plus a random number ([04](04-cryptography.md) §2.1). Build a key bundle with all previous epochs plus `m`, `write_epoch = m`.
2. Rewrite every key slot the user wants to keep. Each slot needs its credential (password typed again, passkey touched, recovery phrase typed or a new one generated). Verify the encoded bundle and read back **all** replacement slots before retiring any old slot ([04](04-cryptography.md) §4.4).
   - If a new slot can't be written, the new slots are removed and the rotation has failed: the old key stays in use. Once they are all written, the rotation has succeeded, and the new recovery phrase is shown, whatever happens next; old slots that can't be deleted are reported, to be removed later.
   - **Concurrent rotations.** Engine locks are per device. Two devices rotating at once would each create an epoch with its own VMK, delete the other's slots, and write data the other can't read. So once all its new slots are stored, the rotating device lists `keys/` again. If a slot it did not list before has appeared, or one it listed has gone, another device changed the unlock methods at the same time: it deletes its new slots and fails, nothing changed. Since each side stores its slots before listing, at least the one that lists last sees the other; both may give up, then the user retries. A device that finishes immediately publishes a small log in the new epoch, so other devices (and a rotation started later with the old keys) see it at their next sync and become read-only. This log also removes the checks of the old slots (§8.1). If it fails before anything is stored, it is tried once more; after that, the problem is reported with the rotation.
   - **Both succeed** when neither sees the other in time: a synchronized folder, a laptop that is offline. The vault is then in two parts. As their epochs have different numbers, each part sees unknown keys, not damage: it becomes read-only, and never deletes what the other wrote (§4.4). Each new password opens the part that its device wrote; the same password on both opens, on each device, the part of that device. Nothing reunites the two parts yet: open each one with its password, and copy the files of both to a new vault.
3. Other devices see objects with an unknown epoch, which they cannot read, and a key slot whose `write_epoch` ([05](05-vault-format.md) §4) they don't have either. They then ask the user to unlock again. From that sync on they are **read-only** (`UnknownKeyEpoch`): no log, pack, key slot or checkpoint is written with retired keys, and no maintenance runs, since the objects they cannot read use packs that look like orphans to them. As a second guard, GC never deletes a pack that its keys don't authenticate (§4.4).
   - **Both are needed.** The header of an object is not authenticated, so an unknown epoch alone can be damage. The new slots are stored before anything uses the new key, so without such a slot no credential could open that object: it counts as damaged ([06](06-index-and-wal.md) §8). The epochs need not be the same: after two rotations, the slots only have the last one. If a synchronized folder brings the object before the slot, the device can still write until the slot arrives, but deletes nothing (incomplete view). A slot for an epoch that this device has seen replaced doesn't count.
   - A remembered key bundle (macOS Keychain, Windows Hello) with retired keys is refused and forgotten. A password, recovery phrase or passkey still opens the vault read-only.
   - A device remembers the epochs that it has seen replaced, and refuses a bundle that would still write with one of them, such as one from a deleted key slot that the storage provider serves again. A lower number alone proves nothing (concurrent rotations).
   - The log published right after the rotation makes this immediate, before any migration.
   - Limits: a device can still write with the old key between the rotation and its next sync, and a provider that hides every new object from a device keeps it in the old state.
4. Migration (§6.1, steps 3–6) rewrites every object with epoch `m`.
5. **Lazy slot refresh.** When no object uses epoch `n` any more, the bundle should drop `VMK_n`. Exception: the dedup epoch (`1`) is never dropped; it is kept with the `dedup_only` flag, because chunk IDs and chunk boundaries are derived from it. Each time a user unlocks with a slot whose bundle still contains an epoch that is no longer used, the client rewrites that slot without it (it holds the KEK at that moment). The vault stats show "N slots still contain retired keys".
6. The dedup epoch is unchanged (standard rotation; [04](04-cryptography.md) §2.2).

### 6.3 Full rekey (also changes dedup keys)

Changing the chunk-ID and CDC keys requires a new vault. After master-key exposure, revoke the old storage access, create a new vault with new credentials and transfer the files and history you need. Verify the new vault and test a restore before retiring the old one. In-place rotation cannot revoke existing copies of keys or data, or prevent someone with the old key and write access from publishing changes.

## 7. Log and checkpoint cleanup

- A **log segment** may be deleted when it is listed in `included_logs` of the winner `W` and also in a known checkpoint at least `G` old of generation no greater than `W`'s. That checkpoint can be `W` itself.
- A **checkpoint** may be deleted when it is not the winner, was created more than `G` ago, and is not the parent of the winner (kept for fallback). A checkpoint that ranks above the one this device uses is never deleted, even if it can't be read.
- Before deleting history, read and authenticate the winner and its reachable pages again from storage. Cached metadata is not sufficient. If the same run has just written the winner, its pages were already read back: read only the checkpoint object. Deletions are not recorded as ops (logs and checkpoints have no `P` records).
- The parts of an incomplete transaction are never deleted (§4.4).
- The temporary files that a crash left in the vault's folder are deleted after a day ([07](07-storage-backends.md) §3.1).

## 8. Verify and repair

### 8.1 Structural check (`verify`)

- Every `P` record (not forgotten) has an object of the recorded size. A pack condemned for longer than `G`, which nothing live needs, can be gone: a GC deletes it before it can publish `ForgetPack`, and may have been interrupted in between.
- Read every retained checkpoint and every log not covered by the current checkpoint from storage, even when sync used cached data or fell back to an older checkpoint. All index pages must fetch and authenticate, and a declared checkpoint copy pack must be present.
- Every live chunk has at least one indexed location of the right type. Check external list lengths, counts and total file sizes.
- Every unlock method that the vault knows still has its file, with the same content: the setting `slots.<slot_id>.check` has its type and the SHA-256 of the file. The report lists those that are damaged or missing, which also prevents `ok: true`, and counts those that an older version added without this setting.
- The marker is checked, and written again if it is lost ([05](05-vault-format.md) §2). If that fails, the report has `marker_missing: true`.
- A version whose chunk list can't be read is reported as damaged, and the check goes on. Compaction and the collection of known packs are refused meanwhile, since the chunks of that version are unknown (§4.1); the message names the file.

This check does **not** authenticate ordinary file contents. It can pass despite same-size data corruption.

Both checks return `incomplete: true` and `ok: false` if there is no usable checkpoint, a required checkpoint or log is unreadable, a transaction or local save is pending, recovery failed, the vault needs unlocking again, or a newer version has changed it (`needs_update`). This is inconclusive, not proof of permanent loss. Damage, a suspected rollback and a missing marker are reported separately and also prevent `ok: true`.

### 8.2 Full check (`verify --full`)

In addition to the structural check, download every referenced pack (including retained index and checkpoint-copy packs), authenticate the blobs, directory and footer, recompute keyed chunk IDs and compare locations with the index. Check every retained version, including those in the recycle bin. Reuse only chunks authenticated at their indexed locations **during this scan**, never the normal plaintext or pack-header caches.

Report storage damage separately from `damaged_versions` (node and version IDs) and `damaged_files` (paths). If a pack fails verification, try individual ranges and alternative locations before declaring a version unreadable. A broken footer or a damaged redundant copy can leave every file readable. An object that the storage can't read (an I/O error, a refused permission) is damage like any other, and the check goes on: only an unavailable storage stops it. The `full` field identifies the scope. The CLI exits with status 3 for either `PROBLEMS` or `INCOMPLETE`.

With an offline copy, the check reads the storage, then every object of the copy. Damaged ones are replaced by those of the storage ([07](07-storage-backends.md) §8). `copy_repaired` and `copy_damaged` count those that were replaced, and those that the storage can't replace. They don't change `ok`, which is about the vault itself.

### 8.3 Recovery

Preserve the vault and any pending local journals before recovery. Keep an independent, versioned backup of the complete vault. Verification is not a repair operation; the following recovery options depend on surviving copies.

| Problem | Action |
|---------|--------|
| Damaged or missing chunk with another copy elsewhere | Reads try the other copy, also the one that a compaction replaced, until `G` has passed. Maintenance stores it again before the older copy goes (§4.3). Restore any other damaged objects from a known-good backup. |
| Damaged chunk with matching source data on a device | Re-upload the known-good file with deduplication enabled. Unreadable matching chunks are replaced in new immutable packs ([08](08-file-operations.md) §3.1). Damage to old storage may still be reported. |
| Damaged version, no surviving copy | Keep the affected file and version IDs. Neither the index nor the journal can reconstruct missing content. |
| Unavailable checkpoints or index pages | Allow storage to sync, then restore missing metadata and packs from backup. An older checkpoint plus remaining logs may not contain all changes. |

### 8.4 Checkpoint copies

When the payload fits in a 16 MiB blob, a checkpoint also stores a redundant copy (`blob_type 4`) in an index pack, even if every page was reused. Larger standalone checkpoints (up to 64 MiB) omit the copy and its `copy_pack` field. A checkpoint copy still needs its index pages, data packs and any later logs. It is not a backup.

## 9. Statistics

Computed during mark, cached as `S` records (`stats.*`, LWW) so that other devices can show them without a full scan:

- logical size (current versions), history size, recycle bin size, stored bytes, dedup savings;
- node, file and folder counts;
- packs by suite and epoch (migration progress), live ratio distribution;
- objects per directory, pending orphans, last GC/verify times and results.
