# 13 — Testing and quality

## 1. Strategy

| Level | Tools | Focus |
|-------|-------|-------|
| Unit | `cargo test`, Vitest, XCTest | Codecs, key schedule, CRDT merge rules, chunker, packer, UI components |
| Property-based | `proptest` | CRDT convergence, codec round-trips, padding, chunk boundaries |
| Known-answer tests | JSON test vectors (§2) | Cross-implementation and cross-platform byte compatibility |
| Fuzzing | `cargo-fuzz` (libFuzzer), run continuously (OSS-Fuzz application) | Every parser that reads storage bytes |
| Crash consistency | `FaultBackend` + process-kill harness (§4) | WAL ordering, journal recovery |
| Multi-writer simulation | Deterministic simulation with `SimSyncBackend` (§5) | Convergence, no data loss under sync delays |
| Integration | CLI on `LocalFs`; server over HTTP | End-to-end flows, server API |
| End-to-end | Playwright (web), XCUITest (macOS) | User flows on real browsers and Finder |
| Performance | `criterion`, browser benchmarks, CI dashboards | NFR-PERF targets ([01](01-requirements.md)) |
| Security | External audit before 1.0; `cargo audit`/`deny`/`vet`; CodeQL; Semgrep | Crypto use, parsers, web origin isolation |

## 2. Test vectors

The values are published in the [storage format](../docs/storage-format.md) (§29) and checked by `tests/vectors.rs`, which also checks the bytes that this version writes. `tests/vectors/operations.txt` has one encoded example of each operation, made from the document without the code. Every implementation (native Rust, WASM, and any future independent implementation) MUST pass them.

The table is the target: one file for each part, that other implementations can read. Those not covered yet are the merge rules (`crdt-merge.json`) and the tampered objects (`negative/*.json`), which other tests check without published values.

| File | Content |
|------|---------|
| `keyschedule.json` | VMK, vault_id → PRK, K_obj, K_chunk, gear table (first and last entries + SHA-256 of the whole table) |
| `object-key.json` | K_obj, object_type, object_id, salt → object key; nonce encoding |
| `envelope.json` | Header bytes, AAD, plaintext → ciphertext for each purpose |
| `pack.json` | Complete small pack (3 blobs, one compressed) as hex, with its directory and footer; Padmé sizes |
| `padme.json` | L → padme(L) for edge cases (0, 4095, 4096, 2^k ± 1, 2^40) |
| `keyslot-password.json` | password (with non-ASCII characters, to check NFC) + Argon2id params → slot bytes → bundle |
| `keyslot-recovery.json` | 24 words → R → slot → bundle; invalid checksum cases |
| `keyslot-passkey.json` | PRF output → KEK → slot → bundle |
| `chunking.json` | Gear key + deterministic pseudo-random input → chunk boundaries and chunk IDs |
| `log-segment.json` | Ops of every type → CBOR → encrypted segment |
| `checkpoint.json` | Small tree (two levels) → pages → checkpoint |
| `crdt-merge.json` | Sets of ops → expected effective view (cycles, name conflicts, purge vs edit, version conflicts) |
| `negative/*.json` | Tampered objects (flipped bit, truncation, renamed object, cross-vault copy, wrong epoch, non-zero padding, oversized lengths) → expected error |

## 3. Fuzzing targets

`envelope_header`, `pack_footer`, `pack_directory`, `blob_plain` (including zstd bombs), `log_segment_cbor`, `checkpoint_cbor`, `index_page`, `keyslot`, `marker_json`, `object_name`, CRDT `apply` with arbitrary op sequences (invariants: no panic, convergence). The server is not in Rust: its tests give random object names and `Range` headers to its validation instead.

## 4. Crash-consistency tests

A harness runs scripted workloads (uploads, renames, trash, purge, GC, compaction, checkpoint, key change) against `LocalFs` wrapped in `FaultBackend`:

1. Enumerate every backend call of a workload. For each call *n*: run the workload, kill the process right before or right after call *n* (also: during a partial write, after write but before fsync).
2. Restart: open the vault, run journal recovery, verify.
3. Assertions:
   - the vault opens, and quick verify reports no damage;
   - every transaction whose last log part was durable before the crash is visible; every other one is invisible or completed by recovery;
   - no committed data was lost; no object was overwritten (the backend records it);
   - after recovery + GC with `G` simulated as elapsed, no orphan remains.

A separate test on real disks (Linux ext4, APFS) uses power-cut emulation (dm-flakey / VM snapshot) for the `LocalFs` fsync and rename ordering.

## 5. Multi-writer deterministic simulation

The simulator runs N virtual devices (2–8) on one seeded RNG and a virtual clock:

- `SimSyncBackend` gives each device its own replica. Objects propagate with random delays (0 to several "days"), in any order, sometimes truncated at first; deletions propagate late; devices go offline for random periods (some longer than `G`, which must trigger the rejoin path).
- Clocks drift and jump (±hours, one device days ahead).
- Each device runs random user actions plus random maintenance (checkpoint, GC, compaction, migration, retention).
- Every simulated run checks:
  1. **Convergence:** after all propagation completes and every device has synced, all effective views are identical.
  2. **No silent loss:** every version that was committed and not removed by an explicit user action or retention is readable (all chunks available) or, for devices that broke the `G` assumption, reported as damaged, never silently missing.
  3. **No orphan leak:** after quiescence + 2G of GC, stored bytes equal live bytes plus retained checkpoint overhead.
  4. **Invariants** of [06](06-index-and-wal.md) §11.
- Failing seeds are saved as regression tests. CI runs thousands of seeds per commit and millions nightly.

### 5.1 Offline copies

`tests/replica.rs` runs the same kind of scenarios for offline copies ([06](06-index-and-wal.md) §13): long absences while other devices purge and run maintenance, a failure at every storage call of a replication, a restored backup, an empty mount point, key changes, and random histories with two devices on the storage and two sessions on a copy that is often disconnected (`REPLICA_SEEDS`, `REPLICA_FIRST_SEED`). Objects of the copy are damaged in six ways: they are repaired when they are read, also by several reads at once, at the next exchange, or by the full check.

### 5.2 Damaged objects

`tests/damage.rs` changes, cuts short or refuses one object of each kind (pack, chunk list, index page, checkpoint, log), then lets weeks of daily maintenance go by. The rest of the maintenance goes on, the problem is reported every day, and what can still be read is never deleted ([09](09-maintenance.md) §1).

### 5.3 Newer versions

`tests/newer.rs` writes what a newer version could write: a required feature, another write suite, a greater format or schema version, an unknown operation or record, a new layout. This version then only reads the vault, also with an offline copy, and after weeks of daily maintenance nothing that it can't read is gone ([02](02-architecture.md) §8).

### 5.4 Lost marker

`tests/marker.rs` deletes or damages `sealdrive.json`: the vault opens with each unlock method, and the marker is written again, but never where the vault is not ([05](05-vault-format.md) §2).

### 5.5 Drafts

`tests/draft.rs` checks that a text that could not be saved before its vault was locked is never lost, nor saved twice ([12](12-macos-app.md) §7.1).

`SealDriveFileProviderTests` checks what the Finder extension answers without the system: deletions of a file that has changed, creations asked again, followed changes and errors. `SessionTests` checks what ends with the app or the vault: the lock that tells the extension that the app runs, also when it is killed, and the clipboard, for texts and for files. `SealDriveKitTests` checks that changes are undone and redone, and that undo leaves what was changed since ([12](12-macos-app.md) §7.6). Nothing tests the windows of the app, nor the extension in Finder ([macos/README.md](../macos/README.md) says what to check by hand).

### 5.6 Lockouts

`tests/lockout.rs` adds an object with an unknown key epoch, and key slots that can't be read or used: the vault stays usable, and a key that is really replaced is still noticed, also when its slot arrives late or after two rotations ([09](09-maintenance.md) §6.2).

### 5.7 Failures

`tests/failures.rs` runs two months of use (saves, a rename, deletions, a new password, a new key, cleanups) and makes one request fail, to the storage or to the state folder of the device, before or after its effect: once for each request, about 950 times. Then the vault must open on this device and on a new one, with exactly what its user was told: a change reported as failed is not there, unless the error says that it may still be applied. The full check must find nothing.

### 5.8 Deletions

`tests/deletion.rs` checks each rule that decides what a cleanup deletes ([09](09-maintenance.md) §4), in both directions: an upload that takes days, a late change and an index that arrive during the cleanup, a pack that another device uses again, small packs, and leftovers that must go away. `tests/replica.rs` does the same for the cleanup of an offline copy.

## 6. Interoperability

- Vaults created by the native core are opened by the WASM core, and the reverse, in CI (Node/Deno WASM runner + headless Chromium).
- Golden vaults (one for each version that writes something new, with every feature used) are kept in the repository, in `crates/sealdrive-core/tests/vaults/`. They are never changed nor made again. Every version MUST open, read, write and migrate them ([storage format](../docs/storage-format.md#compatibility)): `tests/reference.rs` does it with the native core, and also continues with the local state of a device. A web test opens them in a browser.
- Mixed-version simulation: devices with version *n* and *n+1* share a vault; checks that the older one goes read-only when a required feature asks for it. Until there is a second version, §5.3 stands in for it.

## 7. Performance benchmarks

| Benchmark | Target |
|-----------|--------|
| Encrypt+chunk+pack throughput (native, M-series) | ≥ 300 MB/s |
| Same in WASM (desktop Chromium) | ≥ 80 MB/s |
| Unlock + open root of a 1 M-node vault, warm cache | < 3 s native, < 5 s web |
| List folder with 10 000 children | < 500 ms web |
| Apply 10 000 ops from logs | < 1 s native |
| Checkpoint of 10 000 changes on a 1 M-node vault | < 10 s, writes < 50 pages |
| Full GC mark on 10 M chunks | < 10 min native, memory < 512 MiB |

Results are tracked per commit; a regression above 10 % fails CI.

## 8. Release checklist

- All test vectors, fuzz corpora (no new crashes for 24 h), simulation seeds pass.
- Golden vaults from every previous release open.
- Reproducible build hashes match on two independent builders.
- Security review sign-off for any change to `sealdrive-crypto`, `sealdrive-format`, or the web security headers.
