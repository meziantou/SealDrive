# 05 — Vault format (layout version 1)

This document defines every stored object byte by byte. A second, independent implementation MUST be able to read and write vaults from this document plus [04](04-cryptography.md) and [06](06-index-and-wal.md).

## 1. Directory layout

```
<storage root>/
├── sealdrive.json                   # plaintext marker, never modified, written again if lost
├── labels/
│   └── <object_id>.json             # optional public label (plaintext; add a new one, then delete the old one)
├── keys/
│   └── <slot_id>.key                # key slots (immutable; add a new one, then delete the old one)
├── checkpoints/
│   └── <object_id>                  # checkpoint objects (envelope type 3)
├── logs/
│   └── <object_id>                  # log segments = WAL (envelope type 2)
├── packs/
│   └── <xx>/<object_id>             # packs (envelope type 1); xx = first 2 hex chars of object_id
└── tmp/                             # local backends only: in-flight writes, see 07 §3
```

- `<object_id>` and `<slot_id>` are 32 lowercase hex characters (128 random bits). No extension except `.key` and `.json`.
- Every name matches `^[a-z0-9][a-z0-9._-]{0,63}$` per path segment. This is safe on case-insensitive file systems, Windows, OneDrive, Google Drive and S3.
- Clients MUST ignore unknown files and directories (sync clients create files such as `desktop.ini`, `.DS_Store` and conflict copies like `abc (1)`). Files whose names do not match the patterns above are ignored and reported in verify.
- Readers MUST tolerate objects that are listed but not yet fully available (sync in progress), see [06](06-index-and-wal.md) §8.

## 2. Marker: `sealdrive.json`

UTF-8 JSON, written at creation and never modified.

```json
{
  "format": "sealdrive-vault",
  "layout": 1,
  "vault_id": "3f9a0c1e5b7d42a8916e0f2c4d6b8a10",
  "created_by": "sealdrive/1.0.0"
}
```

| Field | Rule |
|-------|------|
| `format` | MUST be `"sealdrive-vault"`. |
| `layout` | Directory layout version. A reader that does not know it MUST refuse to open the vault. |
| `vault_id` | 16 random bytes, hex. Used in key derivation and in associated data. |
| `created_by` | Informational; MAY be omitted. |

Unknown fields MUST be ignored. A future layout writes a new marker file (for example `sealdrive.v2.json`) next to the old one, migrates, and then deletes the old one. It is a required feature ([02](02-architecture.md) §8). The old marker can come back, written by an older version: the new one wins.

**A lost marker.** This file can be deleted by mistake, left out of a backup, or cut short by a power failure. The vault loses nothing with it: the unlock methods hold the vault ID too ([04](04-cryptography.md) §4.5).

- If the marker is missing or damaged (not valid JSON, a missing field, or a file that the disk can't read any more), but `keys/` has a slot, clients open the vault. Any unlock method works.
- They then write the marker again, but only if the checkpoint they use is in the storage, and no newer version has changed the vault. The keys alone don't prove that the files of this vault are there.
- An open session checks the marker every 10 minutes, and writes it again when two checks in a row didn't find it. Sooner, that could be in a folder that someone is deleting, file by file. `verify` checks it at once.
- A marker written again has no `created_by`: every device writes the same bytes, so a synchronized folder gets no conflict copies.
- A file with another `format` is left alone. The marker of another vault is an error, never replaced.
- Neither the server nor the web app writes it: they only read ([11](11-server.md) §2).

### 2.1 Public label: `labels/<object_id>.json` (optional)

A plaintext, user-chosen name for the vault, so that a device that has never unlocked the vault can show something better than its ID. It is off by default.

```json
{ "label": "Personal documents", "updated": 1765830000000 }
```

| Field | Rule |
|-------|------|
| `label` | 1–64 Unicode characters, NFC, no control characters. |
| `updated` | Unix time in milliseconds when the label was set. |

- **Changing it:** write a new `labels/<new object_id>.json`, then delete the older ones (add-then-remove, like key slots). Removing the label deletes every file in `labels/`.
- **Reading it:** take the file with the greatest `updated` (ties: greatest `object_id`); ignore files that do not parse.
- **Not secret and not authenticated.** The storage provider can read and change it. Clients show it only while the vault has never been unlocked on this device, in a style that marks it as unverified. After an unlock, the encrypted display name (`vault.display_name`) is always used instead.

## 3. Envelope (common to packs, logs, checkpoints)

### 3.1 Header (48 bytes, plaintext, authenticated)

| Offset | Size | Field | Value |
|--------|------|-------|-------|
| 0 | 4 | `magic` | ASCII `SDRV` (`53 44 52 56`) |
| 4 | 1 | `envelope_version` | `1` |
| 5 | 1 | `object_type` | `1` pack, `2` log segment, `3` checkpoint |
| 6 | 2 | `suite_id` | u16 LE, `0x0001` |
| 8 | 4 | `key_epoch` | u32 LE, ≥ 1 |
| 12 | 4 | `reserved` | zero; readers MUST reject non-zero |
| 16 | 32 | `object_salt` | random |

Associated data (AAD) for every segment of the object = `header[0..48] ‖ object_id[16] ‖ vault_id[16]` (80 bytes). `object_id` comes from the object's name.

Readers MUST check: magic, versions known, `object_type` matches the directory, suite known, epoch present in the key bundle.

### 3.2 Padding (Padmé)

Every envelope object's total length is padded with the **Padmé** function (Nikitin et al., "Reducing Metadata Leakage from Encrypted Files and Communication with PURBs", PETS 2019). It leaks O(log log L) bits of the length with at most ~11 % overhead.

```
fn padme(L: u64) -> u64 {
    let L = max(L, 4096);
    let E = floor(log2(L));            // index of the highest set bit
    let S = floor(log2(E)) + 1;
    let last_bits = E - S;
    let mask = (1 << last_bits) - 1;
    (L + mask) & !mask
}
```

Padding bytes are always **inside** an encrypted segment (never plaintext filler), so they are authenticated and indistinguishable from data. Each object type says where its padding goes.

## 4. Key slot: `keys/<slot_id>.key`

Key slots are not envelopes (no VMK exists yet when they are read).

| Offset | Size | Field |
|--------|------|-------|
| 0 | 4 | magic ASCII `SDKS` |
| 4 | 1 | `slot_version` = `1` |
| 5 | 4 | `header_len` (u32 LE) = length of the CBOR header |
| 9 | `header_len` | `header`: deterministic CBOR map (below) |
| 9 + `header_len` | rest | `wrapped`: AES-256-GCM ciphertext ‖ 16-byte tag |

Header (CBOR, integer keys):

```
SlotHeader = {
  1: bstr .size 16,          ; slot_id (MUST equal the file name)
  2: uint,                   ; slot_type: 1 password, 2 recovery, 3 passkey-prf
  3: uint,                   ; suite_id
  4: bstr .size 16,          ; kdf_salt
  5: bstr .size 12,          ; wrap_nonce
  ? 6: {                     ; Argon2id params, present iff slot_type = 1
        1: uint,             ;   m (KiB)
        2: uint,             ;   t
        3: uint              ;   p
      },
  ? 7: {                     ; passkey, present iff slot_type = 3
        1: tstr,             ;   rp_id, e.g. "vault.example.com"
        2: bstr,             ;   credential_id (≤ 1023 bytes)
        3: bstr .size 32     ;   prf_salt
      },
  ? 8: uint                  ; write_epoch, the same as in the bundle. Always written; absent = unknown
}
```

`AAD = vault_id ‖ file[0 .. 9 + header_len]`.

Key bundle (plaintext of `wrapped`):

```
KeyBundle = {
  1: bstr .size 16,          ; vault_id
  2: [+ EpochKey],           ; sorted by epoch
  3: uint,                   ; write_epoch
  4: uint,                   ; dedup_epoch (always 1 in layout 1)
  ? 5: tstr,                 ; slot label (e.g. "YubiKey 5C", "MacBook Touch ID"), ≤ 64 chars
  6: uint                    ; created, Unix ms
}
EpochKey = {
  1: uint,                   ; epoch
  2: bstr .size 32,          ; VMK
  3: uint                    ; flags: bit0 = dedup_only (no object encrypted with it remains)
}
```

## 5. Pack: `packs/<xx>/<object_id>` (envelope type 1)

A pack holds blobs: data chunks, chunk lists and index pages. Each blob is encrypted separately so it can be range-read.

```
┌──────────────────────┬────────────┬────────────┬─────┬──────────────────────────┬──────────────┐
│ Envelope header (48) │ Blob 0 ct  │ Blob 1 ct  │ ... │ Directory ct (padded)    │ Footer ct(64)│
└──────────────────────┴────────────┴────────────┴─────┴──────────────────────────┴──────────────┘
```

### 5.1 Blob segment

- `ct_i = AES-256-GCM(K_obj, nonce(0x00000001, i), blob_plain_i, AAD)` (ciphertext ‖ 16-byte tag).
- Blobs are contiguous, starting at offset 48, in index order.

`blob_plain` layout:

| Offset | Size | Field |
|--------|------|-------|
| 0 | 1 | `codec`: `0` raw, `1` zstd |
| 1 | 1 | `blob_type`: `1` data chunk, `2` chunk list, `3` index page, `4` checkpoint copy ([09](09-maintenance.md) §8.4) |
| 2 | n | payload (compressed when `codec = 1`) |

- Maximum `blob_plain` length: 16 MiB + 2. Maximum decompressed payload: 16 MiB (zstd frames MUST declare their content size, and readers MUST cap decompression at the declared size).
- `codec = 1` is used only when it saves at least 1/32 of the size.

### 5.2 Directory

The directory lists the pack's blobs, so the index can be rebuilt from packs alone ([09](09-maintenance.md) §8).

```
dir_plain = u32 LE cbor_len ‖ CBOR(PackDirectory) ‖ zero padding
PackDirectory = {
  1: uint,                   ; format = 1
  2: [* BlobEntry],
  3: uint,                   ; created, Unix ms
  4: bstr .size 16           ; creating device_id
}
BlobEntry = [
  bstr,                      ; blob id: chunk_id (32 B) for types 1 and 2, page_id (16 B) for type 3,
                             ; checkpoint object_id (16 B) for type 4
  uint,                      ; blob_type
  uint,                      ; offset of ct in the pack
  uint,                      ; ct length (incl. tag)
  uint                       ; decompressed payload length
]
```

`dir_ct = AES-256-GCM(K_obj, nonce(0x00000002, 0), dir_plain, AAD)`, written right after the last blob. The zero padding in `dir_plain` makes the total object length equal `padme(unpadded_length)`. Readers MUST check that the padding bytes are zero.

### 5.3 Footer (last 64 bytes)

`footer_plain` (48 bytes):

| Offset | Size | Field |
|--------|------|-------|
| 0 | 8 | `dir_offset` (u64 LE) |
| 8 | 4 | `dir_ct_len` (u32 LE) |
| 12 | 4 | `blob_count` (u32 LE) |
| 16 | 8 | `blobs_end` (u64 LE): end offset of the last blob ciphertext |
| 24 | 24 | zero |

`footer_ct = AES-256-GCM(K_obj, nonce(0x00000003, 0), footer_plain, AAD)` = 64 bytes; it is the last 64 bytes of the object.

To read the directory: range-read the last 64 bytes, decrypt, then range-read `[dir_offset, dir_offset + dir_ct_len)`. Normal reads do **not** need the directory: the index stores each blob's offset and length.

### 5.4 Sizes

- Target size: vault setting `pack.target_size` (default 32 MiB; allowed 1–256 MiB). The packer seals a pack when the next blob would push it past the target, or when the transaction ends.
- Index-page blobs and data-chunk blobs MAY share a pack.
- Small packs (from small transactions) are merged later by compaction ([09](09-maintenance.md) §5).

## 6. Log segment: `logs/<object_id>` (envelope type 2)

```
┌──────────────────────┬──────────────────────────────────────────────┐
│ Envelope header (48) │ payload ct = AES-GCM(nonce(4,0), payload)    │
└──────────────────────┴──────────────────────────────────────────────┘
payload = u32 LE cbor_len ‖ CBOR(LogSegment) ‖ zero padding to padme(total)
```

```
LogSegment = {
  1: uint,                   ; schema_version (index schema, = 1)
  2: bstr .size 16,          ; device_id
  3: uint,                   ; device_seq (per-device, per-vault transaction counter; shared by all parts)
  4: bstr .size 16,          ; txn_id
  5: uint,                   ; part_index (0-based)
  6: uint,                   ; part_count (≥ 1)
  7: uint,                   ; hlc of the commit
  8: bstr .size 16 / null,   ; base checkpoint object_id observed when the txn started
  9: uint,                   ; base checkpoint generation
  10: [* Op],                ; operations, see 06 §4
  ? 11: tstr                 ; optional device display name (sent when it changes)
}
```

- Maximum CBOR size per segment: 4 MiB. Larger transactions are split into parts sharing `txn_id`. A transaction is applied only when **all** its parts are present ([06](06-index-and-wal.md) §5).
- Log segments carry metadata only. File content always goes into packs.

## 7. Checkpoint: `checkpoints/<object_id>` (envelope type 3)

```
payload = u32 LE cbor_len ‖ CBOR(Checkpoint) ‖ zero padding to padme(total)
Checkpoint = {
  1: uint,                   ; schema_version (= 1)
  2: uint,                   ; generation (parent.generation + 1; the first checkpoint is 1)
  3: bstr .size 16 / null,   ; parent checkpoint object_id
  4: bstr .size 16,          ; creating device_id
  5: uint,                   ; hlc at creation
  6: PageRef,                ; B+tree root page
  7: [* bstr .size 16],      ; included_logs: object_ids of applied log segments still present when created
  8: CheckpointStats,
  ? 9: bstr .size 16,        ; copy_pack: the index pack holding this checkpoint's copy (blob_type 4)
  ? 10: [* RetiredLog]       ; retired_logs (absent = empty)
}
RetiredLog = [
  bstr .size 16,             ; object_id of a log the checkpoint's state holds that is gone from storage
  uint                       ; hlc of the checkpoint that first recorded it as gone
]
PageRef = [
  bstr .size 16,             ; pack object_id
  uint,                      ; offset of blob ct
  uint,                      ; ct length
  uint,                      ; blob index in the pack (nonce counter)
  bstr .size 16              ; page_id (MUST match the BlobEntry and the page header)
]
CheckpointStats = { 1: uint nodes, 2: uint files, 3: uint logical_bytes, 4: uint chunks, 5: uint packs, 6: uint stored_bytes }
```

The `included_logs` list can be large (thousands of IDs). Its size is bounded because logs are deleted after the grace period ([09](09-maintenance.md) §7).

The standalone checkpoint has a 64 MiB CBOR payload limit. If the encoded checkpoint would exceed the 16 MiB pack-blob limit, omit `copy_pack` and the redundant copy. Readers must not require a copy when field 9 is absent.

`retired_logs` lists the logs whose operations the checkpoint's state holds but that its writer no longer saw in storage, because cleanup deleted them. Each entry is kept for `G` after it was first recorded, then dropped. A device whose listing lags may still see such a log and must treat it as included even if it never saw the checkpoint that listed it ([06](06-index-and-wal.md) §6.2).

## 8. Index page blob (blob_type 3)

Pages of the copy-on-write B+tree ([06](06-index-and-wal.md) §3). Payload (before compression):

```
IndexPage = {
  1: bstr .size 16,          ; page_id (random)
  2: uint,                   ; level: 0 = leaf
  3: [* [bstr, bstr]]        ; leaf: sorted [key, value] pairs
     / [* [bstr, PageRef]]   ; internal: [first_key_of_child, child]; first entry's key is the empty bstr
}
```

- Target page size: 64 KiB before compression; hard maximum: 1 MiB. Keys ≤ 1 KiB.
- Keys are compared as raw bytes (lexicographic, memcmp order).

## 9. Chunk list blob (blob_type 2)

For versions with more than 64 chunks ([08](08-file-operations.md) §3):

```
ChunkList = [* [bstr .size 32, uint]]   ; [chunk_id, plaintext_length], in file order, ≤ 65 536 entries
```

Its blob ID is `HMAC-SHA-256(K_chunk_d, encoded_list)`, so identical lists deduplicate like data chunks.

## 10. Size and count limits (summary)

| Item | Limit |
|------|-------|
| Data chunk | 8 MiB (FastCDC max) |
| Blob plaintext | 16 MiB |
| Pack | 256 MiB |
| Log segment CBOR | 4 MiB |
| Standalone checkpoint CBOR | 64 MiB (redundant pack copy only up to 16 MiB) |
| Index page | 1 MiB |
| Name | 255 UTF-8 bytes |
| Chunk list per blob | 65 536 entries |
| File size | 2⁶³ − 1 bytes (practically limited by storage) |

**Whole objects.** A reader refuses an object that is larger than any writer makes, before it reads it in memory, and treats it as damaged:

| Object | Largest stored size | Why |
|------|-------|-------|
| Marker, public label | 64 KiB | A few short fields. The server has the same limit ([11](11-server.md) §2) |
| Key slot | 8 MiB | 64 KiB of header, and 48 bytes for each key that the vault has had: as many as there are epochs |
| Log, checkpoint | 64 MiB of CBOR, with its envelope and padding | What readers accept |
| Pack | 1 GiB | 256 MiB of blobs, with the directory of the smallest ones and the padding |
