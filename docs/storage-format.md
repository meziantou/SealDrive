# Storage format specification

This document describes the vault format and the algorithms precisely enough to write a compatible implementation, without
reading the Rust code. Read [storage-overview.md](storage-overview.md) first for the concepts.

It describes **what the code does** (`crates/sealdrive-core`), format version 1. Where it differs from the design documents in
[specs/](../specs/README.md), this document follows the code; see [§27](#27-differences-from-the-design-documents).

**MUST** marks what is needed to be compatible or to avoid data loss. **SHOULD** marks what the reference engine does and another
implementation can do differently without breaking others.

| Part | Sections |
|---|---|
| Basics | [1 Conventions](#1-conventions) · [2 Storage](#2-storage-operations) · [3 Object names](#3-object-names) · [4 Plaintext objects](#4-plaintext-objects) |
| Encrypted objects | [5 Keys](#5-keys) · [6 Key slots](#6-key-slots) · [7 Envelope](#7-envelope) · [8 Packs](#8-packs) · [9 Logs](#9-log-segments) · [10 Checkpoints](#10-checkpoints-and-index-pages) |
| State | [11 Records](#11-records) · [12 Operations](#12-operations-and-merge-rules) · [13 Time](#13-time) · [14 View](#14-effective-view) · [15 Settings](#15-settings) |
| Algorithms | [16 Open and sync](#16-opening-and-synchronizing) · [17 Write](#17-writing) · [18 Read](#18-reading) · [19 Tree, recycle bin, versions](#19-tree-recycle-bin-and-versions) · [20 Checkpoint](#20-writing-a-checkpoint) · [21 Maintenance](#21-maintenance) · [22 Integrity](#22-integrity-checks) · [23 Rollback](#23-rollback-detection) · [24 Key changes](#24-changing-keys) |
| Access | [25 Multiple users](#25-multiple-users) · [26 Server API](#26-server-api) |
| Reference | [27 Differences](#27-differences-from-the-design-documents) · [28 Checklist](#28-implementation-checklist) · [29 Test vectors](#29-test-vectors) |

## Compatibility

**Since 1 January 2027, every change to the storage MUST be backward compatible.** This covers the
objects of a vault, and what a device keeps locally.

- A new version MUST open, read, change and migrate every vault that an earlier version wrote since that date. It MUST also
  go on with the local state of a device: interrupted saves, unsaved texts.
- What is stored never changes its meaning. Don't remove the code that reads an old form, even when nothing writes it any
  more. Don't reuse a number (codec, blob type, operation, field, suite) or the name of a setting.
- A new field is optional, and its absence means what it meant before.
- Versions that are already installed MUST NOT damage what a new one writes: follow "To extend the format" in
  [§16.6](#166-vaults-changed-by-a-newer-version).
- The published values ([§29](#29-test-vectors)) and the
  [reference vaults](../crates/sealdrive-core/tests/vaults/README.md) only get additions. If one of their tests fails, the
  code is wrong.

---

## 1. Conventions

- `‖` is concatenation. `u32 LE` is a 32-bit little-endian unsigned integer. Strings in quotes are ASCII bytes with no terminator.
- KiB = 1024 bytes, MiB = 1024² bytes. Times are Unix milliseconds. A day is 86,400,000 ms.
- **ID**: 16 random bytes from a cryptographic generator. In object names and JSON: 32 lowercase hexadecimal characters.
  The **zero ID** (16 zero bytes) is the root folder; it has no record.
- **G** is the grace period, `gc.grace_days` in milliseconds.
- `HKDF(salt, ikm, info, n)` is HKDF-SHA-256 (RFC 5869), extract then expand. An absent salt is 32 zero bytes.
- `GCM(key, nonce, aad, plaintext)` is AES-256-GCM; its result is the ciphertext followed by the 16-byte tag.
- Compare MACs and hashes in constant time.

### 1.1 CBOR

Structured data uses CBOR (RFC 8949). Writers MUST use:

- definite lengths, and the shortest encoding of integers and lengths;
- integer map keys, in ascending order;
- byte strings (major type 2) for IDs, hashes, keys and other binary data;
- 64-bit floats (`0xfb`) for floating-point values.

Notation in this document:

| Notation | Encoding |
|---|---|
| `{1: a, 2: b?}` | A map with integer keys. `?` = optional: **omitted** when absent. |
| `[a, b, c?]` | An array. An absent optional element at the end is omitted; elsewhere it is `null`. |
| `[n, …]` "tagged" | A variant: an array whose first element is the variant number. |
| `Ts` | `[hlc: u64, device: ID]`, see [§13](#13-time) |

Readers MUST ignore unknown map keys and MUST accept a missing optional field. An unknown variant number, including an unknown
operation, makes the whole object unreadable: an implementation must not apply a transaction that it does not fully understand. A newer
version wrote it: from then on, only read the vault ([§16.6](#166-vaults-changed-by-a-newer-version)).

---

## 2. Storage operations

The format needs only these operations on named byte strings:

| Operation | Requirement |
|---|---|
| `put(name, bytes)` | Creates the object. MUST fail if the name exists, and MUST NOT expose a partial object under the final name when the backend can avoid it. |
| `get(name)` | The whole object. |
| `get_range(name, offset, length)` | Part of it. |
| `head(name)` | Its size, or "absent". |
| `list(prefix)` | Names and sizes of all objects with this prefix. **Complete, or an error**: a partial list presented as complete can cause data loss. |
| `delete(name)` | A missing object is a success. |

Listing does not have to be ordered or up to date. An object MUST NOT be modified after it is created.

**Local folder.** The reference backend writes `tmp/<random ID>.part`, flushes it to disk (as far as the file system can), creates the final name with a hard link
(which fails if the name exists), flushes the directory and removes the temporary file. Without hard links, it creates the final
file exclusively, empty, then renames the temporary file over it. If an existing vault has neither `sealdrive.json` nor the folder `keys`, it reports the storage as
*unavailable*, not as empty: the disk may not be mounted.

---

## 3. Object names

| Name | Object | Encrypted |
|---|---|:-:|
| `sealdrive.json` | Marker | No |
| `labels/<id>.json` | Public label | No |
| `keys/<id>.key` | Key slot | Its bundle |
| `packs/<xx>/<id>` | Pack; `<xx>` = the first two characters of `<id>` | Yes |
| `logs/<id>` | Log segment | Yes |
| `checkpoints/<id>` | Checkpoint | Yes |
| `tmp/…` | Local temporary files, not part of the vault | |

A name has 1 to 4 segments separated by `/`, at most 255 characters. Each segment matches `^[a-z0-9][a-z0-9._-]{0,63}$`.

Readers MUST ignore names that do not have exactly this shape. Sync services create files such as `<id> (1).key`.

**Largest sizes.** Writers MUST NOT make a larger object, and readers treat one as damaged. They SHOULD refuse it before they read it whole in memory.

| Object | Largest stored size |
|---|---|
| Marker, public label | 64 KiB |
| Key slot | 8 MiB |
| Log, checkpoint | `padme(48 + 4 + 64 MiB + 16)`, see [§7.2](#72-single-segment-objects) |
| Pack | 1 GiB |

---

## 4. Plaintext objects

**Marker**, JSON:

```json
{ "format": "sealdrive-vault", "layout": 1, "vault_id": "<32 hex>", "created_by": "sealdrive/1.0.0" }
```

`format` MUST match. A greater `layout` means a newer version ([§16.6](#166-vaults-changed-by-a-newer-version)). `created_by` is informative;
unknown fields are ignored. The marker is not authenticated, but every key slot is, together with the ID of its vault: a marker with another
`vault_id` opens nothing.

**A lost marker.** If the marker is missing, can't be read, or is not JSON with these fields, but `keys/` has a slot, open the vault anyway: a key slot is enough
to know the vault ID ([§6](#6-key-slots)). Then write the marker again, without `created_by`, if the checkpoint in use is in the storage and no
newer version has changed the vault. In an open session, wait for two checks, 10 minutes apart, that do not find it: somebody may be deleting
the folder. Never replace a file with another `format`, nor the marker of another vault.

**Creating a vault.** The location MUST have no marker, and no key slot, log, checkpoint or pack either: they would belong to a vault whose marker was lost, or is not
synchronized yet. Write the marker first.

**Public label**, JSON: `{ "label": "…", "updated": <ms> }`. The label is NFC-normalized, 1 to 64 characters, without control characters. If there
are several, the one with the greatest `(updated, id)` applies. To replace it, write the new object, then delete the old ones. It
is not authenticated: clients should show the encrypted `vault.display_name` once the vault is unlocked.

---

## 5. Keys

A vault has one or more 32-byte random **vault master keys** (VMK). Each has a number, its **epoch**: 1 for the first one, then always greater, with gaps ([§24](#24-changing-keys)). For each epoch:

```text
prk         = HKDF-Extract(salt = "SealDrive/v1" ‖ vault_id, ikm = VMK)
object_root = HKDF-Expand(prk, "SealDrive/v1/object-root", 32)
```

From the VMK of the **dedup epoch** (always 1 today):

```text
chunk_mac   = HKDF-Expand(prk, "SealDrive/v1/chunk-id", 32)
gear_bytes  = HKDF-Expand(prk, "SealDrive/v1/cdc-gear", 2048)
gear[i]     = u64 LE at gear_bytes[8·i .. 8·i+8]        for i in 0..255
chunk_id(x) = HMAC-SHA-256(chunk_mac, x)
```

Objects are encrypted with the **write epoch**. The dedup epoch does not change in a key rotation, so that chunk IDs stay valid.

**Suite.** The only suite is `1`: AES-256-GCM, HKDF-SHA-256, HMAC-SHA-256. Readers MUST refuse another value. In a log or a checkpoint, a greater
one means a newer version ([§16.6](#166-vaults-changed-by-a-newer-version)).

---

## 6. Key slots

One object per unlock method. Any slot gives access to all the VMKs.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `"SDKS"` |
| 4 | 1 | Version = 1 |
| 5 | 4 | `h`: header length, u32 LE, at most 65,536 |
| 9 | h | Header, CBOR, not encrypted |
| 9+h | rest | Wrapped bundle: `GCM(KEK, wrap_nonce, aad, bundle)` |

```text
aad = vault_id ‖ file[0 .. 9+h]

Header = { 1: slot_id: ID,            must equal the ID in the object name
           2: slot_type: u8,          1 password, 2 recovery phrase, 3 passkey
           3: suite: u16,             1
           4: kdf_salt: 16 bytes,
           5: wrap_nonce: 12 bytes,
           6: { 1: m KiB, 2: t, 3: p }?,                          password only
           7: { 1: rp_id: text, 2: credential_id: bytes, 3: prf_salt: 32 bytes }?,    passkey only
           8: write_epoch: u32 }                                  the same as in the bundle

Bundle = { 1: vault_id: ID,           must equal the marker's, if there is one
           2: [ { 1: epoch: u32, 2: vmk: 32 bytes, 3: flags: u32 } … ],
           3: write_epoch: u32,       must be in field 2
           4: dedup_epoch: u32,       must be in field 2
           5: label: text?,           never written today
           6: created: u64 }          ms
```

Bit 0 of `flags` marks a VMK kept only for deduplication. Write 0; the reference engine reads it but gives it no effect.

**Without the marker.** `aad` needs the vault ID, and the bundle has it. Decrypt the bundle without checking its tag: GCM encrypts with AES-256-CTR,
and the first counter block is `wrap_nonce ‖ 00 00 00 02`. Read only field 1, then open the slot as usual, with this ID in `aad`. Use nothing
of the bundle before this succeeds.

**Was the key replaced?** Field 8 tells it without a credential. An object with an unknown epoch proves nothing: its header can be damaged, and
anyone can write one. Only when a slot has a `write_epoch` that the session doesn't know, and that this device has not seen replaced, must it stop
writing and ask to unlock again. Otherwise, treat the object as damaged. A slot without field 8 (made during the development) counts as unknown.

**Slots that can't be used.** One that can't be read or parsed, that is too large ([§3](#3-object-names)), or whose Argon2id parameters are refused, MUST NOT keep the others from being tried.

**Order of the attempts.** Anyone who can write to the storage can add slots. So try those that cost the least first (`m × t`), and every
slot until one opens: the password can be the one of any slot. Once a slot of this vault is open, another one can still have newer keys
([§24](#24-changing-keys)): go on with those that have the greatest field 8, but leave out those that would make the total of `m × t` since
then exceed 4,194,304 KiB.

### Key-encryption key (KEK)

| Type | Derivation |
|---|---|
| Password | `a = Argon2id(version 0x13, password = UTF-8(NFC(pw)), salt = kdf_salt, m, t, p, 32 bytes)`<br/>`KEK = HKDF(no salt, a, "SealDrive/v1/keyslot/password" ‖ slot_id, 32)` |
| Recovery | `KEK = HKDF(kdf_salt, secret, "SealDrive/v1/keyslot/recovery" ‖ slot_id, 32)` |
| Passkey | `KEK = HKDF(kdf_salt, prf_output, "SealDrive/v1/keyslot/passkey" ‖ slot_id, 32)` |

- **Argon2id parameters.** New slots use m = 131,072 KiB, t = 3, p = 1 by default. Writers MUST NOT use less than 128 MiB. Readers accept
  65,536 ≤ m ≤ 2,097,152 KiB, 2 ≤ t ≤ 64, 1 ≤ p ≤ 16 and m × t ≤ 4,194,304 KiB, and refuse anything else *before* they compute the hash.
  With m = 131,072 KiB, a writer can use up to 32 passes. Version 1.0.0 accepted more, but every version has made its slots with the default.
- **Recovery secret:** 32 random bytes, shown as a 24-word BIP-39 English phrase. On input, change to lowercase, collapse white space and check
  the BIP-39 checksum. The secret is the BIP-39 *entropy*, not the BIP-39 seed.
- **Passkey:** `prf_output` is the result of the WebAuthn PRF extension with `eval.first = prf_salt`, at least 32 bytes.

**Unlocking with a password.** Try every password slot. Keep the bundle with the highest `write_epoch`, among those that contain the last epoch this device wrote with, if there are any.
An interrupted rotation can leave two slots with the same password, and so can two devices that rotate at the same time. Ignore slots that cannot be parsed.

**Writing a slot.** Read the object back after `put` and compare all of its bytes before you show a recovery phrase or remove another slot.

---

## 7. Envelope

Packs, logs and checkpoints start with the same 48-byte header, which is not encrypted:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | `"SDRV"` |
| 4 | 1 | Version = 1 |
| 5 | 1 | Object type: 1 pack, 2 log, 3 checkpoint |
| 6 | 2 | Suite, u16 LE = 1 |
| 8 | 4 | Key epoch, u32 LE, ≥ 1 |
| 12 | 4 | Reserved, MUST be zero |
| 16 | 32 | Random salt |

```text
object_key = HKDF(salt, object_root[epoch], "SealDrive/v1/object" ‖ u8(type) ‖ object_id, 32)
aad        = header (48 bytes) ‖ object_id ‖ vault_id                                        80 bytes
nonce      = u32 BE purpose ‖ u64 BE counter                                                 12 bytes
```

| Purpose | Used for | Counter |
|---:|---|---|
| 1 | Pack blob | Index of the blob in the pack, from 0 |
| 2 | Pack directory | 0 |
| 3 | Pack footer | 0 |
| 4 | Log segment | 0 |
| 5 | Checkpoint | 0 |

Object type 4 and purpose 6 are taken: the reference engine uses them for its drafts, which are never in the storage ([§16.1](#161-state-on-the-device)).

`object_id` comes from the object's **name**, so a renamed object fails to authenticate. Nonces are deterministic: this is safe only because each
object has a new random ID and salt, and is written once. **Never encrypt different content with the same ID and salt.** To retry an upload, send
the same bytes.

### 7.1 Padding (Padmé)

```text
padme(n):
    n = max(n, 4096)
    e = floor(log2(n))
    s = floor(log2(e)) + 1
    mask = 2^(e − s) − 1
    return (n + mask) AND NOT mask
```

This adds at most about 12%, and shows only an approximate size.

### 7.2 Single-segment objects

A log or a checkpoint is one encrypted segment:

```text
object    = header ‖ GCM(object_key, nonce(purpose, 0), aad, plaintext)
plaintext = u32 LE length of cbor ‖ cbor ‖ zero bytes
size      = padme(48 + 4 + len(cbor) + 16)                 the zero bytes fill up to this size
```

Readers MUST check the object type, `len(cbor)` ≤ 64 MiB, and that all the padding is zero.

---

## 8. Packs

```text
┌────────┬────────┬────────┬───┬───────────────────┬────────┐
│ header │ blob 0 │ blob 1 │ … │     directory     │ footer │
│   48   │        │        │   │ (holds the padding)│   64   │
└────────┴────────┴────────┴───┴───────────────────┴────────┘
```

**Blob** *i*, contiguous from offset 48: `GCM(object_key, nonce(1, i), aad, blob_plain)`

```text
blob_plain = u8 codec ‖ u8 blob_type ‖ data
```

| Codec | Data |
|---:|---|
| 0 | The payload |
| 1 | The payload as one zstd frame |

| Blob type | Payload | Blob ID |
|---:|---|---|
| 1 | File chunk | `chunk_id(payload)`, 32 bytes |
| 2 | Chunk list ([§11.3](#113-file-content)) | `chunk_id(payload)`, 32 bytes |
| 3 | Index page ([§10.2](#102-index-pages)) | `page_id`, 16 bytes |
| 4 | Copy of a checkpoint's CBOR | Checkpoint ID, 16 bytes |

A payload is at most 16 MiB, before and after decompression. Decompressors MUST stop at this limit.

**Directory**: `GCM(object_key, nonce(2, 0), aad, u32 LE len(cbor) ‖ cbor ‖ zero bytes)`

```text
cbor = { 1: format = 1,
         2: [ [id: bytes, blob_type: u8, offset: u64, ct_len: u32, plain_len: u32] … ],    in blob order
         3: created: u64 ms,
         4: device: ID }
```

`ct_len` includes the tag. `plain_len` is the length of the **uncompressed payload**, without the two prefix bytes. The zero bytes make the
total size of the pack `padme(blobs_end + 4 + len(cbor) + 16 + 64)`.

**Footer**, the last 64 bytes: `GCM(object_key, nonce(3, 0), aad, 48 bytes)`

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | Directory offset, u64 LE |
| 8 | 4 | Directory length with its tag, u32 LE |
| 12 | 4 | Number of blobs, u32 LE |
| 16 | 8 | End of the blobs, u64 LE = the directory offset |
| 24 | 24 | Zero |

Normal reads use the locations in the index and do not need the directory or footer. They serve full verification and recovery.

- **One location per (chunk, pack).** The index cannot hold two blobs with the same ID in one pack. If a chunk and a chunk list have the
  same ID, put them in different packs.
- **Compression (SHOULD).** Compress payloads of at least 64 bytes, and keep the result only if it saves at least 1/32. For chunks of 64 KiB or more, first
  compress a sample of four 2 KiB parts, at `(len − 2048) · i / 3` for i = 0..3, and skip compression if the sample does not shrink. Chunk IDs do not
  depend on the compression.
- **Compression level.** `compression.level` is a zstd level. It is a hint for writers: one whose encoder has no such level uses the nearest one it has.
  Readers do not need it, and MUST accept frames of any level.

---

## 9. Log segments

Object type 2, purpose 4, in the form of [§7.2](#72-single-segment-objects). A transaction is one or more segments ("parts").

```text
LogSegment = { 1: schema = 1,
               2: device: ID,
               3: device_seq: u64,          transaction number of this device: 1, 2, 3…
               4: txn_id: ID,
               5: part_index: u32,          from 0
               6: part_count: u32,          ≥ 1
               7: hlc: u64,                 commit time, the same in all parts
               8: base_checkpoint: ID?,     the checkpoint the writer was using
               9: base_generation: u64,     its generation, or 0
              10: [ op … ],                 see §12
              11: device_name: text? }
```

All the parts of a transaction have the same `device`, `device_seq`, `txn_id`, `part_count` and `hlc`. Start a new part when the operations
reach 4 MiB − 4,096 bytes of CBOR. Readers MUST refuse `part_count = 0` and `part_index ≥ part_count`.

**A transaction counts only when all its parts are present.** Then all of its operations apply; before that, none do.

---

## 10. Checkpoints and index pages

### 10.1 Checkpoint

Object type 3, purpose 5, in the form of [§7.2](#72-single-segment-objects).

```text
Checkpoint = { 1: schema = 1,
               2: generation: u64,
               3: parent: ID?,              the checkpoint it was made from
               4: device: ID,
               5: hlc: u64,
               6: root: PageRef,
               7: [ log ID … ],             included logs: still in storage, and their effects are in this state
               8: { 1: nodes, 2: files, 3: logical_bytes, 4: chunks, 5: packs, 6: stored_bytes },   informative, all u64
               9: copy_pack: ID?,           the pack that holds a copy of this checkpoint (blob type 4)
              10: [ [log: ID, hlc: u64] … ]?   retired logs: also in the state, but gone from storage }

PageRef = [ pack: ID, offset: u64, ct_len: u32, blob_index: u32, page_id: ID ]
```

The copy in `copy_pack` has exactly the same CBOR as the standalone object. It is omitted, and field 9 with it, if the CBOR exceeds 16 MiB.

Checkpoints are ordered by **rank** = `(generation, hlc, device)`. The greatest one that can be loaded completely is used.

### 10.2 Index pages

The state is a sorted list of key-value pairs, stored in a B+tree whose pages are blobs of type 3.

```text
IndexPage = { 1: page_id: ID,
              2: level: u8,                              0 for a leaf
              3: [ [key: bytes, value: bytes] … ]?,      leaf only
              4: [ [first_key: bytes, PageRef] … ]? }    other levels only

page_id = first 16 bytes of chunk_id( u8(level) ‖ CBOR(field 3 or field 4) )
```

Keys are sorted as byte strings. `first_key` is the first key below that child. An empty state is one leaf with an empty array.

To load a checkpoint, start at `root` and read all the pages. MUST check that the blob type is 3, that the `page_id` in the page equals the one in the
reference, and that no page appears twice.

**Where to split pages (SHOULD).** Readers accept any split. The reference engine chooses boundaries from the content, so that unchanged regions give identical
pages, which are reused:

```text
h(key) = FNV-1a 64: h = 0xcbf29ce484222325; for each byte b: h = ((h XOR b) · 0x100000001b3) mod 2^64

size of a leaf entry = len(key) + len(value) + 8        size of a child entry = len(first_key) + 64
close the page after an entry if
      (h(key) mod 64 = 0 and size ≥ 6 KiB)
   or (h(key) mod 4  = 0 and size ≥ 48 KiB)
   or size ≥ 256 KiB
```

Apply the same rule to the references of each level until a single page is left.

---

## 11. Records

| Key (first byte ‖ rest) | Record |
|---|---|
| `N` ‖ node ID | Node: a file or folder |
| `V` ‖ node ID ‖ version ID | Version of a file |
| `C` ‖ chunk ID (32) ‖ pack ID | Location of a chunk or chunk list |
| `P` ‖ pack ID | Data pack |
| `X` ‖ device ID | Device |
| `S` ‖ UTF-8 name | Setting |
| `O` ‖ object ID | Orphan |

Another first byte is a format error. Everything else (children of a folder, the list of the bin, name lookups) is computed.

### 11.1 Node

```text
Node = { 1: kind: u8?,                                   1 folder, 2 file
         2: created: Ts?,
         3: placement: [parent: ID, name: text, Ts]?,
         4: lifecycle: Lifecycle?,                       last one written, for older readers
         5: current: [version: ID, Ts]?,
         6: attrs: [Attrs, Ts]?,
         7: live: Lifecycle?,                            last Active or Trashed
         8: purge: Lifecycle? }                          the purge that reaches the furthest

Lifecycle = [0, Ts]                      Active
          | [1, Ts, TrashInfo]           Trashed
          | [2, Ts, observed: Ts?]       Purged

TrashInfo = { 1: original_parent: ID, 2: original_name: text, 3: path_hint: text, 4: size: u64, 5: item_count: u64 }
Attrs     = { 1: mtime: i64 ms?, 2: btime: i64 ms?, 3: mode: u32? }
```

Fields 4, 7 and 8 are explained in [§12.2](#122-lifecycle).

### 11.2 Version

```text
Version = { 1: created: Ts?, 2: size: u64, 3: mtime: i64 ms, 4: content: Content?, 5: based_on: ID?, 6: removed: Ts?, 7: acked: Ts? }
```

A record without `content` is a placeholder: a removal or an acknowledgement that arrived before the version. A version is **live** if it has content
and no `removed`.

### 11.3 File content

```text
Content = [0, [ [chunk_id, length: u64] … ]]                       up to 64 chunks
        | [1, [ [list_id, count: u32, bytes: u64] … ]]             more than 64 chunks
```

A **chunk list** is a blob of type 2. Its payload is the CBOR array `[ [chunk_id, length: u64] … ]` of at most 65,536 chunks; `list_id` is the
`chunk_id` of this payload, `count` is its number of chunks and `bytes` the sum of their lengths. The file is the concatenation of its chunks. An empty
file is `[0, []]`.

### 11.4 Other records

```text
Location = { 1: blob_type: u8, 2: offset: u64, 3: ct_len: u32, 4: plain_len: u32, 5: removed: Ts?, 6: blob_index: u32, 7: known: bool }
Pack     = { 1: size: u64, 2: added: Ts?, 3: condemned: Ts?, 4: uncondemned: Ts?, 5: forgotten: Ts?, 6: suite: u16, 7: epoch: u32 }
Device   = { 1: name: [text, Ts]?, 2: first_seen: Ts?, 3: last_seen: Ts?, 4: last_generation: u64, 5: forgotten: Ts?,
             6: [ [first: u64, last: u64] … ]? }       device_seq values whose transactions are in the state: sorted, disjoint, inclusive
Setting  = [ Value, Ts ]
Value    = [0, u64] | [1, bool] | [2, text] | [3, f64]
Orphan   = { 1: object_type: u8, 2: first_seen: Ts, 3: cleared: Ts? }
```

- A pack is **live** if it has `added` and no `forgotten`. It is **condemned** if `condemned` exists and is greater than `uncondemned`.
- A location is **usable** if it is `known`, has no `removed`, and its pack is live. Use locations in packs that are not condemned first.
- Packs that hold only index pages have no `P` record. The checkpoints refer to them.

---

## 12. Operations and merge rules

Each operation is a tagged array. `ts` is a new timestamp of the writer ([§13](#13-time)).

| Operation | Encoding |
|---|---|
| CreateNode | `[1, node, kind, parent, name, Attrs, ts]` |
| SetPlacement | `[2, node, parent, name, ts]` |
| SetLifecycle | `[3, node, Lifecycle]` |
| AddVersion | `[4, node, version, Version, make_current: bool, ts]` |
| RemoveVersion | `[5, node, version, ts]` |
| AckConflict | `[6, node, version, ts]` |
| SetAttrs | `[7, node, Attrs, ts]` |
| AddPack | `[8, pack, size, suite, epoch, ts]` |
| AddChunkLocations | `[9, pack, [ [chunk_id, blob_type, offset, ct_len, plain_len, blob_index] … ]]` |
| RemoveChunkLocations | `[10, pack, [chunk_id …], ts]` |
| CondemnPack | `[11, pack, ts]` |
| UncondemnPack | `[12, pack, ts]` |
| ForgetPack | `[13, pack, ts]` |
| SetSetting | `[14, key: text, Value, ts]` |
| SetDevice | `[15, device, name, ts]` |
| ForgetDevice | `[16, device, ts]` |
| RecordOrphan | `[17, object, object_type, ts]` |
| ClearOrphan | `[18, object, ts]` |

### 12.1 Merge rules

The result MUST be the same whatever the order of the operations, and when an operation is applied more than once. So every operation creates
the record if it is missing, and uses one of these rules:

- **LWW** (last writer wins): replace the value only if the new `ts` is strictly greater.
- **MIN** / **MAX**: keep the smallest / greatest `Ts`.
- **ONCE**: set it only if it has no value.

| Operation | Effect |
|---|---|
| CreateNode | `kind` ONCE; `created` MIN; `placement` LWW; `attrs` LWW; then apply the lifecycle `Active(ts)` |
| SetPlacement | `placement` LWW |
| SetLifecycle | See [§12.2](#122-lifecycle) |
| AddVersion | If the record has no `content`: copy the record, but `removed` and `acked` become the MAX of the old and new values. If `make_current`: `current` LWW |
| RemoveVersion, AckConflict | `removed` / `acked` MAX |
| SetAttrs | `attrs` LWW |
| AddPack | If `added` is absent: set `size`, `suite`, `epoch`. Then `added` MIN |
| AddChunkLocations | For each location that is not `known`: set all fields and `known = true`, and keep `removed` |
| RemoveChunkLocations | `removed` MAX. If the location does not exist: create it with `known = false` and zeros |
| CondemnPack, UncondemnPack, ForgetPack | `condemned` / `uncondemned` / `forgotten` MAX |
| SetSetting | LWW |
| SetDevice | `name` LWW; `first_seen` MIN; `last_seen` MAX |
| ForgetDevice | `forgotten` MAX |
| RecordOrphan | Create it if missing; `first_seen` MIN |
| ClearOrphan | Create it if missing, with `object_type = 0` and `first_seen = ts`; `cleared` MAX |

After each transaction, update the record of the device that wrote it, with `t = [hlc, device]` of the segment: `first_seen` MIN t, `last_seen` MAX t,
`last_generation` = the maximum of itself and `base_generation`, and add `device_seq` to `included_sequences`. Merge ranges that touch or overlap, but never
fill a gap: a missing number is a transaction that has not arrived.

### 12.2 Lifecycle

A permanent delete must only remove what its author had seen. So a purge carries `observed`, the newest lifecycle its author knew. Let the
**bound** of a purge be `observed`, or its own `ts` if `observed` is absent (older data).

To apply a lifecycle `L`:

1. If `live` and `purge` are both absent and `lifecycle` is present (an old record), copy `lifecycle` to `purge` if it is a purge, else to `live`.
2. `lifecycle`: LWW.
3. If `L` is a purge: replace `purge` if `(bound, ts)` is greater. Otherwise `live`: LWW.

**Effective lifecycle.** `purge` applies if there is no `live`, or if `live.ts ≤ purge.bound`. Otherwise `live` applies. For an old record,
use field 4 for the one it corresponds to.

**`observed` of a new purge** = the maximum of `live.ts` and the bound of the current `purge`, if any.

| History | Result |
|---|---|
| Trashed at 2, purged at 9 having seen 2 | Purged |
| Trashed at 2, restored at 3, purged at 9 having seen only 2 | Active: the restore was not seen |
| Trashed at 2, restored at 3, purged at 9 without `observed` | Purged |

---

## 13. Time

`hlc` is a hybrid logical clock: 48 bits of milliseconds, then a 16-bit counter. `Ts = (hlc, device)`; compare `hlc` first, then the device ID as bytes.

```text
next():     hlc = max(hlc + 1, now_ms << 16);  save it;  return [hlc, device_id]
observe(x): hlc = max(hlc, x)
```

- Use a new value for each operation. Operations that create one thing (CreateNode with its AddVersion) can share a `ts`.
- After a sync, `observe` the `hlc` of all applied transactions **and** the `last_seen` of every device in the state. Without the second, a device
  whose clock is late loses to changes that it has already seen.
- The value MUST NOT go backwards, even after a restart: save it on the device.
- SHOULD warn when a device's `last_seen` is more than 24 hours in the future.

---

## 14. Effective view

Operations from different devices can be contradictory: two folders inside each other, a file in a folder that does not exist. Every
implementation MUST resolve these the same way, or users see different vaults. Compute the view from the records, in this order. It changes nothing in
the state.

1. **Parents.** Ignore nodes without `kind` or `placement`. If the parent is the node itself, is unknown, or is not a folder, the parent is the root; flag `RECOVERED`.
2. **Cycles.** In each cycle, the node with the greatest `(placement.ts, node ID)` moves to the root; flag `CYCLE`.
3. **Own state** of each node, from its effective lifecycle. Exception: if it is purged, but one of its versions was `created` after the purge's `ts`, it is
   *trashed*; flag `RESURRECTED`.
4. **State with ancestors**, from the root down:

   | Parent is | Node is |
   |---|---|
   | Active | Its own state |
   | Trashed | Purged if its own state is purged. Otherwise trashed; *explicitly* if its own state is trashed, else *implicitly* |
   | Purged | Purged, except if its own state is not purged and it changed after the purge (its `placement.ts`, or a version's `created`, is greater): then it is **rescued** |

   A rescued node is explicitly trashed, shown at the root, with the flag `RESURRECTED`. The purge time of a purged node, for its descendants, is the greatest `ts` of
   its own purge and the purges of its purged ancestors.
5. **Names** ([§14.1](#141-names)).
6. **Current version** of a file: `current.version` if that version is live. Otherwise the live version with the greatest `created`.
7. **Version conflicts** ([§14.2](#142-version-conflicts)); flag `VERSION_CONFLICT`.

Flags, for clients that expose them: `RECOVERED` 1, `CYCLE` 2, `NAME_CONFLICT` 4, `VERSION_CONFLICT` 8, `RESURRECTED` 16.

### 14.1 Names

**Creating a name:** normalize to NFC. Refuse an empty name, `.`, `..`, a name with `/` or NUL, or more than 255 bytes of UTF-8.

**Displaying a stored name.** Another client may have written a bad name. Never refuse it: devices would diverge. Cut it to 255 bytes at a character boundary, then
replace an empty name or `.` with `_`, `..` with `__`, and each `/` and NUL with `_`. *This is a security rule*: without it, exporting a file named
`../../.zshrc` writes outside the destination.

**Comparing names:** two names are the same if `casefold(NFC(name))` is the same (Unicode full default case folding).

**Conflicts.** Among the *active* children of a folder that have the same name, the one with the smallest `(placement.ts, node ID)` keeps it. The others, in this
order, get `stem (conflict <device> <YYYY-MM-DD>).ext`, with the name of the device and the UTC date of the placement; then `… <date> 2)`, `… <date> 3)` if that is
taken. Flag `NAME_CONFLICT`. Process the groups in the order of their folded name. The extension starts at the last `.` that is not the first character; folders have
none. Shorten the stem to stay within 255 bytes. A device without a name is shown by the beginning of its ID.

### 14.2 Version conflicts

Each version has `based_on`, the version that its author was editing. Two edits of the same version by different devices are a conflict.

1. Build the **chain**: the current version, its `based_on`, and so on. It ends with the first link that is not a live version: an unknown or removed version, or "none", the start of the file. This last link belongs to the chain.
2. For each other live version, follow `based_on` until a member of the chain. `first` is the last version before the chain. If a version that is not live comes first, or if the member
   is the current version itself, there is no conflict.
3. `sibling` is the chain member just after the one that was reached, towards the current version. If `first` and `sibling` were created by the same device,
   there is no conflict: this is an older version, or an undo.
4. The other versions are the **branches**. The conflicts to show are the branch versions on which no other branch version is based, and that have no `acked`.

---

## 15. Settings

| Key | Type | Default | Range |
|---|---|---|---|
| `pack.target_size` | u64 | 33,554,432 | 1–256 MiB |
| `compression.enabled` | bool | true | |
| `compression.level` | u64 | 3 | 1–19 |
| `dedup.enabled` | bool | true | |
| `writes.verify` | bool | false | |
| `gc.grace_days` | u64 | 14 | 7–3650 |
| `trash.retention_days` | u64 | 30 | 0–36,500; 0 = no limit |
| `versions.max_count` | u64 | 20 | 0–1,000,000; 0 = no limit |
| `versions.max_age_days` | u64 | 90 | 0–36,500; 0 = no limit |
| `compaction.min_live_ratio` | f64 | 0.5 | 0–0.8 |
| `vault.display_name` | text | | |
| `slots.<slot ID>.label` | text | | |
| `slots.<slot ID>.check` | text | | Type of the unlock method (`password`, `recovery key` or `passkey`), a space, then the SHA-256 of its file in `keys/` in lowercase hexadecimal. The integrity check compares it, to find a damaged or missing file |
| `crypto.write_suite` | u64 | 1 | [§16.6](#166-vaults-changed-by-a-newer-version); never written today |
| `required_features.<name>` | bool | | [§16.6](#166-vaults-changed-by-a-newer-version); never written today |

Writers refuse values out of range and unknown keys. Readers MUST clamp a stored value to its range, and use the default if the type is wrong: a client that takes
`gc.grace_days = 0` literally would delete data that others still need.

---

## 16. Opening and synchronizing

### 16.1 State on the device

Each installation has its own `device_id`. **Two running writers MUST NOT share a device ID or its local state**, and a copied profile needs a new one: the reference engine notices that the files of its state were copied. Save:

| Data | Why |
|---|---|
| `device_id`, last `hlc` | Order of operations |
| Last `device_seq` | Never use a number twice, also when two sessions of the device overlap |
| Epochs that were replaced by a newer one | Refuse old keys |
| Greatest checkpoint generation, last checkpoint used, own logs | [Rollback detection](#23-rollback-detection) |
| When each unreadable or incomplete object was first seen | [Waiting for a complete view](#164-incomplete-views) |
| Clock observations | [Clock safety](#211-conditions) |
| Journal | [Interrupted commits](#173-commit) |
| Drafts | Texts that could not be saved before the vault was locked (macOS app) |

The format of this data is private to each implementation. It is not encrypted, except the journal, which contains encrypted log objects, and the drafts. Never save keys in it.

### 16.2 Opening

1. Read and check `sealdrive.json`. It can be lost ([§4](#4-plaintext-objects)).
2. List `keys/`, unlock one slot ([§6](#6-key-slots)).
3. If this device has seen a newer epoch replace the bundle's `write_epoch`, refuse it: the slot is from before a rotation.
4. Derive the keys, then sync.

### 16.3 Sync

1. **Checkpoints.** List `checkpoints/`, read the unknown ones. Ignore those that are empty: their content has not arrived yet. Take them by descending rank, and use the first one whose index loads completely. A checkpoint can arrive before
   its packs: remember that a better one exists.
2. **Covered logs.** `covered` = the included and retired logs of this checkpoint, and those of its ancestors (following `parent`) that are known.
3. **Logs.** List `logs/`, **after** the checkpoints. Read those that are new and not in `covered`.
4. **State.** If the checkpoint changed, start again from its state. Group the logs not in `covered` by `txn_id`, and apply each complete transaction once.
5. Forget cached logs that are no longer listed, except this device's own logs that are not covered. Otherwise a log deleted by cleanup could bring back a file whose
   tombstone is already gone.
6. `observe` the times ([§13](#13-time)), run the [rollback checks](#23-rollback-detection), and replay the [journal](#173-commit).

The order in which transactions apply does not affect the result; the reference engine uses `(hlc, txn_id)`.

If an object uses an unknown key epoch, the master key was rotated by another device. Stop writing, and ask the user to unlock again.

### 16.4 Incomplete views

A sync service may still be downloading. An implementation MUST NOT write a checkpoint, or delete anything, while the view is incomplete:

- a listed log, or a checkpoint better than the one in use, cannot be read, and was first seen less than G ago;
- a transaction misses some of its parts. It is *pending*. It becomes *abandoned* when this device first saw it more than G ago **and** its `hlc` is older than G. It is then
  ignored, and applied if it completes after all.

After G, an unreadable object is considered damaged and no longer blocks, unless a newer version wrote it ([§16.6](#166-vaults-changed-by-a-newer-version)).

### 16.5 Coming back after an absence

Data that a device plans to refer to may have been deleted while it was suspended. Before each write, if the last complete listing is at least 2 days old, or if the clock went
backwards, sync again and require a complete view. Then check that every existing chunk used by the transaction can still be read. This is why G has a minimum of 7 days.

### 16.6 Vaults changed by a newer version

An older version would delete what it does not know: cleanup removes what its state does not use, and its next checkpoint only has the records that it understands. So **only read the vault: write nothing, delete nothing**, as soon as you find one of these:

- a setting `required_features.<name>` that you do not know, with a value other than `[1, false]`;
- a setting `crypto.write_suite` other than `[0, 1]`;
- a log or a checkpoint whose envelope has a greater version or suite;
- a log or a checkpoint that authenticates, but whose `schema` is greater, or that you cannot decode. The pages and the records of the index count too;
- a marker with a greater `layout`.

Such an object never becomes *damaged*. If you cannot read the best checkpoint, use an older one. If you cannot read any, do not open the vault: it would look empty.

**To extend the format** (see also [Compatibility](#compatibility)), first publish `required_features.<name> = [1, true]`, in a transaction of its own with only the operations of this document. Store it before anything that uses the feature. A new optional field needs this too: older versions ignore it, then leave it out of their
checkpoints. Use one setting per feature: a setting has one value, so with a list, two devices that add a feature at the same time would lose one. For a new layout, publish it at least G before you delete `sealdrive.json`, as older versions write a lost marker again.

---

## 17. Writing

### 17.1 Chunking

FastCDC with a keyed gear table. MIN = 524,288, AVG = 1,048,576, MAX = 8,388,608 bytes.

```text
next_chunk_length(data):                       data = the rest of the file
    n = min(len(data), MAX)
    if n ≤ MIN: return n
    h = 0                                      u64, wraps
    for i from MIN to n − 1:
        h = (h << 1) + gear[data[i]]
        length = i + 1
        mask = 0xFFFFFC0000000000 if length ≤ AVG else 0xFFFFC00000000000      top 22 bits, top 18 bits
        if (h AND mask) = 0: return length
    return n
```

The hash starts at the byte at index MIN with `h = 0`; the bytes before it are not hashed. Repeat until the end of the file. An empty file has no chunks. Different boundaries are
readable by all clients, but do not deduplicate against existing data.

### 17.2 Storing chunks

For each chunk, `id = chunk_id(chunk)`:

1. If this transaction already stored it, use it.
2. If `dedup.enabled` and there is a usable location in a pack that is **not condemned**, read it from storage and check it ([§18](#18-reading)). If it is intact, use it.
   Do not trust the index alone: a new file would depend on data that may be damaged.
3. Otherwise add it to the open pack. If all existing copies were damaged, retire them in the same transaction with `RemoveChunkLocations`, and read the new pack back before committing.

If `writes.verify`, read every new pack back before committing, and publish nothing if one is not what was written. The setting asks this of writers; readers ignore it.

Seal and upload the pack when the next blob would exceed `pack.target_size`. If the file has more than 64 chunks, store its chunk lists in the same way.

### 17.3 Commit

```mermaid
sequenceDiagram
    participant W as Writer
    participant S as Storage
    participant J as Journal
    W->>S: 1. put all packs
    W->>W: 2. build and encrypt all log parts
    W->>J: 3. save the encrypted parts
    W->>S: 4. put the parts
    Note over S: committed when the last part is stored
    W->>W: 5. apply, save the local state
    W->>J: 6. delete the entry
```

The order is a MUST: a log never refers to a pack that is not stored, and the local journal exists before the first log is published.

Operations of a new file:

```text
SetDevice                  only if this device's name is not in the state, or changed
AddPack, AddChunkLocations for each new pack
CreateNode                 only for a new file
AddVersion                 make_current = true, based_on = the version that was edited, or absent for a new file
```

`based_on` is the version the user *opened*, not the current one when saving: this is how a concurrent edit is detected.

**Errors in step 4.** If the storage refuses permission for the first part, nothing was published: delete the journal entry and report a failure. After any other error, the
outcome is **unknown**: the object may have been stored. Keep the entry and let the next sync finish it.

**Replay.** For each entry, after a sync:

- If the checkpoint covers all of its logs, or its device record includes the `device_seq` and has a `last_seen` at or after the `hlc` of the entry, delete the entry. **Do not publish it again**: that could bring back deleted files.
- Otherwise check that the packs and chunks it refers to exist, and that its parent folders and files are still active. If not, keep the entry for a later attempt, and report it.
- Upload the missing parts with the **same IDs and bytes**. If an object already exists with other bytes, it is a truncated upload of this same device: replace it. This is the only
  case where an object is replaced.

---

## 18. Reading

To read a chunk or a chunk list, for each usable location, those in condemned packs last:

1. Read the pack's 48-byte header (it can be cached), check its type, and derive the object key.
2. Read `ct_len` bytes at `offset`, and decrypt with `nonce(1, blob_index)`.
3. Decompress. Check the blob type and the length.
4. Check that `chunk_id(payload)` is the expected ID.

If a check fails, try the next location, then those that a compaction removed, while their packs are still there. If all fail, report an **integrity error**. If the packs are missing, report that the content is **not available yet**: a
sync service may still be downloading it. Never return data that failed a check.

To read a file, load its chunk lists if any, and check `count` and `bytes`. The sum of the chunk lengths MUST equal the `size` of the version. For a range, read only the chunks it covers.

---

## 19. Tree, recycle bin and versions

All of these are ordinary transactions. Check the preconditions against the effective view.

| Action | Operations |
|---|---|
| Create a folder | CreateNode, kind 1 |
| Rename, move | SetPlacement. Refuse a taken name, and a move into the folder itself or a descendant |
| Copy | For each active item: CreateNode with a new ID, and AddVersion with the content of the current version and no `based_on`. No data is uploaded |
| Set a setting, name a device | SetSetting, SetDevice |

### 19.1 Recycle bin

**Delete.** For each *selected* item: `SetLifecycle(Trashed(ts, info))`. Do not write anything for the descendants, nor change the placement. `info` has the parent, the displayed name, the full path, the
total size and the number of items (itself included), as they were.

**List.** The bin shows the nodes that are *explicitly* trashed and whose parent is active. Sort by time of deletion, newest first. An item inside a deleted folder can be browsed in it, but is not an entry of
the bin. For a resurrected or rescued item, use the time of the purge.

**Restore**, to the original folder or another one:

1. The node must be trashed, explicitly or not. The destination must be active; if the original folder is not, ask for another.
2. If the name is taken, use `stem (restored).ext`, then `stem (restored 2).ext`, and so on.
3. If the parent or the name changes, or if the node was rescued: `SetPlacement`.
4. If the node's own state is trashed: `SetLifecycle(Active(ts))`.

Restoring one item out of a deleted folder therefore needs only the new placement. A restored folder comes back with its content, except the items that were deleted separately before: they become entries of the bin.

**Delete permanently.** Only for a trashed node: `SetLifecycle(Purged(ts, observed))`, with `observed` from [§12.2](#122-lifecycle). The descendants follow. "Empty the bin" does this for every entry of the list, not for
"everything trashed", so that an item added meanwhile by another device is kept.

**Automatic purge** is part of maintenance ([§21.2](#212-retention)). A purge deletes no data by itself: garbage collection does it later.

| Concurrent actions | Result |
|---|---|
| Purge, and a restore that it had not seen | Active |
| Purge, and a new version saved after it | In the bin, `RESURRECTED` |
| Purge of a folder, and an item added or moved into it after | The item alone is in the bin, at the root |
| Trash, and a new version | In the bin, with the new version |

### 19.2 Versions

- **Restore a version:** AddVersion with a new ID, the old `content`, `size` and `mtime`, `based_on` = the current version, `make_current`.
- **Delete a version:** RemoveVersion. Refuse the current one.
- **Resolve a conflict** by keeping version K: if K is not current, restore it as above. Then AckConflict for **every** version of the conflicting branches, not only for the ones shown: the others would appear
  as conflicts when retention removes the last one.

---

## 20. Writing a checkpoint

Write one when the vault has none, or when, since the last one, there are more than 10,000 operations, more than 256 logs, more than 16 MiB of logs (the stored size of the objects), or it is more than 24 hours old and there is a new log. These limits are a SHOULD. For the operations and the size, count only complete transactions: a checkpoint cannot include the others, and would stay due.

1. Sync. Stop if the view is incomplete, a rollback is suspected, the keys are old, or a journal entry is waiting.
2. `included` = the listed logs whose effects are in the state. **Include a transaction entirely or not at all.**
3. Copy the state and prune it (below).
4. Write the pages into packs. Reuse the unchanged pages of the previous checkpoint. The reference engine rewrites everything if they are spread over more than 32 packs, or use an old epoch.
5. `generation` = 1 + the greatest generation ever seen by this device. `parent` = the checkpoint in use.
6. `retired` = the retired logs of the parent that are less than G old, plus its included logs that are no longer listed, with the `hlc` of the new checkpoint.
7. Put the packs, then read all the pages back, reused ones included. If a reused page cannot be read any more, start again from step 4 without reusing any.
8. Put the checkpoint. If the process stops before this step, the packs are orphans.

Two devices can write a checkpoint at the same time: the rank decides. The logs that only the loser included are still in storage, and are applied on top of the winner.

### 20.1 Pruning

Tombstones must live long enough for all devices to see them. Remove from the copy, with `cutoff = now − G`:

- purged nodes with all their versions, if they were purged before the cutoff, have no version created after it, and no remaining node has them as its stored parent. Work from the leaves up;
- versions whose `removed` is before the cutoff;
- locations whose `removed` is before the cutoff, except in a pack that is live and condemned: garbage collection still needs them to check the replacements;
- packs whose `forgotten` is before the cutoff, with their locations;
- devices whose `forgotten`, and orphans whose `cleared`, is before the cutoff.

If maintenance is deferred because the time is uncertain ([§21.1](#211-conditions)), prune nothing.

---

## 21. Maintenance

Any device can run it, and several at the same time. There is no lock: each step is safe by itself. The order is retention, compaction, garbage collection, orphans, checkpoint, cleanup. An object that is damaged, missing or refused stops only the step that needs it: report it, and go on with the others.

**These are the only algorithms that destroy data. Every condition below is a MUST.**

### 21.1 Conditions

Before each step, and again just before deleting: the view is complete ([§16.4](#164-incomplete-views)), no transaction is pending, the journal is empty, the keys are current, no rollback is suspected, and a checkpoint is loaded.

**Clock safety.** A wrong clock can make everything look older than G. Wait for G, counted from the detection, before any destructive step when:

- the wall clock and the monotonic clock of the process differ by more than 24 hours;
- after a restart, the last observation is more than 14 days ago, or in the future;
- on the first use on this device, the newest change in the vault is more than 24 hours old.

After a restart, a shorter absence can also be a clock that was moved. It counts for 24 hours at most: subtract the rest from every age that spans it. Without this, a clock 13 days ahead
deletes a pack that another device has just used again.

The user can end this wait, and make the absences count, by confirming that the date of the device is right.

When the newest change known from a device is dated more than 24 hours in the future, save that date and when it was first seen. Every date of that device up to that one is replaced by the time it was first seen, if that is
earlier, in each decision about an age. Without this, one wrong clock would stop cleanup for years: the next changes of every device are dated after it ([§13](#13-time)).

### 21.2 Retention

- **Bin:** purge the explicitly trashed nodes that were trashed more than `trash.retention_days` ago, with `observed` = the time of the trash operation.
- **Versions:** for each file, sort the live versions except the current one, newest first. Remove those at position ≥ `max_count − 1` (from 0), and those older than `max_age_days`. If a conflict has a version to show that is less than
  30 days old, keep all the versions of the branches and of the chain that connects them to the current one: without it, the conflict can no longer be recognized.

### 21.3 Live data

A chunk or a chunk list is **live** if it is used by a version that is not removed, of a node that is not purged. Nodes in the bin count. To compute this, read all the chunk lists. **If one cannot be read, do not compact or collect anything:** what it refers to is unknown. Orphans, the checkpoint and cleanup do not need it.

### 21.4 Compaction

Candidates are the live packs that are not condemned, hold some live data, and:

- have an old key epoch or suite; or
- have less than `compaction.min_live_ratio` of live bytes, comparing the sums of `ct_len`; or
- are smaller than a quarter of the target size and more than 1 hour old, if there are at least two and together they reach the target size.

Copy each live blob into a new pack, after checking it. Read the new pack back. In one transaction: AddPack, AddChunkLocations, then for each old pack RemoveChunkLocations **for the copied blobs only**, and CondemnPack. If a blob cannot be read from any of its locations, do not condemn its pack: only the copied blobs leave it.

Always make your own copy, even if another pack has one: another device may be compacting that pack and relying on yours.

### 21.5 Garbage collection

```mermaid
stateDiagram-v2
    [*] --> Live: AddPack
    Live --> Condemned: nothing live in it,<br/>and added more than G ago
    Condemned --> Live: holds the only copy<br/>of a live chunk
    Condemned --> Deleted: condemned more than G ago
    Deleted --> [*]: ForgetPack
```

1. Condemn the packs with no live data that were added more than G ago. A newer pack may belong to a transaction that this device has not seen.
2. Uncondemn the condemned packs that hold the only usable copy of live data.
3. Select the packs condemned more than G ago. For every live chunk with a location in one of them, including removed locations, read and check a copy in a pack that is not condemned. If there is none, store the chunk again from the old pack, remove the locations that cannot be read, and condemn the old pack again, for another G. If the old pack cannot be read either, keep it.
4. Delete the packs, then publish ForgetPack. In the other order, a crash would leave a file that nothing tracks.

The locations of a condemned pack stay in the index, so that a device that was late can still use them.

**Orphans** are listed packs without a live `P` record that no retained checkpoint uses. *Retained* checkpoints are the one in use, its parent, and all those less than G old. If one of these cannot be read, skip this step.

- First time: RecordOrphan (`object_type` 1). More than G later: delete it, then ClearOrphan. If it is referenced again: ClearOrphan.
- Only delete a pack whose footer opens with the keys of this vault. Another one can be the data of a device that replaced the master key at the same time ([§24](#24-changing-keys)), or of another vault. Exception: an empty file, which a program stopped during a write can leave behind.

### 21.6 Cleanup

First read the checkpoint in use from storage again, with all its pages. Then delete:

- **logs** that the checkpoint in use includes, **and** that a checkpoint at least G old included (it can be the same one);
- **checkpoints** more than G old with a lower rank than the one in use, except its parent;
- temporary files more than a day old.

Never delete the parts of an incomplete transaction, even abandoned, nor the packs that they name. Its device may have saved all of it, and a sync service delivered only some parts here: the deletion would reach every device.

### 21.7 Timeline of a deleted file

With the default settings, daily maintenance, and a file alone in its pack:

| Day | Event |
|---:|---|
| 0 | Saved |
| 1 | Moved to the bin |
| 31 | Purged by retention (more than 30 days). In the same run, its pack is condemned |
| 45 | The pack is deleted (condemned 14 days ago) |

This is the result of a run of the CLI with a simulated clock.

---

## 22. Integrity checks

| Check | When | Detects |
|---|---|---|
| GCM tag | Every decryption | Any change of content, header, name, type, vault or position |
| `chunk_id` | Every chunk read | An error in the index, a bug of a writer |
| Sum of lengths | Opening a file | A missing or extra chunk |
| `page_id` | Loading an index | A reference to the wrong page |
| Zero padding | Every structured object | A bug of a writer |
| Read-back | Key slots, compacted packs, repairs | Bad writes |

**Structural verification** checks that every live pack exists with the recorded `size`, that the logs in use and all the pages of the retained checkpoints can be read, and that every live chunk has a usable location. It does not read file data.

**Full verification** also downloads every pack, including index packs. It checks the footer, the directory, contiguous offsets, every blob and its ID, and that the directory agrees with the index. Then it checks that every retained version, including those in the bin, can be
read completely.

Report separately *damaged blobs* and *files that cannot be read*: a damaged blob may have another copy. If the view is incomplete, report the result as **incomplete**, never as good.

**Repair.** There is no redundancy in the format. Writing the same content again replaces damaged chunks ([§17.2](#172-storing-chunks)). If the standalone checkpoint is lost, an implementation can find a copy in the packs (blob type 4).

---

## 23. Rollback detection

The storage can present an old state, in which every object is authentic. Each device compares with what it remembers, and suspects a rollback if:

- the generation of the checkpoint in use is lower than the greatest one seen. No readable checkpoint counts as 0;
- one of its own logs is neither listed, nor covered by the checkpoint, nor in the journal;
- one of its own logs that a checkpoint covered is no longer covered nor listed, or the last checkpoint it used is gone, and it is too early for anybody to have deleted it: less than G − 1 day after the date of that checkpoint. A checkpoint is not gone if the one in use descends from it.

The suspicion stays until the objects come back, or until the user accepts the state shown by the storage. Meanwhile, refuse checkpoints, maintenance and key rotation. Reading and saving still work.

If a checkpoint authenticates but comes from a newer version that you cannot read, there is no suspicion: it explains what is gone. Keep what you remember, for when you can read it.

To accept, forget what is missing, and compute the state again from what is in storage. A new device has no memory: it cannot detect a rollback.

---

## 24. Changing keys

**Add a method:** sync, build a slot with the current bundle, put it, and read it back.
**Remove a method:** delete its slot. Refuse to delete the last one.
**Change a password:** add the new slot, then remove the old one.

None of these revokes anything: an old copy of a slot still opens the same VMKs.

**Rotate the master key:**

1. Sync, and require the conditions of [§21.1](#211-conditions), except clock safety.
2. New VMK, epoch = the greatest one + a random number from 1 to 65,536. Two devices can do this without seeing each other: with the same number for two keys, each would take the other's data for damaged data. The new bundle has **all** the VMKs, the new `write_epoch`, and the same `dedup_epoch`.
3. Write the new slots. A slot can only be made with its own secret, so all methods must be entered again.
4. List `keys/`. If there is a slot that you do not know, or if an old one is missing, another device is changing the keys: delete your slots and stop.
5. From now on, use the new epoch. Publish a SetDevice operation: when other devices see an unknown epoch, and a slot that has one, they stop writing and ask to unlock again.
6. Delete the old slots.
7. **Migrate:** run compaction, which selects all the packs of the old epoch, then write a checkpoint without reusing any page. Old objects disappear after the grace period.

Keep the old VMKs in the bundle: a device that had not seen the rotation may still have published changes with them. Because of this, a person who has an old VMK and can write to the storage can still add changes. After a leak, move the files to a new
vault.

---

## 25. Multiple users

The format has **devices, not users**. An implementation MUST NOT present the following as security guarantees:

- **Rights.** Everyone with a VMK can read and change everything, including settings and key slots.
- **Author.** `device` and `device_name` are declared by the writer. GCM proves that the writer had the key, not who they were.
- **Removal.** Deleting a slot does not take the key back from somebody who had it.

| Need | Use |
|---|---|
| Several people in a vault | One key slot per person. The names are in `slots.<id>.label` |
| Separation between people | One vault per person or group |
| Read-only, or no access | The permissions of the storage. The server only reads ([§26](#26-server-api)) |
| Remove a person | Revoke their storage access, rotate the master key, migrate |

A malicious member is still limited by some rules, which protect the devices of the others: name cleaning ([§14.1](#141-names)), clamped settings ([§15](#15-settings)), size and Argon2id limits, and changes dated in the future ([§21.1](#211-conditions)).

---

## 26. Server API

The server gives the encrypted objects of the vaults in its folders, by name. It only reads, has no login, and never looks inside encrypted objects.

| Request | Success |
|---|---|
| `GET /api/v1/vaults` | 200, JSON `[{vault_id, label}]`. `label` is the public label, or the name of the folder |
| `GET /api/v1/vaults/{vault}/objects?prefix=&cursor=&limit=` | 200, JSON `{items: [{name, size}], next_cursor}` |
| `GET`, `HEAD …/objects/{name}` | 200, or 206 for a single `Range` |

- Lists are sorted by name. `limit` is 1 to 5,000, 1,000 by default. Follow `next_cursor` until it is `null`; if a page fails, the whole list fails. The marker is not listed.
- Errors are `{error, message}`: 400 invalid name or unknown host name, 404 not found, 404 or 405 for any other method, 503 the folder of the vault can't be reached now. Never take a 503 for a missing object.

---

## 27. Differences from the design documents

[specs/](../specs/README.md) describes the intended design, and [specs/15](../specs/15-implementation-notes.md) lists known differences. The differences below matter for compatibility.

| Topic | Design | Code |
|---|---|---|
| Setting value | Any CBOR value | Tagged: `[0, u64]`, `[1, bool]`, `[2, text]`, `[3, f64]` |
| `D` and `T` records (children, bin) | Stored | Not stored; computed in memory. They are errors in an index |
| Index page | One field for both kinds; random ID | Fields 3 and 4; the ID is computed from the content |
| First key of an inner page | Can be empty | The real first key |
| Page size | 64 KiB target, 1 MiB maximum | 48 KiB target, 256 KiB maximum |
| Label of a key slot | In the bundle | In the setting `slots.<id>.label` |
| `crypto.write_suite`, `required_features.<name>` | Written when needed | Read, never written ([§16.6](#166-vaults-changed-by-a-newer-version)) |
| `maintenance.claim`, `stats.*` | Defined | Do not exist |
| Old VMKs | Removed after migration | Kept forever |

---

## 28. Implementation checklist

**Reader.** This is enough to export a vault:

1. Marker, key slots, key derivation ([§4](#4-plaintext-objects)–[§6](#6-key-slots)).
2. Envelope and blobs ([§7](#7-envelope), [§8](#8-packs)).
3. Best checkpoint and its pages ([§10](#10-checkpoints-and-index-pages)), then the logs it does not cover ([§16.3](#163-sync)).
4. Merge rules and view ([§12](#12-operations-and-merge-rules), [§14](#14-effective-view)). Clean the names before you write to a disk.
5. Read the files with all the checks ([§18](#18-reading)).

**Writer**, in addition:

6. A device identity that is never shared, a clock that never goes back, and a sequence number ([§13](#13-time), [§16.1](#161-state-on-the-device)).
7. Packs before logs, and a journal ([§17.3](#173-commit)).
8. A new sync after an absence ([§16.5](#165-coming-back-after-an-absence)).
9. A stop when the epoch is unknown ([§16.3](#163-sync)), or when a newer version has changed the vault ([§16.6](#166-vaults-changed-by-a-newer-version)).

A writer can leave checkpoints and maintenance to other clients. **Do not implement maintenance partially**: a missing condition of [§21](#21-maintenance) loses data.

**Tests to run:**

- The vectors of [§29](#29-test-vectors).
- Apply the same operations in random orders, some twice: the records must be identical.
- Open a vault written by the CLI and compare all the files. Write to it, then run `sealdrive verify --full`.
- Stop the writer after each `put`: the vault must open, and the save must be there completely or not at all.
- Change one byte of each type of object: reading must fail, and not return wrong data.

---

## 29. Test vectors

Bytes are in hexadecimal. `X..Y` is a sequence of increasing bytes. These values were computed by an independent implementation of this document. The CLI opened the vault made of these objects (with a marker and a checkpoint), read the file, and
`verify --full` passed. `crates/sealdrive-core/tests/vectors.rs` checks them on every change of the code, and `vectors/operations.txt` next
to it has an encoded example of each operation.

### Inputs

| Name | Value |
|---|---|
| `vault_id` | `00..0f` |
| VMK, epoch 1 | `20..3f` |
| Password | `correct horse battery` |
| Slot ID | 16 × `51` |
| `kdf_salt`, `wrap_nonce` | `40..4f`, `50..5b` |
| Argon2id | m = 131072, t = 3, p = 1 |
| Device ID | 16 × `d1` |
| Time | 1798498000000 ms |

### Keys

| Name | Value |
|---|---|
| Argon2id output | `1633704469f9c359378ac46a96a20406a416ea8c179d433b3fc1b4acc6ac0cc0` |
| KEK | `c26f100f0dd0304cdde6bcebe8dc311b6dae99bc025aa8018d1146952412c10d` |
| `prk` | `544f79f819daec0300c1c1ae20ce2e6d231f61db928034cf62148843877c4a49` |
| `object_root` | `e1c7ddf76ddd4cc2a6d41103563279b25ae389eba497fade60f9bf2ae6bbe94a` |
| `chunk_mac` | `15b1adb0b730f2a38279c6bcea7870ce40069c21e5b247aab34c5dccea2f4244` |
| `gear[0]`, `gear[255]` | `0x818f0fc670781eba`, `0xc60caf637c6e3834` |

**Key slot** with these inputs, `flags` = 0, no label, `created` = the time above: 169 bytes, SHA-256
`5f87c3301c856e592f1cc48af3604765813dca1f15a7d41a2f74acfc320d1cb0`

### Pack

Pack ID 16 × `a1`, salt `60..7f`, epoch 1, `created` = the time above, the device above. One blob: data, codec 0, payload `hello world\n` (12 bytes).

| Name | Value |
|---|---|
| `chunk_id` | `6761ef4ceb887756f92ee3e9e078ac12db514b7fb7a65622df9d7432c5a3bc79` |
| Object key | `2e0469f6e00217976de0c2dfe1748a864ec619cdf34eec252303702ccab16ab6` |
| Blob 0, at offset 48 | `0ca1da5b90bdb958e6442a97114615bad86c9a640a219ef6a9e74978be39` |
| Whole pack | 4096 bytes, SHA-256 `3d3be8870d0e8ae48ac11a83aeafac6a1db6b4fa95714d00529fb7460a00d3e5` |

### Log segment

Log ID 16 × `b1`, salt `80..9f`, epoch 1. It registers the device `indep`, sets the vault's name to `From the spec`, adds the pack above, and creates `/hello.txt` (node 16 × `f1`, version 16 × `e1`, transaction 16 × `c1`). CBOR:

```text
aa01010250d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d103010450c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c105000601071b01a2bed59c80000509000a86840f
50d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d165696e646570821b01a2bed59c80000250d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1840e727661756c742e6469
73706c61795f6e616d6582026d46726f6d207468652073706563821b01a2bed59c80000350d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1860850a1a1a1a1a1
a1a1a1a1a1a1a1a1a1a1a11910000101821b01a2bed59c80000450d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1830950a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1
a1818658206761ef4ceb887756f92ee3e9e078ac12db514b7fb7a65622df9d7432c5a3bc79011830181e0c00870150f1f1f1f1f1f1f1f1f1f1f1f1f1f1
f1f10250000000000000000000000000000000006968656c6c6f2e747874a2011b000001a2bed59c80021b000001a2bed59c80821b01a2bed59c800001
50d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1860450f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f150e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1a401821b01a2bed5
9c80000150d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1020c031b000001a2bed59c80048200818258206761ef4ceb887756f92ee3e9e078ac12db514b7fb7
a65622df9d7432c5a3bc790cf5821b01a2bed59c80000150d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d10b65696e646570
```

Whole object: 4096 bytes, SHA-256 `54129fd32fcace70b7651cf6c71728bdcf74ecdb703a79eca332bc6cf42f2a66`

### Chunking

Data: the first 10,000,000 bytes of `SHA-256(u32 LE 0) ‖ SHA-256(u32 LE 1) ‖ …`. Its SHA-256 is `82279a82fc0e4247b5af8068efe23f0737985116b02130beb874ae6e6854c3e7`. With the `gear` table above:

```text
chunk lengths: 1106545, 2446263, 1205184, 3094955, 1246898, 732089, 168066
first chunk_id: 8657422187dbee4ee74488be75518121c774ee1c08844105a952171491652e1e
```

### Other functions

| Function | Result |
|---|---|
| `padme(0)`, `padme(4096)` | 4096, 4096 |
| `padme(4097)`, `padme(10000)` | 4352, 10240 |
| `padme(65537)`, `padme(1000000)` | 67584, 1015808 |
| `padme(33554433)` | 34603008 |
| FNV-1a 64 of `hello` | `0xa430d84680aabd0b` |
| `page_id` of an empty leaf (`00 80`) | `337633c9081c92a9e5ce597045d181b3` |
