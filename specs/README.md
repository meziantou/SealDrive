# SealDrive — Specification

SealDrive is an open-source, client-side encrypted file vault. A **vault** holds a tree of folders and files. Everything is encrypted on the user's device before it reaches storage. Storage is a dumb container of opaque, immutable objects: a local folder (which can sit inside a OneDrive, Google Drive or Dropbox folder). Later it can be S3, WebDAV and others.

It is in the same family as Cryptomator, restic and Duplicacy, with these differences:

- It hides **metadata** as well as content. File names, folder structure, file count and file sizes are not visible to the storage provider, because all data is packed into fixed-format, padded pack objects.
- It **never modifies a stored object**. Every change adds new immutable objects; old ones are deleted later. This suits sync clients and object stores, and makes crashes safe.
- It is **multi-writer and lock-free**. Several devices can write to the same vault through an eventually consistent sync service without a lock file.
- It has a **recycle bin** and **file version history**.
- **Crypto agility** is built in. Every object records its cipher suite and key epoch, so a vault can be re-encrypted in the background when a better algorithm is adopted.

## Status

Version 1.0. The documents use **MUST / SHOULD / MAY** as in RFC 2119.

These documents describe the design. For the storage as it is implemented, see the [overview](../docs/storage-overview.md) and the [format specification](../docs/storage-format.md).

## Document map

| # | Document | Content |
|---|----------|---------|
| 01 | [Requirements](01-requirements.md) | Goals, non-goals, functional and non-functional requirements |
| 02 | [Architecture](02-architecture.md) | Components, Rust workspace, core API, data flow |
| 03 | [Threat model](03-threat-model.md) | Assets, adversaries, guarantees, what leaks |
| 04 | [Cryptography](04-cryptography.md) | Algorithms, key hierarchy, key slots, envelopes, crypto agility |
| 05 | [Vault format](05-vault-format.md) | On-disk layout and byte-level formats of every object |
| 06 | [Index and write-ahead log](06-index-and-wal.md) | Metadata database: operations, log segments, checkpoints, multi-writer merge |
| 07 | [Storage backends](07-storage-backends.md) | Backend abstraction, local folder, read-only HTTP, future cloud backends |
| 08 | [File operations](08-file-operations.md) | Read/write algorithms, recycle bin, versions, conflicts |
| 09 | [Maintenance](09-maintenance.md) | Checkpointing, retention, garbage collection, compaction, migration, verify, repair |
| 10 | [Web application](10-web-app.md) | Read-only React app for phones and browsers: WASM worker, previews, downloads |
| 11 | [Server](11-server.md) | ASP.NET Core server: read-only HTTP API, who can reach it, deployment |
| 12 | [macOS application](12-macos-app.md) | Finder integration (File Provider), Keychain/Touch ID, menu bar app |
| 13 | [Testing and quality](13-testing.md) | Test vectors, crash and multi-writer simulation, fuzzing, performance |
| 14 | [Roadmap and decisions](14-roadmap.md) | Milestones, decision log |
| 15 | [Implementation notes](15-implementation-notes.md) | Where v1 of the code differs from these documents |
| 16 | [Windows application](16-windows-app.md) | Explorer integration (Cloud Files sync root), Windows Hello, WinUI 3 app |

## Key decisions

| Topic | Decision | Where |
|-------|----------|-------|
| Core implementation | One Rust core, compiled to WebAssembly for the web and linked natively (UniFFI → Swift) on macOS | [02](02-architecture.md) |
| Content cipher | AES-256-GCM, with a fresh HKDF-SHA-256 key per object and deterministic nonces (suite `0x0001`) | [04](04-cryptography.md) |
| Unlock methods | Password (Argon2id), recovery key (24 words), passkey (WebAuthn PRF); on macOS also a Keychain + Touch ID cache | [04](04-cryptography.md) |
| Metadata hiding | All data and index pages are packed into encrypted pack objects with Padmé size padding and random names | [05](05-vault-format.md) |
| Deduplication | Yes, within a vault: keyed content-defined chunking (FastCDC) and HMAC chunk IDs | [08](08-file-operations.md) |
| Database | Per-device immutable log segments (the WAL) plus copy-on-write B+tree checkpoints; the state is a CRDT | [06](06-index-and-wal.md) |
| Concurrency | Multi-writer, lock-free; deterministic conflict resolution; nothing is lost silently | [06](06-index-and-wal.md) |
| History | Recycle bin (manual empty + auto-purge) and file versions (retention policy) | [08](08-file-operations.md) |
| Migration | Incremental, resumable background re-encryption; mixed versions readable during migration | [09](09-maintenance.md) |
| Users | One user per vault in v1; key slots allow more unlock methods; no sharing | [01](01-requirements.md) |
| Web server | ASP.NET Core; gives read access to the encrypted objects of vault folders and serves the web app. No login: for a VPN or a private network | [11](11-server.md) |
| Web front-end | React + TypeScript (Vite); only reads: unlock, browse, search, preview, download | [10](10-web-app.md) |
| macOS | Finder integration through a File Provider extension, with a menu bar app | [12](12-macos-app.md) |
| Windows | Explorer integration through a Cloud Files sync root (placeholders), WinUI 3 app in C#, unpackaged, x64 and ARM64 | [16](16-windows-app.md) |
| Scale target | 1 M files and 10 TB per vault; single files of 1 TB and more | [01](01-requirements.md) |
| Public label | Optional plaintext vault label for display before the first unlock; off by default | [05](05-vault-format.md) |
| Hosted domain | One official domain, for the web app and as passkey RP ID | [12](12-macos-app.md) |
| Licence | MIT | [14](14-roadmap.md) |

## Glossary

| Term | Meaning |
|------|---------|
| **Vault** | A self-contained encrypted file tree stored under one storage root. Identified by a random 128-bit `vault_id`. |
| **Storage root** | The place a vault's objects live: a folder, a bucket prefix. |
| **Object** | An immutable file in the storage root. Written once, never modified, eventually deleted. |
| **Backend** | Implementation of the storage abstraction ([07](07-storage-backends.md)). |
| **VMK** | Vault Master Key: 256-bit random secret from which all vault keys are derived. A vault may hold several VMKs, one per *key epoch*. |
| **Key slot** | An object that holds the key bundle (the VMKs) wrapped by a key derived from one unlock method. |
| **Key epoch** | Generation number of a VMK. A key rotation creates a new epoch. |
| **Suite** | A numbered set of cryptographic algorithms (cipher, KDF, MAC). Every encrypted object records the suite used. |
| **Envelope** | The common header and encryption scheme shared by packs, log segments and checkpoints. |
| **Chunk** | A piece of file content (512 KiB to 8 MiB) produced by content-defined chunking. Identified by its keyed hash `chunk_id`. |
| **Blob** | An encrypted item inside a pack: a data chunk, a chunk list or an index page. |
| **Pack** | An object containing many blobs, a directory and a footer, padded to hide its true size. |
| **Node** | A file or folder in the vault tree. Identified by a random 128-bit `node_id`. |
| **Version** | One immutable content state of a file node (its ordered chunk list). |
| **Operation (op)** | An atomic, idempotent change to the vault state (create node, move, add version…). |
| **Log segment** | An object holding one transaction of operations from one device. Log segments are the write-ahead log. |
| **Checkpoint** | An object that names the root of a copy-on-write B+tree containing the vault state after a set of log segments. |
| **HLC** | Hybrid Logical Clock: 64-bit timestamp that combines wall-clock time and a logical counter. |
| **Ts** | A total-order timestamp `(hlc, device_id)` attached to every register update. |
| **Device** | One installation of a client (a browser profile, a Mac), identified by a random `device_id`. |
| **Grace period (G)** | Minimum delay (default 14 days) between "no longer referenced" and "physically deleted". It covers sync delays. |
| **Recycle bin** | Nodes in the *Trashed* state, which can still be restored. |
| **Purge** | Permanent deletion of a trashed node; its data is garbage-collected later. |

## Conventions

- All integers in binary structures are **little-endian** unless stated otherwise. Nonces are big-endian, see [04](04-cryptography.md).
- IDs are random 128-bit values (`[u8; 16]`) unless stated otherwise. In object names they are written as 32 lowercase hex characters.
- Structured payloads inside encrypted objects use **deterministic CBOR** (RFC 8949 §4.2.1) with small-integer map keys. Schemas use a CDDL-like notation.
- Sizes: KiB = 1024 bytes, MiB = 1024² bytes.
- Text is UTF-8. Node names are NFC-normalized.
