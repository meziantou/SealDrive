# How the storage works

This document explains how SealDrive stores files: what is on disk, what happens when you save, delete or
restore a file, how several devices and people share a vault, and what protects the data. It describes the
code as it is today.

To write a compatible implementation, read [storage-format.md](storage-format.md), which has the exact bytes
and algorithms. The reasons behind the design are in [specs/](../specs/README.md).

**Contents:** [In short](#in-short) ·
[What is on disk](#what-is-on-disk) ·
[Keys and encryption](#keys-and-encryption) ·
[Saving a file](#saving-a-file) ·
[Reading a file](#reading-a-file) ·
[The index](#the-index-logs-and-checkpoints) ·
[Several devices](#several-devices) ·
[Several users](#several-users) ·
[Recycle bin](#recycle-bin) ·
[Versions](#file-versions) ·
[Freeing space](#freeing-space) ·
[Integrity](#integrity) ·
[Rollback](#rollback-detection) ·
[Crashes](#crashes-and-interrupted-saves) ·
[Server](#the-server) ·
[Limits](#limits-to-know-about)

## In short

A **vault** is a folder of encrypted files called **objects**. Four ideas explain most of the design:

1. **The storage is not trusted.** Everything is encrypted on the device before it is stored. The storage
   (a local folder, a OneDrive folder, a NAS) only keeps files it cannot read.
2. **Objects never change.** An object is written once, under a random name, and deleted later when nothing
   needs it. No object is updated in place, so a sync service has nothing to merge.
3. **Changes are recorded as operations.** Renaming a file writes a small "rename" operation. The vault's
   content is the result of all operations, and every device computes the same result whatever the order in
   which it receives them.
4. **Deletion is slow on purpose.** Data is removed only after it has been unused for a grace period
   (14 days by default), so a device that is late never loses something it still refers to.

```mermaid
flowchart LR
    F[Your files] --> E["Engine on your device<br/>split, deduplicate,<br/>compress, encrypt"]
    E -->|encrypted objects| S[("Storage<br/>folder, NAS<br/>or sync service")]
    S -->|encrypted objects| E2["Engine on another device<br/>decrypt, check, merge"]
    E2 --> F2[The same files]
```

## What is on disk

```text
MyVault/
├── sealdrive.json          marker: "this folder is a vault", with its ID (not encrypted); written again if lost
├── keys/<id>.key           one per unlock method: the master keys, encrypted
├── packs/<xx>/<id>         file contents and index pages, encrypted
├── logs/<id>               recent changes, one or more objects per save, encrypted
├── checkpoints/<id>        entry point of a full index of the vault, encrypted
├── labels/<id>.json        optional public name, shown before unlocking (not encrypted)
└── tmp/                    files being written (local folders only)
```

| Object | Contains | Deleted when |
|--------|----------|--------------|
| **Key slot** | The vault's master keys, encrypted with a password, recovery phrase or passkey | You remove the unlock method |
| **Pack** | Many pieces of files (*chunks*), or pages of the index | Nothing has used it for the grace period |
| **Log segment** | The operations of one save | A checkpoint has included it for the grace period |
| **Checkpoint** | A link to the root page of the index | A newer one exists and it is older than the grace period |

**What the storage provider can see:** the marker, the public label if you set one, the number, size, name and
date of the objects, the type of each unlock method and its public parameters, and when you read or write.
Object sizes are rounded up to hide the exact size.

**What it cannot see:** file and folder names, the folder structure, file contents, file sizes, the number of
files, the recycle bin, versions, device names or settings.

## Keys and encryption

```mermaid
flowchart TD
    P[Password] -->|Argon2id| K1[Slot key]
    R[Recovery phrase, 24 words] --> K2[Slot key]
    W[Passkey] --> K3[Slot key]
    K1 --> M["Master key (random, 256 bits)"]
    K2 --> M
    K3 --> M
    M --> O[Object root key]
    M --> C[Chunk ID key]
    M --> G[Chunk boundary table]
    O -->|"+ object type, object ID, random salt"| X["A different key for each object<br/>(AES-256-GCM)"]
```

- The **master key** is random. It does not come from your password: the password only opens a *key slot*
  that contains the master key. That is why a password can be changed without re-encrypting the files, and why
  a vault can have several unlock methods.
- **Each object has its own key**, derived from the master key, the object's type and ID, and a random salt.
  An object that is renamed, replaced by another one or copied from another vault fails to decrypt.
- **Changing a password does not cancel the old one** for somebody who kept a copy of the old key slot: it
  still contains the same master key. To protect *future* data, **rotate the master key**. This starts a new
  *key epoch*, replaces every unlock method and re-encrypts the vault. If the master key itself has leaked,
  move the files to a new vault, because old copies stay readable.
- **Don't lose the `keys/` folder.** Without it, your password, recovery phrase and passkeys open nothing. Losing
  `sealdrive.json` is harmless: any unlock method still opens the vault, and the file is written again.
- **Rotate on one device at a time**, once everything is synchronized. If two devices do it without seeing each other,
  the vault is in two parts, each opened by its own new password. Nothing is deleted, but both parts become read-only:
  the files of both have to be copied to a new vault.

## Saving a file

```mermaid
sequenceDiagram
    participant App
    participant Engine
    participant Local as Local journal
    participant Storage
    App->>Engine: save report.pdf
    Engine->>Engine: split into chunks, compute their IDs
    Engine->>Storage: is this chunk already there, and intact?
    Engine->>Storage: 1. upload packs (new chunks only)
    Engine->>Local: 2. remember the encrypted log
    Engine->>Storage: 3. upload the log
    Note over Storage: the save exists from here on
    Engine->>Local: 4. forget the journal entry
```

1. **Split.** The file is cut into *chunks* of 512 KiB to 8 MiB (1 MiB on average). The content decides where to
   cut, so inserting a byte at the start of a large file changes one or two chunks, not all of them.
2. **Deduplicate.** Each chunk gets an ID computed from its content with a secret key. If the vault already has
   that chunk, the engine reads the stored copy to check that it is intact, then refers to it instead of storing
   it again. A damaged copy is replaced. The key matters: without it, the provider could test whether you own a
   known file.
3. **Pack.** New chunks are compressed when that helps, encrypted, and grouped in *packs* of about 32 MiB.
4. **Commit.** The operations ("create file `report.pdf`, with this content") are written to a *log segment*. The
   save happens when the log is complete, never before: a log only refers to data that is already stored.

A save is all or nothing. If it needs several log segments, other devices ignore them until they have them all.

## Reading a file

The index gives the list of chunks and where each one is (pack, position, length). The engine downloads only those
parts of the packs, decrypts them, and checks that the content matches the chunk ID. If a chunk has several copies,
it tries the next one when one is damaged. Wrong data is never returned: the read fails instead.

## The index: logs and checkpoints

The **state** of the vault is a set of records: folders, files, versions, chunk locations, packs, devices and
settings. It is stored in two forms:

- **Logs** hold recent operations. They are cheap to write.
- A **checkpoint** holds the whole state, as a tree of pages in packs. It avoids replaying the complete history.

To open a vault, a device loads the best checkpoint and applies the logs that it does not include.

A new checkpoint is written after 10,000 operations, 256 logs, 16 MiB of logs, or 24 hours if there is anything new. It only stores the pages that changed and refers to the existing ones for the rest.

```mermaid
flowchart LR
    C1["Checkpoint 7"] --> S1((State))
    L1[Log A] --> S1
    L2[Log B] --> S1
    S1 --> C2["Checkpoint 8<br/>includes A and B"]
    C2 --> S2((State))
    L3[Log C] --> S2
```

## Several devices

Any number of devices can write at the same time, even offline. There is no lock file and no master device: each
device adds its own logs, and never touches another device's.

Every operation has a timestamp made of a clock value and the ID of the device, so any two operations have an order
that all devices agree on. The clock never goes backwards and moves past the latest time seen on other devices: a
change made after seeing another one is always newer than it.

| Two devices did this at the same time | Result on every device |
|---|---|
| Renamed or moved the same item | The latest one wins. |
| Created items with the same name | Both are kept. One is shown as `name (conflict <device> <date>).ext`. |
| Edited the same file | The latest edit is the current version. The other one is reported as a **version conflict**: you choose, and nothing is lost. |
| One edited, the other moved to the bin | The file is in the bin, with the edit. |
| One edited, the other deleted permanently | The file comes back **in the recycle bin**. |
| One restored, the other deleted permanently | The restore wins if the delete had not seen it. |
| Moved A into B, and B into A | One of the two moves to the root, so that no folder disappears. |

A sync service can deliver objects in any order. A log whose other parts are missing waits. A checkpoint whose index
has not arrived is not used yet, and the device goes on with an older one.

A device that has not listed the storage for two days refreshes its view before it writes, because data it planned to
reuse may have been deleted since.

### Devices with different versions

A newer version always opens the vaults of older ones: since 1 January 2027, every change to the storage must be backward
compatible. The [rules](storage-format.md#compatibility) are in the format specification.

An older version doesn't know everything that a newer one can write. If it went on as usual, its maintenance would delete what
looks unused to it. So once a newer version has changed the vault in a way that an older one doesn't know, the older one only
reads the vault, and asks you to update it.

### Working without the storage

The macOS app and the CLI can keep a full copy of a vault on the computer. It holds the same encrypted objects, and the
device works on it as if it were the storage. Whenever the real storage can be reached and the vault is unlocked, the two
are synchronized: new objects are copied in both directions, and the rules above settle concurrent changes.

A device can come back after months, when the storage has already deleted data that its changes rely on. Before sending
anything, the device compares its changes with the current vault, stores again what is missing from its own copy, and
puts files that were deleted for good elsewhere, but edited here, in the recycle bin.

The copy is not a backup: what is deleted from the vault is deleted from the copy too. The exception is the unlock
methods: if the storage loses them all, the copy keeps its own, and says that it is the only one that can still be opened.

## Several users

**A vault is one trust domain.** Several people can use the same vault, but it has no user accounts, roles or per-folder
permissions. Everybody who can unlock it has the same master key, and can read all of it.

| Need | How it works today |
|---|---|
| Several people in the same vault | Give each person their own password, recovery phrase or passkey: one key slot each. They have the same rights inside the vault. |
| Private files for each person | One vault per person. |
| Read-only access | The permissions of the folder. The person can still read everything. The [server](#the-server) and its web app only read. |
| Prevent somebody from reaching a vault | The permissions of the folder. The server gives all its vaults to whoever can reach it: serve only those that all of them may copy. |
| Know who changed something | Each change carries a device ID and a device name. This is **information, not proof**: any person with the key can write any name. |
| Remove a person | 1. Revoke their access to the storage (folder sharing, VPN). 2. Rotate the master key, which removes every unlock method. 3. Add the other people again. What they already copied stays readable to them. |

The protection between people is therefore the separation in vaults, plus the storage's access control. Encryption protects
from the storage provider and from people without a key, not from other members of the vault.

## Recycle bin

```mermaid
stateDiagram-v2
    [*] --> Active: create
    Active --> Trashed: delete
    Trashed --> Active: restore
    Trashed --> Purged: delete permanently,<br/>empty the bin,<br/>or after 30 days
    Purged --> Trashed: edited on another device<br/>that had not seen the purge
    Purged --> [*]: data removed after<br/>the grace period
```

- **Deleting** an item changes its state to *trashed*. Nothing is moved or erased, so deleting a huge folder is
  instantaneous. Only the folder itself is marked; its content follows it.
- **The bin** lists what you deleted, with the original location, size and number of items. A file deleted before its
  folder has its own entry once the folder is restored.
- **Restoring** puts the item back where it was, or in a folder you choose. If the original folder is no longer there, you
  have to choose one. If the name is taken, the item is restored as `name (restored).ext`.
- **Deleting permanently** ("purging") is only possible from the bin. It cannot be undone.
- **Automatic purge:** items are purged after `trash.retention_days` (30 by default, `0` to keep them forever). It
  happens when a device runs maintenance, not at an exact time.
- **Items in the bin keep using space.** So do purged items, until [garbage collection](#freeing-space) has removed their data.

What happens with default settings when maintenance runs every day, measured with the CLI and a simulated clock:

| Day | Event |
|----:|-------|
| 0 | `del.bin` is saved. |
| 1 | It is deleted, and can be restored. |
| 31 | The retention period has passed: it is purged, and its pack is marked as unused. |
| 45 | 14 days later, the pack is deleted from the storage. |

This is the simplest case, a pack with nothing else in it. If the pack also holds data in use, the space is recovered
only when the pack is compacted. **A permanent delete is not a secure erase**: the encrypted data stays for a while, and
the storage provider may keep copies for longer.

## File versions

Saving over a file adds a **version**; the older ones are kept. By default maintenance keeps 20 versions, for 90 days
(`versions.max_count` and `versions.max_age_days`; `0` = no limit). The current version is never removed.

- `sealdrive purge --max-versions N <path>` deletes the older versions of a file once (of every file in a
  folder with `--recursive`).
  It skips files with an unresolved conflict. Like any permanent delete, it frees storage only after the grace period.
- Restoring an old version creates a *new* version with the old content, so the history is never rewritten.
- Each version records the version it was based on. This is how two parallel edits are told from two successive ones.
- Unresolved conflicts are kept for at least 30 days, whatever the limits.
- Versions share unchanged chunks: a small edit to a large file costs one or two chunks.

## Freeing space

The apps run maintenance in the background, and `sealdrive maintenance` runs it on demand. Several devices can run it at once.

1. **Retention:** purge old items from the bin and remove old versions.
2. **Compaction:** copy what is still used out of packs that are less than half used, and merge small packs.
3. **Garbage collection:** find every chunk still referenced. A pack without any is *condemned* (marked), and deleted
   only after the grace period. If something uses it again in the meantime, it is kept.
4. **Checkpoint**, if one is due.
5. **Cleanup** of old logs and checkpoints.

Before it deletes a pack that was compacted, the engine reads the new copies again to make sure they are intact, and
stores a damaged one again. An object that can't be read or deleted is reported, and the rest is done. If the engine
is not sure of the time (the clock jumped, or the device was away for long), or if its view of the storage is
incomplete, it deletes nothing. A shorter absence counts for one day, as the clock may have moved meanwhile. It never deletes a pack that the keys of the vault don't open.

> Never delete files by hand from a vault, even if they look old or unused.

## Integrity

| Problem | Protection |
|---|---|
| A bit changes on disk, or an object is modified | AES-GCM authentication: decryption fails |
| Objects are swapped, renamed or copied from another vault | The object's ID, its type and the vault ID are authenticated with its content |
| A block is moved inside a pack | Each block's position is part of its encryption |
| An index page is replaced by another one | A reference names the pack, the position and the ID of the page, and all three are checked |
| A chunk is not the expected one | Its ID is recomputed after decryption |
| A file has the wrong length | The sum of its chunks must match the recorded size |
| An upload is interrupted | A log refers only to data that is already stored; incomplete saves are ignored |
| A copy of a chunk is damaged | Another copy is used if there is one; saving the same content again replaces the damaged copy |
| Somebody without the key adds objects | They fail authentication and are never used. They can postpone maintenance for a grace period |

Two checks are available:

- `sealdrive verify` checks the structure: objects present, sizes, index, references. It is fast, but **does not
  detect a damaged file content**.
- `sealdrive verify --full` downloads and decrypts every pack, and checks every version, including the bin. It
  lists the damaged files.

Encryption detects damage; it does not repair it. There is no parity data, so **a vault is not a backup**: keep a copy of it
somewhere else.

## Rollback detection

A provider could show an old, valid state of the vault, for example after a backup is restored. Encryption alone cannot
detect this. Each device therefore remembers the highest checkpoint generation, the last checkpoint it used and its own
changes. If one of them disappears too early, the device warns that the vault looks older than expected and stops
checkpoints and maintenance, to preserve the evidence. If you know why it happened, accept the state with
`sealdrive accept-rollback`.

This memory is per device. **A new device has nothing to compare with**, and cannot tell that a vault is old.

## Crashes and interrupted saves

| Interrupted | Result |
|---|---|
| While uploading packs | The save did not happen. The packs are orphans, removed later by maintenance. |
| While uploading logs | The journal on the device finishes the job at the next sync. |
| After the logs, before cleaning the journal | The journal is replayed. Operations can be applied twice without any effect. |
| While writing a checkpoint | The checkpoint does not exist; its packs are orphans. The logs are still there. |
| While deleting | The next maintenance run goes on. |

If the connection drops during the last step, the engine cannot know whether the save arrived. It reports the *outcome
as unknown* rather than as failed, and the journal settles it later.

The journal contains the operations, not the file contents, which are already in the packs. Keep the device's local data
until the vault has synced.

## The server

`sealdrive-server` lets you open your vaults in a browser, from a phone for example. It runs on a computer that has the
folders of the vaults, and gives their encrypted objects to its web app, which decrypts them in the browser. It has no key.

It only reads. So does the web app: you can browse, search, preview and download, but not change anything. Opening a vault
this way writes nothing to it.

**It has no login**, and is made for a VPN or a private network. Whoever can reach it can copy the encrypted vaults, and then try
passwords on their own computer for as long as they want. The password of the vault is the only protection, so choose a
long one, and never publish the server on the internet.

## Limits to know about

- No permissions inside a vault, and no proof of who made a change ([details](#several-users)).
- The provider can delete or withhold objects. This is detected, not prevented.
- A provider that watches traffic can guess activity: when you save, and about how much.
- The whole index is in memory while a vault is open. Memory use grows with the number of files and chunks: about 0.1 GB for 100,000 small files, 1.3 GB for a million, more if they are large.
- After a leak of the master key, only a new vault protects the files.
- Devices need roughly correct clocks. A clock that is far ahead makes its changes win conflicts. Each device then counts ages from the day it first saw the wrong dates, so cleanup goes on.

## Settings that affect the storage

These are stored encrypted in the vault, and apply to all devices.

| Setting | Default | Range | Effect |
|---|---:|---|---|
| `trash.retention_days` | 30 | 0–36,500 | Days in the bin before the automatic purge; 0 = forever |
| `versions.max_count` | 20 | 0–1,000,000 | Versions kept per file; 0 = no limit |
| `versions.max_age_days` | 90 | 0–36,500 | Age limit of old versions; 0 = no limit |
| `gc.grace_days` | 14 | 7–3,650 | Delay before unused data is deleted |
| `dedup.enabled` | true | | Reuse chunks that are already stored |
| `writes.verify` | false | | Read new data back before saving the change. See below |
| `compression.enabled` | true | | Compress chunks when it saves space |
| `compression.level` | 3 | 1–19 | Higher levels save more space, but are slower to write. See below |
| `pack.target_size` | 32 MiB | 1–256 MiB | Size of new packs |
| `compaction.min_live_ratio` | 0.5 | 0–0.8 | Rewrite a pack when less than this part is used |

**Compression level.** It applies to chunks written after the change. Data already stored keeps its level until compaction
or a key migration rewrites it. Every client can read every level.

```bash
sealdrive --vault <folder> settings set compression.level 9
```

**Checking what is written.** With `writes.verify`, the data of a file is read back from the storage and compared with what was written.
Only then is the file added to the vault. If it differs, nothing is saved and the error says so. Adding files takes longer, as everything is
also read. With an offline copy, the data is also read back from the storage when it is sent. The data is read from the drive when the system allows it;
on some network shares, it can come from the memory of the computer, which proves less.

```bash
sealdrive --vault <folder> settings set writes.verify true
```

## Glossary

| Term | Meaning |
|---|---|
| **Chunk** | A piece of a file's content |
| **Checkpoint** | A complete index of the vault at some point |
| **Condemned** | A pack marked for deletion, which waits for the grace period |
| **Epoch** | The number of a master key; rotating the key starts a new one |
| **Grace period** | The delay between "unused" and "deleted" (`gc.grace_days`) |
| **Key slot** | The master keys, encrypted for one unlock method |
| **Log segment** | An object that holds the operations of a save |
| **Node** | A file or a folder |
| **Orphan** | An object in the storage that nothing refers to |
| **Pack** | An object that holds many chunks or index pages |
| **Purge** | To delete an item of the bin permanently |
