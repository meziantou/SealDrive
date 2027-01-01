# Project review — SealDrive

**Reviewed:** 30 December 2026 · **Scope:** the whole repository · **Commit:** `9ae58e2`, the newest on `origin/main`

**Dimensions:** cryptography and security, data loss and correctness, performance, tests and tooling, documentation against behaviour

**Assumptions:** version 0.1.0 has no public users yet, so the format can still change. Vaults live in folders synced by a cloud client, on a NAS, or on the project's own server. The CI workflow is off on purpose, so `scripts/check.sh` is the only gate.

The last commit only changes two specs. This report covers all the code at that commit.

**Since then:** every finding that still applies is fixed, with a test wherever one can run here. Each has a **Fixed** paragraph with what changed and what remains. The findings themselves, and all line numbers, still describe commit `9ae58e2`. Finding [35](#f35) was added while fixing the others, and findings [36](#f36) to [39](#f39) by a later review of the tests of the core. Number 38 is still open. The server has since been rewritten in .NET (`server/`), which fixes finding [29](#f29) and the sample configuration of spec 11: the paths in `crates/sealdrive-server` no longer exist.

On 31 December 2026, the web app and the server became read-only, the server lost its login, and the apps and the CLI lost their support for vaults on a server ([specs/14](specs/14-roadmap.md) §2, Q13). Findings [20](#f20), [25](#f25) and [31](#f31), and what the others say about changes made in the browser or through the server, no longer apply.

## Summary

**The encryption is sound.** I found no way to read or change the content of a vault without its keys. The weak points are around it: password rules, file sizes that the storage provider can see, and what happens when a key is replaced.

**Data can be lost**, and the cause is the program rather than the storage. In a few specific sequences it deletes files it should keep, or drops a change that it reported as synced. The worst one: replacing the vault key on two computers before they have synced destroys every file about four weeks later (finding 1).

**Large files are fast. Many small files, large folders and remote storage are slow**, mostly because each file is a separate transaction and each index page a separate request.

There are 1 critical, 11 high and 24 medium findings, then 32 minor ones. Each says whether it was reproduced, measured, or only read in the code. The critical and high ones were all reproduced or measured, except number 9 and what the macOS windows do in 7 and 8.

**What's solid, and should stay as it is:**

- **Encryption:** a new key for each object, nonces that can't repeat, and each object bound to its type, name and vault. The test vectors published in `docs/storage-format.md` §29 match the code.
- **Saving:** content is stored before the change that refers to it, an interrupted save is resumed, and merging gives the same result in any order. Before it deletes a pack it has rewritten, cleanup reads the new copy back.
- **Robustness:** 214 tests, property tests with 600 cases each and 5.6 million fuzzing inputs, without a failure.
- **Server and native apps:** the server never replaces an object and checks names and tokens carefully. The Windows sync provider checks versions before it replaces or removes anything. The C interface handles pointers and locking correctly.

## Fix first

Only finding [38](#f38) is left to fix, and it loses nothing. Before the first release, I would check what no test covers here:

1. **Build the Windows app on Windows and run its tests there.** Its changes for findings 14 to 16, [21](#f21), [24](#f24), [26](#f26) and [32](#f32) were only type-checked, and most of its tests need Windows.
2. **Use the macOS app once:** create a vault and type the words again, unlock with the recovery key, put the Mac to sleep with an unsaved text.
3. **Answer the [open questions](#open-questions)**, of which the first decides whether the two halves of a vault can be merged.

## Findings

Paths starting with `core/` are in `crates/sealdrive-core/src/`.

<a id="f1"></a>
### 1. [Critical] Cleanup permanently deletes data that was encrypted with other keys

**Where:** `core/engine/maintenance.rs:666-684` (deletion), `core/engine/keys.rs:255` (key number), `core/engine/mod.rs:587` (creation)

**What happens (reproduced):** before it deletes a pack that no file uses, cleanup only compares the *number* of the pack's key with the numbers it knows. A new vault always starts at 1 and the first replacement is always 2, so data encrypted with someone else's key looks like its own garbage. Two ways to get there:

- **The vault key is replaced on two computers before they have synced.** For example, the user changes the password on a desktop, then on a laptop that was offline and still asks for the old one. Both succeed. After the sync, each password opens a different version of the vault. Each side then deletes the other's packs on day 29. On day 45, neither could read any file, including those from before the change.
- **A vault is created in a folder where another vault has lost its `sealdrive.json`**, or where that file has not been synced yet. Creation succeeds, with a message about content that isn't available yet. On day 29, all 7 packs of the first vault were deleted.

**Why it matters:** everything is lost, four weeks after an operation that looked fine. The apps only say that some changes can't be read, and the macOS app doesn't say it at all (finding 9). Spec 09 §6.2 counts on the second computer seeing the first one's change, which isn't true for a synced folder or an offline computer.

**Fix:**

- Read and authenticate an unused pack with this vault's keys before deleting it. Otherwise keep it and report it. This change alone kept all the packs in the second sequence.
- Make two keys hard to confuse: add a random amount to the key number, which fits in the current format, or store an identifier of the key in each object, which doesn't.
- Refuse to create a vault where `keys/`, `logs/`, `checkpoints/` or `packs/` already have objects. This needs its own check, because the local folder backend refuses to list a folder without `sealdrive.json`.

With the first two in a scratch copy, neither sequence lost a file, and all the core tests passed once six assertions that expect key number 2 were relaxed. Both computers then stop writing and ask to unlock again, but the two halves still need a way to be reunited: see the open questions.

**Fixed**, with those three changes and a fourth that they need:

- Cleanup only deletes an unused pack that these keys authenticate, or an empty file. It counts the others in its report (`orphans_kept`).
- A new key gets the newest number plus a random one, from 1 to 65,536.
- A vault can't be created where the files of another one are.
- A device used to refuse any key with a lower number than the last one it had used. With random numbers, that could have locked it out of one of the halves. It now refuses only the keys that it has seen replaced.

*What remains:* the two halves can't be merged. Both become read-only once they see each other, so the files of both have to be copied to a new vault.

<a id="f2"></a>
### 2. [High] An older version will delete what a newer version writes

**Where:** `core/engine/sync.rs:179-183, 244-247`, `core/engine/mod.rs:798-807`; required by `specs/02-architecture.md:178`, `specs/06-index-and-wal.md:178` and `specs/13-testing.md:78`

**What happens (reproduced with a simulated newer version):** a client that meets an operation it doesn't know treats the whole log as unreadable. After 14 days it considers the log damaged and ignores it, so the content that only this log uses becomes garbage. The content of the newer client's file was deleted on day 30. The specs count on a `required_features` setting that makes older clients read-only, but it isn't implemented (`docs/storage-format.md:1072` says so). The only gate is `layout` in `sealdrive.json`: it refuses the whole vault, and an open session never reads it again.

**Why it matters:** it can't happen today, with a single version. But the first release will stay on people's computers, and its behaviour can't be corrected afterwards.

**Fix:** before the first release, read `required_features` at each sync and become read-only when one is unknown. Never ignore a log that authenticates but can't be decoded: stop maintenance and ask for an update.

**Fixed.** Once a newer version has changed the vault, this one only reads it: it writes and deletes nothing, and every client asks the user to update it. It notices an unknown required feature, another encryption suite, a greater format or schema version, an unknown operation or record, and a new layout, even while the vault is open. In the sequence above, nothing is deleted any more. Spec 02 §8 has the rules that newer versions must follow in return.

*What remains:* the first public release must include this. Damage in the three bytes that hold the format version and the suite of a log or a checkpoint looks like a newer version: the vault stays read-only until that object is restored or deleted by hand.

<a id="f3"></a>
### 3. [High] With an offline copy, a change can vanish after being reported as synced

**Where:** `core/engine/replicate.rs:445-466`, `core/engine/mod.rs:979-983`, `macos/Sources/SealDriveKit/SealDrive.swift:294-349`, `macos/Sources/SealDriveKit/VaultRegistry.swift:72-87`

**What happens (reproduced):** before it sends its waiting changes, the offline copy forgets those that a checkpoint already contains. It recognises them by the device's sequence number. If the same number was used twice, the second change is forgotten without being sent: 0 changes are waiting, and the file disappears at the next unlock. Three ways to use a number twice:

- **A Mac is restored from its backup**, and a file is saved before the first sync. The number was already used after the backup, and a checkpoint has it.
- **A vault is locked during a long import, then unlocked.** The import goes on in the old session, and both sessions use the same state folder. The file is lost if something else was changed after unlocking, and another device writes a checkpoint before the import ends.
- **Two Macs use the same app data**, for example after a migration to a new Mac when the old one stays in use.

**Why it matters:** a saved file is lost without a message. Spec 03 (line 81) says not to clone a device's state, but restoring a backup is something people expect to work. In the last two cases, nothing was lost without an offline copy.

**Fix:** lock the state folder for as long as a session uses it, and make the next unlock wait. Take a new device identity when the storage knows a higher number than the restored state, or when the state comes from another computer. As a second barrier, compare the IDs of the logs too, and report a doubtful change instead of forgetting it.

**Fixed, but without the lock.** On macOS, a large import goes on after its vault is locked, and the next unlock would have waited until its end. Instead:

- Sessions that share a state folder take their numbers from the same counter.
- A state folder that was copied or restored gets a new device identity. The files themselves tell: a copy has another inode and another change time.
- As a second barrier, a change is only forgotten if a checkpoint knows a later activity of its device. If this device made it, it must also have tried to send it.

*What remains:* two Macs that already share an identity keep it until the state folder of one of them is deleted. A clone of a whole disk isn't noticed, and only has the second barrier. The Windows variant, which compares creation times, was neither compiled nor tested.

<a id="f4"></a>
### 4. [High] Losing `sealdrive.json` makes a vault impossible to open, and no check notices

**Where:** `core/engine/mod.rs:173`, `core/engine/maintenance.rs:813-946`

**What happens (reproduced):** this file is the only place in a vault's folder with the vault's ID, which is needed to derive the keys. Without it, neither the password nor the 24 words open the vault: "no SealDrive vault at this location". A session that is already open doesn't notice, doesn't write the file again, and its full check answers that everything is fine.

**Why it matters:** one small file lost to a sync conflict, a cleaning tool or a partial restore locks the user out of everything. A device that has opened the vault still knows the ID, so the file could be rebuilt by hand, but nothing says so.

**Fix:** check the file at each sync and write it again from an open session. Report its absence in the integrity check. Show the vault ID with the recovery words, so that they are enough on their own.

**Fixed, without showing the ID.** The unlock methods already hold it, encrypted. So the password, the 24 words or a passkey are now enough to open the vault, also for the vaults that exist today. The file is then written again. An open session does the same within 20 minutes, the server when a client next opens the vault or lists the vaults, and the integrity check at once. If the file can't be written, the clients say so.

*What remains:* the unlock methods are in the `keys` folder, so losing that folder still locks out the password and the 24 words. A new offline copy of a vault that has lost `sealdrive.json` can only be made once the vault has been opened without a copy. The server can't write this file again in the folders of its `vaults.folders` setting, whose names don't tell the vault ID: an app or the CLI has to open the folder on that computer.

<a id="f5"></a>
### 5. [High] The offline copy deletes its own unlock methods when the storage lists none

**Where:** `core/storage/replica.rs:437-462`, `core/engine/replicate.rs:135, 209`

**What happens (reproduced):** at each sync, and after one mistyped password, the copy removes the key files that the storage doesn't list any more. If `keys/` is empty in the storage while `sealdrive.json` is there, the copy deletes all of its own. From then on it refuses the right password.

**Why it matters:** at that moment the copy may hold the last usable key files. An accident that could be repaired becomes final.

**Fix:** never apply a list without any key file: a vault always has at least one. Keep the old ones and report the problem.

**Fixed.** When the storage has no unlock method that can be used, the copy keeps its own. The CLI and the macOS app then say that only the copy can still be opened, and how to repair the storage. Found on the way, and fixed: the copy also replaced its good files with ones that the storage had cut short.

*What remains:* a storage that serves a well-formed but useless key file still makes the copy drop its own.

<a id="f6"></a>
### 6. [High] One damaged object stops maintenance for good

**Where:** `core/engine/maintenance.rs:275-302` (order of the steps), `:440-543`, `:563-686`; `web/src/worker/backends.ts:186-198`

**What happens (reproduced):** the steps run one after the other, and the first error ends the run, before the checkpoint and the cleanup of logs. One object is enough:

| Object | Result |
|---|---|
| An empty, truncated or unrelated file in `packs/` | From day 16 on, every daily run failed (45 of 60). 311 logs instead of 112. |
| The damaged list of chunks of a large file (more than 64 chunks) | 120 of 120 daily runs failed. 225 logs and a single checkpoint. |
| A pack damaged after it was rewritten by compaction | The file can't be read although the original pack is still stored, and every later run fails. |

The browser creates the first case by itself, for vaults in a folder or in the browser: in a test, locking 8 times during uploads left one empty pack.

**Why it matters:** deleted files are never erased, the storage and the logs keep growing, and each unlock gets slower. The user sees at most an error in a log.

**Fix:** skip and report the damaged object, and run each step even if an earlier one failed. When a chunk can't be read, try its other location. In the browser, treat an empty object as absent.

**Fixed.** Every step runs. What it had to leave out is listed in the report, which the CLI (exit code 1), the web app and the Windows app show. In the web and macOS apps, the daily run also shows it as an error. A chunk is also read from the pack that a compaction replaced, and stored again if its new copy is damaged.

**Not done in the browser:** with empty objects hidden, a log emptied by a power cut would look deleted, and the app would report a rollback. The core ignores or removes empty packs and checkpoints instead, for every client.

Found on the way, and fixed:

- With one damaged file in a pack, compaction copied its other files again every day: 824 KB became 2.4 MB in 20 days.
- A checkpoint was published before its pages were checked, even if one of them was damaged.
- One file that can't be deleted, for example because it is locked, kept all the logs and checkpoints after it.

*What remains:* while a list of chunks is damaged, nothing is compacted or collected, because what it refers to is unknown. The message names the file: deleting it for good unblocks the rest. An object with an unknown format version still ends the run on purpose, as a newer version may have written it.

<a id="f7"></a>
### 7. [High] macOS: an edited text is lost when the save at lock fails

**Where:** `macos/Sources/SealDriveApp/AppModel.swift:265-288, 632-639`, `macos/Sources/SealDriveApp/TextEditor.swift:93-116`, `macos/Sources/SealDriveApp/SealDriveApp.swift:12-30`

**What happens (failed save reproduced, the rest read in the code):** locking closes the editor first, then saves the text. If that save fails, only a message remains. It fails when the storage can't be reached, which is typical when a laptop is closed: sleep locks every vault while the network goes away. It also fails when the vault key was replaced on another device, and the app's own "Lock now" button triggers it. When quitting, the app ends before the message can be read.

**Why it matters:** the text exists nowhere else. Vaults with an offline copy are not affected by an unreachable storage.

**Fix:** keep the document, or an encrypted draft, until it is saved. Offer to save it after the next unlock, and ask before quitting.

**Fixed.** When a vault is locked, each unsaved text first goes to the Mac's disk, encrypted. This needs neither the storage nor the current vault key, and is done before the Mac sleeps. The text is saved at the next unlock, even if the app was restarted: as a new version, as a conflict if another device changed the file, or as a new file if it was deleted. If it still can't be saved, the user keeps or discards it. When quitting, the app asks before it ends if a text isn't in the vault.

I ran both cases with the app's own model and editor, in a test program: the old code loses the text, the new one saves it at the next unlock.

*What remains:* the question at quitting, and the one about a text that still can't be saved, were not seen on screen.

<a id="f8"></a>
### 8. [High] An interrupted import doesn't say which files are missing

**Where:** `web/src/worker/backends.ts:71-107`, `web/src/worker/core.worker.ts:69-79, 169-211`, `web/src/components/Browser.tsx:146-167`, `web/src/components/VaultView.tsx:48-51, 133, 212`, `macos/Sources/SealDriveApp/AppModel.swift:309-314`, `macos/Sources/SealDriveKit/SealDrive.swift:498-516`

**What happens (reproduced; the macOS message was read in the code):**

- **Web, network cut of 2 seconds** at the 20th of 40 files: the upload ends, with 19 files saved. The web client never retries, while the native one sends a request up to three times. The lists of saved, failed and unreadable files are dropped, and a message with the name of an internal object shows for 8 seconds.
- **Web, "Lock" during an upload or a save to disk:** it ends at once, without a question or a message. Opening another view during an upload loses its list of failures.
- **macOS, the screen locks during a folder import:** the import stops with "the vault is locked" as its only message. 33 of 60 files were in the vault.

**Why it matters:** someone who believes that everything was imported deletes the originals. Importing again with the default choice, "keep both", duplicates the files that were saved.

**Fix:** retry in the browser as the native client does. Return what was saved and what was not instead of failing as a whole. Keep that list on screen until it is dismissed, also after a lock, with a button that imports only the rest.

**Fixed**, in the web and macOS apps:

- **Network:** the web app sends a request up to three times, as the native client does. The cut of the first case no longer stops anything.
- **List:** what is not in the vault is listed, with why the import stopped. The list stays until it is dismissed, in every view and after a lock.
- **Only the rest:** a button adds what the list has. A file whose save was cut may be in the vault: the app finishes that save and looks for the file before it adds it again.
- **Questions:** the web app asks before "Lock" stops an upload or a save to disk. The macOS app asks before it quits during an import.

The tests cut the network, lose the answer to a save, take the storage away and lock the vault in the middle. Each time, the vault ends with every file, once.

*What remains:* the list is lost when the page or the app is closed. A save to disk that a lock stops has to be started again. The Windows app still shows only the reason when an import stops, not what is missing.

<a id="f9"></a>
### 9. [High] macOS never shows its warnings about data safety

**Where:** `macos/Sources/SealDriveApp/SealDriveApp.swift:650-665`

**What happens (read in the code):** a misplaced brace puts four banners inside the block that only shows when the vault looks older than before. The user never sees "Keep your source files" after an interrupted save, "Files may be missing from this view", nor the warnings about paused deletion and wrong clocks. It has been so since commit `92e5de9` of 27 December.

**Why it matters:** these messages exist to prevent a loss, including those of findings 1 and 2.

**Fix:** close the block after its first banner.

**Fixed.** The choice of the warnings and their texts are now in the library, where tests cover them, and each has its own condition. I drew the real view for a vault with a damaged change: the old one showed nothing, the new one shows the warning.

*What changes for the user:* "Automatic deletion is paused" now shows, as in the web app, for 14 days after an absence of more than 14 days. It also shows after the first use, on this Mac, of a vault that nobody has changed for more than a day.

<a id="f10"></a>
### 10. [High] Importing many small files is slow: each file is its own transaction

**Where:** `crates/sealdrive-cli/src/main.rs:658-679`, `crates/sealdrive-ffi/src/lib.rs:595-636`, `web/src/worker/core.worker.ts:169-211`; the core's unused alternative is at `core/engine/write.rs:200-230`

**What happens (measured):** each file writes its own pack and its own log, both flushed to the disk.

| 1,000 small files (2 to 4 KB) | Time |
|---|---|
| CLI, local folder | 44 s |
| macOS library, local folder | 63 s |
| Browser, server on the same computer | 19 s (5,000 files: 157 s) |
| The core's existing batch, local folder | 0.05 s |
| `cp -R` | 0.16 s |

**Why it matters:** it is the first thing a new user does with a photo or project folder. Each import also leaves thousands of small objects to merge later, and shows the size of each file to the storage provider (finding 23). Spec 08 (line 12) says that files are committed in batches, and spec 15 doesn't list this difference.

**Fix:** group files in the core, up to a number, a size or a delay, and use it from the CLI, the C interface and the browser. Tradeoff: an interruption loses the current group, so the client must be able to continue it.

**Fixed**, in the core, the CLI, the C interface, the web app and the macOS app. Files of at most 1 MiB are saved in groups of at most 256 files and 4 MiB, and the folders of an import are created together, before its files.

| Import | Before | Now |
|---|---|---|
| CLI, 1,000 files of 2 to 4 KB | 43 s, 2,004 objects | 0.43 s, 9 objects |
| CLI, 300 files of 300 to 900 KB | 13.7 s | 2.7 s |
| CLI, 20,000 small files in one folder (`cp -R`: 3.3 s) | Not measured | 5.5 s |
| macOS library, 1,000 small files | 63 s | 0.44 s |
| Browser, 1,000 small files | 19 s | 0.9 s |
| Browser, 5,000 small files | 157 s | 2.4 s |

- **One bad file** stops only itself: if a file of a group is refused, or the group can't be saved, the files are saved one by one, and each gives its own error.
- **Interruption:** a group is saved whole or not at all. The CLI killed at 16 different moments, the network cut, the storage taken away and the vault locked during an import: importing again with `--on-conflict skip` in the CLI, or "add the rest" in the apps, ends with every file, once.

*What remains:* an interruption loses the current group, at most 256 files or 4 MiB, which the web and macOS apps list as missing. The Windows app still saves files one by one. Files above 1 MiB still take one transaction each.

<a id="f11"></a>
### 11. [High] Saving gets slower with the number of items in the folder

**Where:** `core/view.rs:296` (`name_children`), `core/engine/write.rs:215-224` (`find_child`)

**What happens (measured):** each save computes the displayed names of the whole folder again, and looks for the name one item at a time. One save takes 0.4 ms of CPU in a folder of 1,000 files and 6.5 ms at 8,000. In a batch, it takes 2.5 ms at 10,000 and 30 ms at 100,000. Importing 100,000 files in one folder would take about 25 minutes of CPU.

**Why it matters:** FR-F-04 asks for folders of at least 100,000 items.

**Fix:** keep a map of names per folder, and update only the names that change.

**Fixed:** the names of the folders in use are kept, by name (`core/view/names.rs`), and a change only updates the names that it concerns. A search by name no longer goes through the folder.

| CPU time, in memory | Before | Now |
|---|---|---|
| One save in a folder of 1,000 files | 0.8 ms | 0.02 ms |
| In a folder of 10,000 files | 8.1 ms | 0.02 ms |
| In a folder of 100,000 files | 101 ms | 0.03 ms |
| Import of 100,000 files in one folder, in groups of 256 | 29.5 s | 6.3 s |

"Before" includes the fix of finding [10](#f10), without which this import would take about 25 minutes. The tests compare each update with the complete computation, on random histories and in the fuzz target `merge`.

*What remains:* the names of the 8 largest folders in use are kept, the others are read again when they change. When many items of a folder have the same name, all of these get their displayed name again at each change. The rest of the import above goes to the checkpoints, which still go through the whole vault.

<a id="f12"></a>
### 12. [High] The daily cleanup reads the whole index many times, and saves wait for it

**Where:** `core/engine/maintenance.rs:689-711`, `core/engine/sync.rs:376-416` (`walk_pages`), `core/engine/maintenance.rs:563-580` (locks)

**What happens (measured):**

- To know which packs are in use, cleanup reads every page of every checkpoint of the last 14 days. With 100,000 files and 14 checkpoints: 37,767 requests and 259 MB. Only the references are needed: a scratch version that skips the last level of pages made 335 requests for 2 MB.
- It holds the locks that saving needs while it reads replacement packs again. With 10 ms per request, a save took 5.3 s instead of 0.02 s. Two weeks after a key replacement, it reads the whole vault again this way.

**Why it matters:** on a NAS, a server or a metered connection, each device pays this every day.

**Fix:** don't read the last level when only the list of packs is needed. Read the replacements before taking the locks, then check that nothing changed.

**Fixed:**

- **Fewer reads:** the last level is read only to check an index, a page that several checkpoints share is read once, and neighbouring pages are read with one request of at most 1 MiB. The lists of parts of large files are read once per run, no longer two or three times.
- **Shorter locks:** the long reads are done before the locks. With them, cleanup only looks again at what changed meanwhile: a replacement that was itself replaced, a late change that uses a pack that looked abandoned, or another checkpoint that won. Deletions are done 10 at a time.

| Daily maintenance | Before | Now |
|---|---|---|
| 100,000 files, after 18 days | 19,546 reads, 133 MB | 69 reads, 26 MB |
| Slowest save meanwhile, 2 ms per request | 10.8 s | 0.4 s |
| Slowest save two weeks after a key replacement, 60 packs, 10 ms per request | 2.7 s | 0.13 s |

"Before" is lower than the 37,767 requests above, because these checkpoints were made every other day. The tests hold a read while another change is made. All 4 fail on the old code, and I checked that they notice when cleanup doesn't look again.

*What remains:* what is read now is mostly the new checkpoint, which is always checked before it is published, while saves wait. The search for abandoned packs no longer notices a damaged last level in an old index. This deletes nothing wrongly, and the integrity check reports it.

---

### Medium: data safety and correctness

<a id="f13"></a>
#### 13. [Medium] A damaged pack in the offline copy is never repaired

**Where:** `core/storage/replica.rs:527-541`, `core/engine/replicate.rs:253-275`

**What happens (reproduced):** with one changed byte in a pack of the copy, the file can't be read, although the storage has a good version. Synchronizing says that nothing is missing, and the full check answers that all is well, because it reads the storage and not the copy.

**Why it matters:** the user believes that a file is lost when it isn't. The only way out is to delete the copy.

**Fix:** after an integrity error, read the object from the storage and replace the local one. Make the check cover the copy too.

**Fixed:**

- **Reading:** a damaged pack of the copy is replaced by the one of the storage, once this one is checked, and the read goes on. This also works for the index, when the vault is opened or at the next synchronization. Without the storage, the message says that the copy is damaged, not that the file is lost.
- **Unlocking:** a password that the copy refuses is tried on the key files of the storage. If one opens the vault, it replaces the one of the copy.
- **Full check:** after the storage, it reads the whole copy, repairs what it can, and tells how many objects it replaced. The CLI and the Mac app show it.

*What remains:* a change that is still waiting to be sent exists only in the copy, so damage to it can't be repaired. The full check can't tell that a key file is damaged if only its encrypted part is: this is found when it is used (finding [16](#f16)).

<a id="f14"></a>
#### 14. [Medium] One wrong clock, once, stops cleanup for years

**Where:** `core/engine/sync.rs:292-299`

**What happens (reproduced):** a device whose clock was 10 years ahead saved one change. From then on, every file saved by any device is dated 10 years ahead. In 360 days no pack was deleted (326 without that change), and 705 logs remained instead of 80.

**Why it matters:** the user can't undo it, and the storage only grows.

**Fix:** limit how far ahead a received date can push a device's own clock, and report the faulty device. All devices must apply the same limit, so it belongs in the format specification.

**Fixed.** Changing the dates would have made the order of changes depend on the device, so the dates stay. Each device now remembers when it first saw a date in the future, and uses that day for every decision about an age, for all the devices whose dates were pushed ahead. After one clock 10 years ahead, cleanup deletes unused packs and logs at the usual time. The faulty device is still reported.

<a id="f15"></a>
#### 15. [Medium] A vault that is opened rarely is never cleaned up

**Where:** `core/engine/maintenance.rs:130-206`, `crates/sealdrive-cli/src/files.rs:285`

**What happens (reproduced):** after a long absence, a device waits for a new period of 14 days before it deletes anything. A vault opened every 30 days waited 12 times out of 12, and the same happens every 20 days in the browser. The CLI writes checkpoints but never runs maintenance by itself.

**Why it matters:** deleted files stay stored, and the message asks to check clocks that are right.

**Fix:** let the user confirm that the date is right and go on. In the CLI, say when maintenance is due.

**Fixed.** "The date is right…" in the apps, and `sealdrive maintenance --confirm-date`, end the wait. The apps show today's date and ask first. The CLI says so when items should have left the recycle bin a week ago or more.

*What remains:* the CLI still never runs maintenance by itself. Its message only looks at the recycle bin, not at old versions or unused packs.

<a id="f16"></a>
#### 16. [Medium] The integrity check ignores unlock methods

**Where:** `core/engine/maintenance.rs:813-946`, `core/engine/keys.rs:170-186`

**What happens (reproduced):** with a damaged recovery key file, the full check answers that all is well and lists 2 unlock methods. The password, the last one that works, can then be removed. Nobody can open the vault any more.

**Why it matters:** the recovery words are only tried on the day they are needed.

**Fix:** keep a hash of each key file in the encrypted state, so that the check can compare them. Before removing a method, ask for another one, as spec 08 (line 165) requires.

**Fixed.** The vault keeps the type and the hash of the file of each unlock method. The check reports the damaged and missing ones, on every device. A method can only be removed if another one is known to be intact.

*What remains:* methods added by an earlier version have no hash. The check counts them as not checked, until they are replaced.

<a id="f17"></a>
#### 17. [Medium] An import can store a mix of old and new content

**Where:** `crates/sealdrive-ffi/src/lib.rs:595-636`, used by `macos/Sources/SealDriveKit/SealDrive.swift:408, 523` and `windows/src/SealDrive.Windows/Transfers.cs:70`

**What happens (reproduced):** a 300 MB file rewritten during its import was stored as one version with 56 MB of old and 244 MB of new content, and reported as saved. The CLI compares the size and date before and after, and refuses.

**Why it matters:** a database, a disk image or a file being downloaded ends up damaged in the vault, without a message.

**Fix:** the same check in the C interface.

**Fixed:** the C interface and the CLI now share one check of the size and the date, before anything is saved. The file is refused with its own error (`SourceChanged`), and the apps list it with the files that were left out. The command `write` of the CLI, which had the same defect, uses it too.

*What remains:* a program that changes a file without changing its date is not noticed.

<a id="f18"></a>
#### 18. [Medium] One unusable object can lock everyone out

**Where:** `core/engine/mod.rs:203-254, 284-303`, `core/engine/sync.rs:242`

**What happens (reproduced):**

- An object in `logs/` with a valid header and an unknown key number makes every device read-only for good. Touch ID stops working too. The message asks for a new password that doesn't exist.
- A key file with Argon2 parameters outside the limits makes the right password fail, although another valid key file is there.

**Why it matters:** it takes a damaged or hostile object, but the apps offer no way out and the message points in the wrong direction.

**Fix:** skip key files that can't be used and try the others. Ask to unlock again only when a key file exists for that key number.

**Fixed:**

- **Unknown key number:** a key file now says, without encryption, which key it gives. A new unlock is only asked for when one of them has a key that the session doesn't know. Otherwise the object is reported as damaged, and the vault stays usable, also in the web app: saves go on, Touch ID works, and cleanup starts again after the grace period.
- **Key files:** one that can't be read, or whose parameters are refused, no longer keeps the others from being tried. If it may be the right one, the message says what is wrong with it instead of "wrong password".

In a synchronized folder, a change made with a new key can arrive before the new key file. Until this one arrives, the device can still save with the old key, as it could before it saw the change, but it deletes nothing.

*What remains:* someone who can write in the storage can still add both an object and a key file on purpose, but could as well delete the vault. Three damaged bytes at the start of a log or a checkpoint can still look like a newer version, which makes the vault read-only (spec 02 §8). Key files made before this change don't say which key they give: with them, the old rule applies until the password is changed.

<a id="f19"></a>
#### 19. [Medium] macOS: forgetting a vault or changing its offline copy can lose a change

**Where:** `macos/Sources/SealDriveApp/AppModel.swift:654-674, 690-780`, `macos/Sources/SealDriveKit/OfflineCopy.swift:110-113`, `macos/Sources/SealDriveApp/TextEditor.swift:13`

**What happens (read in the code):**

- "Forget" counts the changes that wait to be sent before it saves the texts that are still open. It finds none, saves a text into the copy, then deletes the copy.
- A text opened while the copy is being turned on or off keeps the previous session, which is then locked. Every save fails.
- When the folder of waiting changes can't be read, the count is 0.

**Why it matters:** the question that protects the user is skipped exactly when it is needed.

**Fix:** lock and save first, then count, then ask. Don't open texts during the change. Report a count that failed.

**Fixed.** "Forget" locks the vault first, which saves the open texts, and waits for these saves. Then it counts, and asks if something would be lost. After "Cancel", the vault stays in the list, locked, with its copy. No text opens while the copy is being turned on or off. A count that fails is shown as such, and asks too.

I ran "Forget" with the app's own model, with a text open and the vault's folder away. The old code deletes what was typed without a question. The new one asks, and the text is there after "Cancel".

*What remains:* the questions themselves were not seen on screen.

<a id="f20"></a>
#### 20. [Medium] Web app: vaults in a local folder miss two protections of the native apps

**Where:** `web/src/worker/backends.ts:189-198, 243-263`; compare with `core/storage/localfs.rs:40-66`

**What happens (reproduced with simulated folders, not with a real drive):** if a drive goes away and leaves an empty folder in its place, an upload is written there and reported as saved. If a sub-folder disappears while it is listed, the list is shorter, without an error (3 entries of 10). Spec 07 says that a listing is complete or fails.

**Why it matters:** a file reported as saved is not in the vault, and cleanup decides from incomplete lists.

**Fix:** fail when neither `sealdrive.json` nor the `keys` folder is there: since finding 4 is fixed, a vault can work without the first one. Ignore "not found" only for the file that is being read.

**No longer applies:** the web app only reads vaults, through the server.

<a id="f21"></a>
#### 21. [Medium] Windows: an unexpected error ends syncing without a message

**Where:** `windows/src/SealDrive.Windows/CloudFiles/VaultSyncProvider.cs:451`, `windows/src/SealDrive.Windows/VaultRegistry.cs:110-116`

**What happens (read in the code):** the sync loop handles four kinds of errors. Any other ends it, and the user isn't told. The files stay on the disk and are reported when the vault is locked. A damaged list of vaults isn't handled either: the app would run without a window or an icon.

**Why it matters:** the user keeps working in a folder that no longer syncs.

**Fix:** handle every error except cancellation, and show the state in the app. Set a damaged list aside, as the macOS app does.

**Fixed**, but not run on Windows. Whatever error a cycle meets, it is tried again. The page of the vault shows it, and a notification tells about one that lasts. If Windows stops reporting changes, the watcher is started again. A damaged list of vaults is renamed and the app starts with an empty one. If the list can't be read for another reason, nothing is written over it.

<a id="f22"></a>
#### 22. [Medium] To fix before shipping the Finder extension

**Where:** `macos/Sources/SealDriveFileProvider/FileProviderExtension.swift:53-57, 153-201, 245-257, 452`, `macos/Sources/SealDriveApp/SealDriveApp.swift:13-16`, `macos/Sources/SealDriveApp/AppModel.swift:575-605`

**What happens:** the extension isn't packaged today, so users aren't affected.

- A save made in Finder is answered with "no such item" when the file was deleted on another device (reproduced). According to Apple's documentation, the system then drops the local content.
- Quitting within about 20 seconds after locking leaves the keys in the Keychain and the vault open in Finder until the next start (read in the code).
- Names longer than 81 bytes give an item version longer than Apple's limit of 128 bytes (reproduced).
- Long transfers report no progress and can't be cancelled (read in the code).

**Why it matters:** the first two lose data or leave a locked vault readable.

**Fix:** import the content as a new file when its node was deleted. Remove the keys on every way out of the app. Use a hash as the version.

**Fixed:**

- A save made in Finder on a file that was deleted elsewhere becomes a new file, in the same folder or in the root folder if that one is gone too. Finder gets it in place of the deleted one.
- Quitting waits until Finder no longer has any key, also those of vaults that were locked just before, and the last ones are removed when the app ends.
- The version of an item is a hash of 32 bytes.
- Transfers report the bytes done, and stop between two parts when they are cancelled.

*What remains:* the extension isn't packaged, so the library was tested but not the extension in Finder.

<a id="f35"></a>
#### 35. [Medium] macOS: the app shows the 24 recovery words, but can't use them

**Where:** `macos/Sources/SealDriveApp/SealDriveApp.swift:309-351, 437`; compare with `web/src/components/Unlock.tsx:51, 80-84`

**What happens (read in the code):** when it creates a vault, the app shows 24 words: "They are the only way to open the vault without the password." But it only has a field for the password, next to Touch ID. The web app, the Windows app and the CLI accept the words.

**Why it matters:** someone who has only a Mac, and forgets the password, believes that the vault is lost.

**Fix:** a "Use the recovery key" choice in the unlock window, as in the web app. The library already supports it.

**Fixed.** "Use the recovery key" is in the unlock window, and in the one that adds a vault without its `sealdrive.json`.

*What remains:* the Mac app can't change a password or add an unlock method. Someone who opens a vault with the words needs the Windows app or the CLI to set a new password.

### Medium: security and privacy

<a id="f23"></a>
#### 23. [Medium] The storage provider can see the size of each file, contrary to the README

**Where:** `README.md:5-6`, `specs/03-threat-model.md:38`, `core/engine/write.rs:137-175`

**What happens (measured):** each file added gives one pack and one log. From 50 KB up, the size of the pack is within 0.3 to 2.4 % of the size of the file: 7,654,321 bytes give 7,733,248. The number of files added, and when, are visible too.

**Why it matters:** a known file can be recognised by its size. The threat model lists file sizes and counts as protected.

**Fix:** group files (finding 10). A file added alone will still show its approximate size, so say it in the README.

*Since the fix of finding [10](#f10):* the size of a small file imported with others no longer shows. The size of a file above 1 MiB, or added alone, still does, and the README still has to say it.

**Fixed** in the README and the threat model, which now say what shows: when something is added, about how much, and the approximate size of a file that is above 1 MiB or added alone.

<a id="f24"></a>
#### 24. [Medium] The rules for passwords and recovery words are weaker than the specification

**Where:** `core/engine/keys.rs:75-83`, `web/src/components/CreateVault.tsx:19, 51-56`, `web/src/components/Settings.tsx:295, 348`, `macos/Sources/SealDriveApp/SealDriveApp.swift:387`, `windows/src/SealDrive.App/Pages/VaultsPage.xaml.cs:282`; required by `specs/04-cryptography.md:92, 107`

**What happens (read in the code):** the three apps accept 8 characters, such as "12345678", without any hint about strength. The CLI accepts a single character. The spec asks for 12 characters and a strength meter. No client asks to type 3 of the 24 words again, which the spec requires.

**Why it matters:** anyone who copies the storage can try passwords without limit, only slowed down by Argon2id. A word that was copied wrongly is noticed on the day it is needed.

**Fix:** put the length rule in the core, with an explicit way around it for scripts. Add the strength meter and the check of 3 words to the apps.

**Fixed.** The core refuses a new password under 12 characters, or that programs try first ("password1234", "qwertyuiop123", dates, repetitions). The macOS and Windows apps show the strength while the user types. The apps and the CLI ask for 3 of the 24 words, and the words can be shown again. `--allow-weak-password` is the way around, in the CLI only. A password that already protects a vault still opens it.

*What remains:* the strength is an estimate. It doesn't know leaked passwords, nor what is personal to the user.

<a id="f25"></a>
#### 25. [Medium] Web app: an interrupted re-encryption doesn't resume

**Where:** `web/src/components/Settings.tsx:361`, `web/src/autolock.ts:20-23`, `core/engine/maintenance.rs:245`

**What happens (reproduced):** after "Replace the vault key", the files are encrypted again in one go. If the tab is closed, the rest waits for a maintenance run with compaction, which the default setting of the web app skips. Nothing shows what is left. The macOS and Windows apps continue by themselves.

**Why it matters:** someone who replaces the key after a leak believes that the old key is useless.

**Fix:** when data remains under an old key, show it after unlocking and continue, whatever the setting.

**No longer applies:** a vault key can't be replaced in the browser any more.

<a id="f26"></a>
#### 26. [Medium] Windows writes file paths in a log that outlives the vault

**Where:** `windows/src/SealDrive.Windows/CloudFiles/VaultSyncProvider.cs:589, 655, 1135, 1156`, `windows/src/SealDrive.App/App.xaml.cs:79`, `windows/src/SealDrive.App/Support.cs:67-77`

**What happens (read in the code):** the messages of the sync provider, with names and paths, go to `%LOCALAPPDATA%\SealDrive\app.log`. The file stays after the vault is locked, and after it is removed.

**Why it matters:** SEC-08 (`specs/03-threat-model.md:98`) forbids names and paths in logs.

**Fix:** log the IDs, and keep names for the messages shown in the app.

**Fixed**, but not run on Windows. The log calls items by their ID, and errors by their type and code, without their message.

*What remains:* `app.log` and `app.log.old` written by an earlier version keep their names and paths until they are replaced.

<a id="f27"></a>
#### 27. [Medium] Release builds accept a test variable that weakens passwords

**Where:** `crates/sealdrive-ffi/src/lib.rs:224-227`, `crates/sealdrive-cli/src/main.rs:348-350`

**What happens (reproduced):** with `SEALDRIVE_INSECURE_TEST_KDF=1` in the environment, new passwords are protected with 256 KB of memory and 1 pass instead of 128 MB and 3, without a message. Later, without the variable, the right password is refused: "argon2 parameters too weak".

**Why it matters:** a variable left in a shell weakens a real vault, then locks its owner out.

**Fix:** put it behind a Cargo feature that release builds don't enable.

**Fixed.** The variable only works with the Cargo feature `insecure-tests`, which the builds of the CLI and of the apps don't have. The tests use builds in `target/checks`. `scripts/check.sh` fails if a release build knows the variable.

### Medium: performance

<a id="f28"></a>
#### 28. [Medium] Each unlock downloads the index, one request per page

**Where:** `core/engine/sync.rs:376-416`

**What happens (measured):** opening a vault of 100,000 files takes 2,879 requests and 20 MB. That is 0.13 s on a local disk, 1.4 s at 1 ms per request, 3 s at 5 ms and 9.6 s at 20 ms. The CLI pays it for each command.

**Why it matters:** a NAS or a remote server makes every command slow.

**Fix:** keep the index pages in the state folder: they never change, so their ID is enough to find them. Read neighbouring pages with one request.

**Partly fixed** with finding [12](#f12): neighbouring pages are read with one request. Unlocking a vault of 100,000 files on a new device takes 27 reads instead of 2,884: 0.35 s instead of 5.3 s at 10 ms per request.

**Fixed** since then: the encrypted pages of the last index are kept in the state folder. The next unlock reads less than 2 % of what the first one did (measured in a test with 20,000 folders). What is kept is authenticated again each time, and read from the storage if it is damaged.

*What remains:* the browser downloads the index at each unlock, because it keeps nothing on the device.

<a id="f29"></a>
#### 29. [Medium] The server sends files in blocks of 4 KB

**Where:** `crates/sealdrive-server/src/api.rs:375, 377`

**What happens (measured):** downloads reach 350 MB/s. With blocks of 256 KB, the same server reaches 3.4 to 5.5 GB/s.

**Why it matters:** a 10 Gb/s network could carry three times more.

**Fixed** with the .NET server, which reads 256 KB at a time: 0.8 to 1.7 GB/s on the same kind of local test, limited by `curl` and the computer's other work.

<a id="f30"></a>
#### 30. [Medium] Reads are done one after the other

**Where:** `core/engine/read.rs:104-127`, `web/src/worker/core.worker.ts:57-62`, `core/storage/localfs.rs:223-231`

**What happens (measured):** each chunk waits for the previous one, so a large file is limited to 46 MB/s at 20 ms per request. In a local folder, reads block the async thread: 8 reads started together take as long as 8 in a row (52 ms, against 17 ms on blocking threads).

**Why it matters:** spec 08 §4 promises that the next chunks are read ahead.

**Fix:** read 4 to 8 chunks ahead, and use `spawn_blocking` for local files.

**Fixed.** Six chunks are read at the same time and given back in order. Local files are read on other threads.

<a id="f31"></a>
#### 31. [Medium] Web app: a folder of a few thousand files freezes the page

**Where:** `web/src/components/Browser.tsx:75-86, 378-401`, `web/src/components/VaultView.tsx:93-104`

**What happens (measured in Chromium):** with 5,000 files, ticking a box takes 1.9 s and changing view 2.2 s. The page also stops for 0.1 s about every 2 seconds when nothing happens. 1,000 files are fine.

**Why it matters:** photo folders often have that many files.

**Fix:** only draw the visible rows, and don't draw the list again when a sync brings nothing.

**No longer applies:** the read-only web app has no boxes to tick and doesn't draw the list again without a change. Measured again with 5,000 files: the folder shows in 0.25 s. Drawing only the visible rows didn't make it faster, so I left it out.

<a id="f32"></a>
#### 32. [Medium] Windows: an idle vault is scanned every 15 seconds

**Where:** `windows/src/SealDrive.Windows/CloudFiles/VaultSyncProvider.cs:117, 445, 508, 1093`

**What happens (partly measured, on a Mac through the same library):** when nothing changes, the whole tree is still read every 15 seconds. For 100,000 files, that is 30 MB of JSON and 1 s of CPU per cycle in the core. Opening one handle per item and reading the JSON in C# come on top and were not measured.

**Why it matters:** it uses the battery of a laptop that does nothing.

**Fix:** skip the scan when neither the vault nor the folder watcher reports a change. Do a full one from time to time, for the changes that Windows misses.

**Fixed**, but not run on Windows. The folder is only read after a change in it or in the vault, and every 10 minutes for what Windows missed.

### Medium: tests and tooling

<a id="f33"></a>
#### 33. [Medium] No test protects existing vaults from a change in the cryptography or the format

**Where:** required by `specs/04-cryptography.md` §8.2 and `specs/13-testing.md` §2 and §6; the values are in `docs/storage-format.md` §29

**What happens:** the tests encrypt and decrypt with the same code. A change in the way keys are derived would pass all of them and make every existing vault unreadable. The published vectors match today, which I checked with a test and partly with a separate Python implementation, but nothing in the repository runs them.

**Why it matters:** it is the one mistake that no other test can catch.

**Fix:** add these vectors as tests, and a small vault made by this version that every later version must open.

**Fixed**, without a change to the apps:

- **Test vectors:** `crates/sealdrive-core/tests/vectors.rs` checks the published values, the bytes that this version writes, and one encoded example of each of the 18 operations. The keys of the recovery words and passkeys, and these examples, were computed by separate Python code.
- **Reference vault:** `crates/sealdrive-core/tests/vaults/v1` was made by this version, with two devices, two keys, conflicts, a recycle bin and an interrupted save. The tests open it with the password, the recovery words and a passkey, compare its content, change it, migrate it and let 20 days of cleanup go by. A web test opens it in a browser.

I made five deliberate changes to the format in a copy of the code: the new tests catch all five, and the 98 older scenario tests catch none.

Since 1 January 2027, every change to the storage must be [backward compatible](docs/storage-format.md#compatibility). The values and the vault are fixed: if one of these tests fails, the code is wrong.

*What remains:* add a reference vault with each change that writes something new. The [instructions](crates/sealdrive-core/tests/vaults/README.md) are next to it.

<a id="f34"></a>
#### 34. [Medium] `scripts/check.sh` doesn't cover the apps

**Where:** `scripts/check.sh:62-86`

**What happens (read in the code):** it never checks the types of the web app, nor builds or tests it. The Swift tests only run with `--sanitizers` or `--all`, and the Windows tests never. Several paths that can lose data have no test: a network failure or a lock during a transfer, saving a text at lock, forgetting a vault, and an offline copy restored from a backup.

**Why it matters:** this script is the only gate in use. The mistake of finding 9 is of the kind it lets through.

**Fix:** add `npm run build` and `npm run test:e2e`, and `swift test` on a Mac.

**Fixed.** The script now also builds and tests the web app in a browser, the .NET wrapper, the Windows tests that run anywhere, and on a Mac the Swift package. It needs Node.js and the .NET 10 and 11 SDKs. The tests that were missing came with the fixes of the other findings.

*What remains:* most of the Windows tests only run on Windows. The workflow file was not changed: it would need the same tools.

<a id="f36"></a>
#### 36. [Medium] A change that is saved can be reported as failed

**Where:** `core/engine/mod.rs` (`publish_locked`), `core/engine/keys.rs` (`rotate_master_key`)

**What happens (reproduced):** a save ends with the deletion of its journal entry in the state folder of the device. If that fails, for example because another program has the file open, the save is reported as failed although it is done, and the error doesn't say so.

- Trying again with "keep both" makes a second file, "f (1)".
- When it happens while a password is added or changed, the new unlock method is removed again, but the vault still expects it: the integrity check reports a missing unlock method until it is removed by its ID.

The opposite happens too: a change whose journal entry could not be written completely was reported as failed, then made at the next synchronization.

**Fixed.** The save succeeds, and the next synchronization deletes the entry. A change that failed is not made later, unless its error says that it may be. When a new key can't be announced at the first attempt, it is tried once more: otherwise, the old password would look like a missing unlock method.

---

### Low

**Core and CLI**

- `core/engine/replicate.rs:167`: the status of the offline copy reads the size of every pack each time it is asked. **Fixed:** it reads each size once.
- `core/crypto.rs:111`: the constant-time comparison is written by hand. The `subtle` crate has one that is reviewed. **Fixed:** it uses `subtle`.
- `crates/sealdrive-core/Cargo.toml:14`: `bip39` is used without its `zeroize` feature, and the recovery phrase is a plain `String`. Both stay in memory after use. **Fixed** in the core and the CLI: both are erased. Swift and .NET texts can't be erased.
- `core/engine/keys.rs:75-78`: the number of Argon2 passes isn't checked when a password is set, only the memory. **Fixed:** the passes and the threads have limits too.
- `core/engine/maintenance.rs:622, 671`: `SD_DEBUG` prints the objects that are deleted, and isn't documented. **Fixed:** removed.
- `core/storage/http.rs:139-161`: an answer 408 (timeout) isn't retried. **No longer applies:** the CLI and the apps don't use servers any more.
- `crates/sealdrive-cli/src/main.rs:448`: the device is called "cli" on macOS, because `HOSTNAME` isn't exported. Several Macs can't be told apart. **Fixed:** it has the name of the computer.
- <a id="f37"></a>37. `core/engine/maintenance.rs` (`verify`): if the connection is lost while a cleanup deletes packs, the integrity check reports them as missing until the next cleanup (reproduced). Nothing used them. **Fixed:** only a pack that something may still need is missing.
- <a id="f38"></a>38. `core/state/mod.rs` (`RecordOrphan`): a leftover of an interrupted upload that was deleted, and that a backup or a sync client brings back, is never deleted again (reproduced). Each cleanup notes it once more, which adds a small change every day. **Open.** Nothing is lost, only space.
- <a id="f39"></a>39. `core/engine/replicate.rs` (`repair_in_copy`): when a pack is damaged in the offline copy, the parts of a file that are read together all fail, and the first one repairs it. The error of a late one was still shown, although the content was good by then: "authentication failed". It made one of the tests fail about once in 300 runs. **Fixed:** it is read again. A header read just before the repair isn't remembered any more either, which no test covers.
- `scripts/check.sh` leaves a `target/release/sealdrive` built with the test-only `deterministic-random` feature, because the tests need it. Build again before installing it. **Fixed:** the tests build in `target/checks`.

**Server**

- `crates/sealdrive-server/src/api.rs:204`, `store.rs:310`: listing the vaults reads the size of every object of each one. **No longer applies** to the .NET server.
- `crates/sealdrive-server/src/store.rs:273-276`: a creation that fails after the first file leaves a vault that can't be opened, and that the client can't remove. **No longer applies:** the server only reads.
- `specs/11-server.md:90`: the sample configuration is refused, because of the `[tls]` section and of options that don't exist. **Fixed** with the .NET server.
- The clients accept `http://` addresses without a warning. The files stay encrypted, but the access token is sent in clear. **No longer applies:** there is no token any more.

**macOS**

- `AppModel.swift:309-311`: the sleep handler returns at once, so the last saves may not finish before the Mac sleeps. Since finding 7 is fixed, such a text is saved at the next unlock. **Fixed:** the Mac waits for the saves and for Finder, 25 seconds at most.
- `SealDriveApp.swift:848-852`: when the storage can't be reached, a vault without an offline copy doesn't show it. **Fixed:** a bar says so.
- `SealDrive.swift:490-498`: when a folder is replaced and one of its files fails, the old folder still goes to the recycle bin (reproduced). **Fixed:** the old folder stays until the new one is complete.
- `SealDriveApp.swift:966-991`: deleting a large selection blocks the window: 1.1 s for 20,000 files, 8 s for 50,000. **Fixed:** items are found by their ID, without going through the whole list. Not measured again.
- A named pipe in an imported folder blocks the import for ever, and the vault then never locks by itself. The CLI skips them. **Fixed:** it is refused, and the import goes on.

**Web**

- `Browser.tsx:314-317, 447-453`: when one of several selected files fails, the message doesn't say which one (reproduced). **No longer applies.**
- `Browser.tsx:587` and `crates/sealdrive-wasm/src/lib.rs:427`: the text preview stops at 2 MB and the search at 500 results, without saying so. **Fixed:** both say so.
- `App.tsx:84`: persistent storage is only asked for vaults kept in the browser. Safari may delete the unfinished saves of the others after 7 days without a visit. **No longer applies.**
- `CreateVault.tsx:34-57`: the recovery words are lost without a warning if the page is reloaded while they are shown. **No longer applies.**
- `Settings.tsx:141-158`: a shorter retention deletes files at the next maintenance, without a warning. **No longer applies.**
- `sw.js:52-65`: an installed app keeps the old security headers after a change on the server, until the next build of the web app (reproduced). **Fixed:** opening the app compares them, and the next opening has the new ones.
- `npm run build` doesn't build the WebAssembly again, so an old core can be published with a new page. **Fixed** with the read-only web app.

**Windows** (read in the code; the fixes were not run on Windows)

- `VaultSyncProvider.cs:158, 1164`: placeholders are created one at a time, and unlocking waits until all of them are there. **Fixed:** 512 at a time.
- `VaultPage.xaml.cs:106`: the list of files is loaded again every 15 seconds, which probably loses the scroll position. **Fixed:** only after a change, and the list stays where it was.
- `VaultSyncProvider.cs:1263-1272`: a file is marked as synced a moment after it was checked. `CfSetInSyncState` accepts a number that would close this gap, but Windows refuses even the right one. **Fixed** without it: other programs can't write to the file between the check and the mark, or, for a file that is not downloaded, it is checked again once marked.
- `VaultManager.cs:217`: the exported keys aren't erased from memory after they are saved for Windows Hello. **Fixed.**
- `App.xaml.cs:317`: a background maintenance that fails is only written in the log. **Fixed:** the page of the vault shows it.

## Open questions

- **How should two halves of a vault be reunited after two key replacements?** With finding 1 fixed, nothing is deleted, but each half stays readable with its own password only. One possibility: unlock with both passwords, then add the second key to the vault as an older one.
- **Is a limit of 20 versions enough on its own?** It works as designed, but 25 saves in 25 minutes removed the only good version of a file. Keeping one version per day for some weeks would protect against a program that saves often.
- **Should signed web releases also leave Ed25519?** The last commit moves plans for unbuilt parts away from the curves named in the [statement of 30 December](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography), and its text matches the statement. But the optional signature of web releases already uses Ed25519 (`web/public/sw.js:12`), and spec 04 (line 205) says that replacing it waits for platform support. ECDSA P-384, which the statement accepts for now, is already in Web Crypto. The content of vaults isn't concerned: it only uses symmetric cryptography.

## Checks run

| Check | Result |
|---|---|
| `git fetch --all --prune` | No newer commit |
| `cargo test --workspace --release` | 214 passed, 1 ignored |
| `cargo fmt`, `cargo clippy` (all features), `cargo deny` | No problem |
| Property tests, 600 cases | Passed |
| 6 fuzz targets, 1 minute each | 5.6 million inputs, no crash |
| macOS library tests | 32 of 33 run, all passed. The one that uses the Keychain was skipped. |
| Web app in headless Chromium, against the real server | Used for the web findings |

Speeds were measured on an Apple M5 Pro with a local SSD. Delays of a network or a NAS were simulated.

### After the fixes of findings 1, 3, 5, 6 and 9

| Check | Result |
|---|---|
| `scripts/check.sh` (each part run on its own) | 239 tests passed, 1 ignored. No problem in formatting, lints, documentation and dependencies. |
| Property tests, 2,000 cases | Passed |
| C interface under Miri | 10 tests passed. The one with an offline copy is always skipped there. |
| macOS library and app | Built, 36 tests passed |
| Web app, complete Playwright suite | 46 tests passed |
| .NET wrapper, on macOS | 14 tests passed |
| Windows app | Not compiled: this needs Windows. The changed functions were compiled and run on their own, with sample reports. |
| The sequences of findings 1, 3, 5 and 6, replayed | Nothing lost any more |

### After the fixes of findings 2, 4 and 7

These results include the server's `vaults.folders` setting (`f10afe1`), added to `main` in the meantime. Only fuzzing and Miri ran before it: they don't cover the server.

| Check | Result |
|---|---|
| `scripts/check.sh` (each part run on its own) | 273 tests passed, 1 ignored. No problem in formatting, lints, documentation and dependencies. |
| Property tests, 2,000 cases | Passed |
| 6 fuzz targets, 45 seconds each | 3.2 million inputs, no crash. One of them now covers the vault ID that is read from an unlock method before it is authenticated. |
| The 18 new core tests on newer versions and the lost file, on the code before the fixes | 16 fail. The other two check that what worked still does: ordinary damage doesn't block a vault, nor does an error on that one file stop an open session. |
| C interface under Miri | 12 tests passed. The one with an offline copy is always skipped there. |
| macOS library and app | Built, 45 tests passed |
| Web app, complete Playwright suite | 48 tests passed |
| .NET wrapper, on macOS | 16 tests passed |
| Windows app | Not compiled: this needs Windows. All its C# code passed a type check against the real libraries, with a stand-in for `System.Drawing.Icon`. One new test was compiled, but only runs on Windows. |

### After the fixes of findings 8 and 19

| Check | Result |
|---|---|
| `scripts/check.sh` (each part run on its own) | 273 tests passed, 1 ignored. No problem in formatting, lints, documentation and dependencies. |
| Property tests, 2,000 cases | Passed |
| C interface under Miri | 12 tests passed. The one with an offline copy is always skipped there. |
| macOS library and app | Built, 50 tests passed |
| Web app, complete Playwright suite | 52 tests passed. The 4 new ones fail on the code before the fix. |
| .NET wrapper, on macOS | 16 tests passed |
| "Forget" with an open text, and an import stopped by a lock, with the macOS app's own model | Nothing lost. The code before the fix loses the text. |
| New tests, repeated 3 to 5 times | Passed each time |
| Windows app | Not changed |

Fuzzing was not repeated: the code it covers didn't change.

### After the fixes of findings 10 and 33

| Check | Result |
|---|---|
| `scripts/check.sh` (each part run on its own) | 293 tests passed, 2 ignored. No problem in formatting, lints, documentation and dependencies. |
| Property tests, 2,000 cases | Passed |
| C interface under Miri | 13 tests passed. The one with an offline copy is always skipped there. |
| macOS library and app | Built, 52 tests passed |
| Web app, complete Playwright suite | 57 tests passed |
| .NET wrapper, on macOS | 16 tests passed |
| Windows app | Not changed |

Fuzzing was not repeated: the code it covers didn't change.

### After the fixes of findings 11 and 12

| Check | Result |
|---|---|
| `scripts/check.sh` (each part run on its own) | 300 tests passed, 2 ignored. No problem in formatting, lints, documentation and dependencies. |
| Property tests, 2,000 cases, and 400 random histories of several devices | Passed |
| The 6 fuzz targets, one minute each | 3.2 million inputs, no failure. The target `merge` now also checks the names that are kept. |
| C interface under Miri | 13 tests passed. The one with an offline copy is always skipped there. |
| macOS library and app | Built, 52 tests passed |
| Web app, complete Playwright suite | 57 tests passed |
| .NET wrapper, on macOS | 16 tests passed |
| Five deliberate mistakes in the new code, in a copy | All noticed by the tests |
| Windows app | Not changed |

### After the fixes of findings 13, 17 and 18

On top of `f7b59c2`, with the .NET server and the read-only web app.

| Check | Result |
|---|---|
| Rust tests, lints, documentation and dependencies (each part of `scripts/check.sh` run on its own) | 282 tests passed, 2 ignored. No problem elsewhere. |
| Property tests, 2,000 cases | Passed |
| The 5 fuzz targets, one minute each | 3.6 million inputs, no failure |
| C interface under Miri | 13 tests passed. The one with an offline copy and the one with a file that changes are skipped there. |
| macOS library and app | Built, 52 tests passed |
| Web app, complete Playwright suite | 27 tests passed |
| Server | 92 tests passed |
| .NET wrapper, on macOS | 16 tests passed |
| Deliberate mistakes in the new code, in a copy | 9 of 10 noticed by the tests. The tenth removed a line that had no effect, which I then deleted. |
| Windows app | Not changed, and not built |

### After the fixes of all the other findings

| Check | Result |
|---|---|
| Rust tests, lints, documentation and dependencies (each part of `scripts/check.sh` run on its own) | 296 tests passed, 2 ignored. No problem elsewhere. |
| Property tests, 2,000 cases | Passed |
| The 5 fuzz targets, one minute each | 1.6 million inputs, no failure |
| C interface under Miri | 15 tests passed. The one with an offline copy and the one with a file that changes are skipped there. |
| macOS library and app | Built, 59 tests passed. The app itself was not started. |
| Web app, complete Playwright suite | 29 tests passed |
| Server | 92 tests passed |
| .NET wrapper, on macOS | 18 tests passed. Until now they used the real, slow protection of passwords, because the variable of the tests never reached the core. |
| Deliberate mistakes in the new core code, in a copy | 9 of 9 noticed by the tests, 4 of them after I had made a test stricter or corrected the mistake |
| Windows app | Not built: this needs Windows. Its C# code passed a type check, its tests compile, and the 27 that run anywhere passed. |

A unit test on the packs of an index failed about 8 times in 100, before these changes too, depending on random IDs. It now passes 200 times out of 200.

### After the fixes of findings 36, 37 and 39

| Check | Result |
|---|---|
| Rust tests, lints, documentation and dependencies (each part of `scripts/check.sh` run on its own) | 318 tests passed, 250 of them in the core, 2 ignored. No problem elsewhere. |
| One failed request at a time, to the storage or to the state folder | About 950 cases, in one new test. The vault is right after each one. |
| Deliberate mistakes in the code that deletes data, in a copy | 173 of 236 noticed by the core's tests (73%), against 135 of 227 before (59%). The 63 left were read one by one: most are a second check of the same thing, a limit off by one, or wasted work. A few rare combinations have no test. |
| 300 random mistakes in the whole core, in a copy | 195 noticed (65%), against 192 before |
| Property tests, 2,000 cases | Passed |
| C interface under Miri | 15 tests passed, 2 skipped there |
| Web app, macOS library and app, server, .NET wrapper | 29, 59, 92 and 18 tests passed |
| Windows app | Not built. Its C# code and its tests compile. |
| Fuzzing | Not run again: the code that it covers didn't change |

## Not reviewed

As of the review of commit `9ae58e2`, before the fixes:

- **Windows:** nothing was run. `VaultsPage`, `VersionsDialog`, `Dialogs`, `MainWindow`, `AppSettings`, `LocalNames.cs`, the XAML files and the tests were not read in full.
- **macOS:** the app itself was not started. Its library and its Finder extension ran in a test program. Real sleep, logout, Keychain and Finder were not tested.
- **Web:** Firefox, Safari, a real folder or drive, a real passkey, and the project's own Playwright tests were not run.
- **Storage:** no real NAS, OneDrive or other sync client.
- **Tools:** Miri and the sanitizers were not run, nor a check of known vulnerabilities in the npm packages.
- **Documentation:** specs 02 and 10 and most of `docs/` were only searched.
