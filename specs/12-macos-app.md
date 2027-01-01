# 12 — macOS application

## 1. Scope

A native macOS app that makes unlocked vaults appear in Finder, like a cloud drive, using Apple's **File Provider** framework. Any application can open and save files in the vault. Encryption, chunking and sync are done by the same Rust core as the web app.

Minimum version: **macOS 15** (needed for passkey PRF through AuthenticationServices; File Provider replicated extensions have been available since macOS 11). Universal binary (Apple silicon and Intel).

## 2. Components

```
SealDrive.app (SwiftUI, menu bar + settings window)
├── Rust core (sealdrive-ffi XCFramework, UniFFI-generated Swift bindings)
├── SealDriveFileProvider.appex  (NSFileProviderReplicatedExtension, one domain per unlocked vault)
│     └── Rust core (same XCFramework)
└── Shared app group container: local stores (SQLite), object caches, journal, settings
```

- The main app manages vaults (create, add, unlock, lock, settings) and runs background maintenance.
- The File Provider extension is a separate process started by the system. It opens the vault engine itself, using the key bundle that the app shares with it while the vault is unlocked (§4.2).
- Only one engine per vault may write at a time (single device identity). The extension owns the vault engine while the domain is connected; the main app talks to it over XPC (`NSFileProviderServiceSource`) for operations such as version listing, recycle bin and maintenance, instead of opening a second engine.

## 3. Vault locations

| Location | How |
|----------|-----|
| Local folder (iCloud Drive, OneDrive, Dropbox, Google Drive for desktop, external disk, SMB share) | User picks the folder; the app stores a security-scoped bookmark (app sandbox). `LocalFs` backend with FSEvents `watch()`. |
| Copy on this Mac | Optional: a full encrypted copy, used instead of the location above and synchronized with it (§3.1). |

Adding a vault that is already listed updates where it is stored (its folder was moved, for example), and the network share to connect again, from the next unlock on. If the vault has lost its `sealdrive.json` ([05](05-vault-format.md) §2), the app asks for the password, which tells which vault it is.

Note for users: a vault in iCloud Drive or OneDrive works best when its folder is set to "Always keep on this device", because the File Provider extension of the sync app may otherwise evict vault objects. The backend reports `Unavailable` for evicted (dataless) files and retries after asking the system to download them.

### 3.1 Copy on this Mac

"Keep a copy on this Mac", in the vault's settings, creates an offline copy ([06](06-index-and-wal.md) §13) in the app group container (`offline/<vault_id>/`), shared by the app and the File Provider extension. It is a setting of this Mac, not of the vault. The app checks the free space first.

- The app replicates at unlock, within seconds of a change, when the network changes, and every 30 seconds, for unlocked vaults only: keys are needed to merge changes. The extension also tries, but its sandbox may deny it the storage; the app then sends the changes it made in the shared copy.
- The status bar shows the state: up to date, copying, sending, or offline with the number of changes that wait.
- macOS does not reconnect a network share by itself. The app keeps the share's URL (without a password), tries to mount it silently with the password of the Keychain when the network is back, and otherwise offers *Connect*.
- *Work Offline*, in the status bar and when unlocking the vault, stops every use of the storage, even if it can be reached, until *Go Online*. It is kept when the vault is locked and the app restarted, and is also true for the extension. The copy can't be turned off meanwhile.
- Turning the copy off sends the pending changes first. If this fails, the user chooses between keeping the copy and losing them. Forgetting the vault asks the same: it first locks the vault, which saves the texts being edited and what Finder still has, and only then counts what the storage doesn't have. When these changes can't be counted, the user is told so, and asked: it must not pass for none. No text is opened, and the vault isn't shown in Finder, while the copy is being turned on or off, as it would keep the session that ends. If files are being added or exported when the session is about to change, nothing is changed and the user is told.

## 4. Unlocking and the Keychain

### 4.1 Unlock methods

- Password, or recovery phrase ("Use the recovery key" in the unlock window and in the one that adds a vault without its `sealdrive.json`).
  - The password fields say what they are (`textContentType`: `.password`, or `.newPassword` when creating a vault), for the password managers. The recovery key has no such hint, so that it isn't taken for a password. macOS offers no password by itself, which needs an associated domain (§5): the user picks one.
  - macOS shows its suggestions when a password field gets the focus, but not for the first field after the app starts, nor when the user comes back to the app. The app then gives the focus to the empty field again, 300 ms later. The field also gets the focus back after a wrong password.
  - A filled password unlocks the vault without Return or a click. macOS doesn't tell the app about a fill, so it is a password of several characters that arrives at once in an empty field and doesn't change for 100 ms, which a pasted one is too. This is only for the unlock window and for passwords.
- Passkey: `ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rp_id)` assertion with the PRF extension (`ASAuthorizationPublicKeyCredentialPRFAssertionInput`), and security keys through `ASAuthorizationSecurityKeyPublicKeyCredentialProvider` where they support PRF. See §5 for the RP ID requirement.
- **Remember with Touch ID** (FR-K-04): after a successful unlock, the user can store the key bundle in the Keychain.

### 4.2 Keychain items

| Item | Attributes | Lifetime |
|------|------------|----------|
| **Remembered bundle** (optional) | Generic password in the access group of the app alone (its application identifier), which the extension doesn't have, service `net.sealdrive.vault.<vault_id>`, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, access control `.biometryCurrentSet` or `.userPresence` (Touch ID or login password), not synchronizable | Until the user turns it off, removes the vault, or a key rotation replaces it. |
| **Session bundle** | Generic password in the shared access group (app + extension), data protection Keychain, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, not synchronizable, no user-presence check | Created when the vault is shown in Finder; deleted at lock (once Finder's pending changes are saved, §6.4), at logout and when the app quits. After a crash: by the extension, as soon as it finds that the app has ended, and at the app's start. |

The session bundle is the vault's master keys in clear in the Keychain: while a vault is shown in Finder, any process signed by the same team with the access group, running in the user's session while the Mac is unlocked, can read them. This is the price of a Finder integration whose extension runs without the app; its lifetime is kept as short as possible. (Wrapping it with a secret that the app hands to the extension over XPC would need the extension to reach the app before every unlock, and is not done.)

**When the app ends without locking.** The app holds a lock (`flock`) on `app.lock`, in the shared container, as long as it runs: the system releases it when the process ends, whatever ends it. The extension looks at it before it serves anything, and every 30 seconds while it runs. If the app has ended, the extension erases its keys, deletes the session bundle and answers `.notAuthenticated`. Two limits: if the extension isn't running either, the session bundle stays until the system starts one of them, and the files already downloaded stay on the disk until the app's next start, which removes the domain. A second process of the app doesn't get the lock: it leaves the Finder sessions and the decrypted copies of the first one alone, and shows nothing in Finder.

**Touch ID after a password change.** A new password doesn't change the vault's master key ([04](04-cryptography.md) §4), so Touch ID still unlocks the vault on this Mac. The app remembers the IDs of the unlock methods that the vault had when Touch ID was set up. If one of them is gone at an unlock with Touch ID, the app says so, and offers to forget Touch ID. Only a key rotation makes the bundle useless.

The extension reads only the session bundle. Locking deletes it and tells the extension to drop its keys (XPC), and then disconnects the domain (§6.4).

## 5. Passkeys and the RP ID

PRF output depends on the RP ID. To share passkey slots with the web app, the macOS app must use the web app's domain as RP ID, which needs an **associated domain** (`webcredentials:<domain>`) and an `apple-app-site-association` file on that domain. This is possible for the project's own hosted domain, but not for each self-hoster's domain.

Therefore:

- The macOS app uses only the official domain, the one of the hosted web app, as RP ID. It lists passkey slots with that `rp_id` and hides the others ("This passkey was created for vault.example.com and can only be used in the web app there").
- Self-hosters can use password, recovery key and Touch ID on macOS. Passkeys work in the web app on their own domain.
- Passkey slots created in the macOS app (planned) use the official domain too, so they also work in the official web app. There is no macOS-only RP ID.

## 6. File Provider integration

### 6.1 Domains

- One `NSFileProviderDomain` per vault, created when the vault is added. Display name = vault display name. The domain is **connected** when the vault is unlocked and **disconnected** (`disconnect(reason:options:)`) when locked. Finder then shows the location as unavailable, with the reason "Vault locked — open SealDrive to unlock".
- Item identifiers: `node_id` hex; the root is `NSFileProviderItemIdentifier.rootContainer`; the recycle bin is exposed as `.trashContainer` (Finder's "Move to Trash" and "Put Back" map to the vault's recycle bin).
- `NSFileProviderItemVersion`: `contentVersion` = current `version_id`; `metadataVersion` = hash of (placement, lifecycle, attrs registers).

### 6.2 Enumeration and change tracking

- `enumerator(for:)` returns pages from `vault.list()` (the folder's `D` range).
- **Working set and sync anchors:** the anchor is (winner checkpoint ID, applied-log set digest, local change counter). `enumerateChanges(from:)` reports nodes changed since the anchor; the engine keeps a per-domain change journal in its local store for this. When an anchor is too old, the extension returns `.syncAnchorExpired` and the system re-enumerates.
- When the sync loop applies other devices' logs, the extension calls `signalEnumerator(for: .workingSet)`.
- Current implementation: the C API exposes no change journal. The anchor is (engine handle session, local change counter); an anchor from another handle (the extension restarted) is `.syncAnchorExpired`. The extension remembers the items it gave the system (enumerated folders, items asked for, created or modified) and `enumerateChanges` compares them with the vault: changed, moved or new items of those folders are updated, trashed or purged ones deleted. The working set's own enumeration is empty, so that the decrypted names of the whole vault are not pushed into the Spotlight index; items enter it only as the user browses. While it runs, the extension syncs every 30 seconds and signals the working set when the change counter moved; the app signals the working set of the vaults shown in Finder every 2 minutes to start it.

### 6.3 Content

| Callback | Behaviour |
|----------|-----------|
| `fetchContents(for:version:)` | Streams the revision described by the returned item's metadata into a temporary file in the extension's container and returns its URL. Reports `.versionNoLongerAvailable` if the requested content version differs or that revision disappears, rather than substituting newer bytes. Progress reported through `Progress`. Files are dataless until fetched. |
| `createItem(basedOn:fields:contents:)` | Folder → `CreateNode`; file → upload path of [08](08-file-operations.md) §3 from the provided URL (read in place, never fully loaded into memory). A taken name keeps both, except for a file of that name with the same content (compared by parts), or an empty folder: it is returned instead of creating a copy, as the system asks again after a lost reply, or when the extension was ended before its answer. With `.mayAlreadyExist` (the system re-imports the domain), so is a folder with something in it, and a file without content that matches nothing gets no item. A symbolic link → `.excludedFromSync`: a vault has no links, and it stays on this Mac only. |
| `modifyItem(_:baseVersion:changedFields:contents:)` | Content changed → `AddVersion(based_on = baseVersion.contentVersion)`; filename/parent changed → `SetPlacement`; mtime → `SetAttrs`. If `baseVersion` is older than the current version, the conflict is recorded through `based_on`; Finder keeps the user's file and the other version appears in history as a conflicting version. Not implemented yet: a change of the modification date alone is not saved, as the C API has no `SetAttrs` call (a new content keeps its file's modification date). |
| `deleteItem(identifier:baseVersion:)` | Moving to `.trashContainer` is a `modifyItem` (→ `SetLifecycle(Trashed)`). `deleteItem` from the trash → `SetLifecycle(Purged)`. If the file has another version than `baseVersion`, it was changed elsewhere meanwhile: `.deletionRejected`, and the system shows it again. A folder that isn't empty is only deleted with `.recursive`. |
| Trash | `NSFileProviderDomain.supportsSyncingTrash = true` (the default: otherwise, trashed files could go to the Trash of the Mac, decrypted), so Finder's Trash shows the vault's recycle bin. |
| Packages | An item whose type conforms to `public.directory` (application, `.rtfd` document, photo library) is a folder of the vault. |
| Storage unreachable | Reported as `serverUnreachable`, never as `notAuthenticated`. The system then waits: the extension tries the storage every 15 seconds, and calls `signalErrorResolved` once it answers. A vault that couldn't be opened is tried again at the next request. |
| Errors | Not found → `.noSuchItem`; name taken → `.filenameCollision`; vault locked, keys missing or changed → `.notAuthenticated`; storage unreachable or content not uploaded yet → `.serverUnreachable`; disk full → `.insufficientQuota`; permanent failures (invalid name, integrity or format error, suspected rollback, permission denied) → `.cannotSynchronize`, which the system doesn't retry until the item changes. Other errors are retried by the system. A decrypted copy whose size differs from the version's is never returned. |
| Eviction | Supported: Finder's "Remove Download" turns a materialized file back into a dataless one. |

Large files: the extension uses `NSFileProviderPartialContentFetching` (macOS 15+) to serve byte ranges, so apps can read part of a big file without downloading it all.

### 6.4 Locking with open files

When the user locks a vault while apps have files open:

1. Pending uploads finish (the user is warned if they take long; "Lock anyway" abandons them, and they resume at the next unlock from the journal). Current implementation: the app waits for `waitForChanges(below: .rootContainer)` for at most 20 seconds (5 before sleep, 8 when quitting), with the session keys still in the Keychain since the extension needs them to save; then it deletes the keys and removes the domain. A failure to remove the domain is shown to the user. When the app is quit and can't wait any longer, the keys are deleted anyway and the next start removes the domain.
2. The domain is disconnected; materialized files stay on disk as long as the domain exists. Option "Evict downloaded files on lock" (default **on**) removes the decrypted local copies: `evictItem` for all items, then `NSFileProviderManager.remove(domain, mode: .preserveDirtyUserData)`, and the domain is re-added at the next unlock. Files with changes that are not uploaded yet are the only copy of those changes: the system moves them to a folder. The app turns each one into a draft (§7.1), reads the draft again, deletes the file, and tells the user. For this, it keeps the vault's keys until the domain is removed, like the session bundle. A path that the vault has becomes a new version of its file; the others become new files in the closest folder. What can't be a draft stays in the folder: a file over 64 MiB, a link, or everything if the app had to end first. The app then tells the user where it is and that it is not encrypted, until that folder is deleted.
3. Decrypted materialized files are in the File Provider's storage, protected by FileVault. This is a documented trade-off: while unlocked, decrypted copies exist on disk, as with Cryptomator. The app warns once per run, when a vault is first shown in Finder, if `fdesetup status` reports FileVault off, or if it can't tell. The File Provider API has no way to keep a domain out of Spotlight: materialized files and the items of the working set can be indexed (names and, for downloaded files, content) like any file of the user's.

## 7. Menu bar app

- Menu bar icon with sync state (idle, syncing, error, locked).
- Menu: each vault with lock state → Unlock / Lock / Open in Finder / Settings; "Lock all"; pause sync; preferences; quit. Before the first unlock on this Mac, a vault is shown by its public label (marked as unverified) or its short ID.
- Settings window (SwiftUI):
  - **Vaults:** add, create, remove; per-vault settings (security, retention, devices, maintenance, statistics).
  - **Recycle bin and versions:** for what Finder cannot show (version list in the Finder context menu: "Show versions…" opens the app's version window through a File Provider custom action, `NSExtensionFileProviderActions`).
  - **General:** launch at login, auto-lock after idle (default 15 minutes; §7.2) / on sleep / on screen lock (a vault being unlocked at that moment doesn't open), evict on lock, cache size, notifications.
- Notifications: conflict created, rollback suspected, damaged file, maintenance finished.

### 7.1 Edited texts

The app can show a file as text, and edit it (up to 5 MiB). The text stays in memory: no decrypted copy is written to the disk. Each save adds a version based on the one that was edited.

**While a text is edited**, the changes that are not saved yet are written to the draft described below, 3 seconds after the last one, and at least every 30 seconds while the user types. There is one draft per text: each write replaces the previous one. It is deleted when the text is saved, or closed without saving. So a crash or a power failure loses a few seconds of typing, and the next unlock saves the rest. If the disk can't take the draft, the editor says so.

**Locking never waits for the user**: the Mac may be about to sleep. So when a vault is locked, the texts that are not saved yet are handled without asking:

1. Each one is written to this Mac's disk as a **draft**, encrypted with the vault's keys, before anything else. This needs neither the storage nor current keys.
2. The app saves the texts in the vault and deletes their drafts, then erases the keys.
3. A text that can't be saved (storage unreachable, vault key replaced on another device) keeps its draft. The user is told.
4. At the next unlock, the drafts are saved as new versions, and the user is told. If the file was changed meanwhile on another device, both versions are kept, as a conflict. If it was deleted, a new file is created. A new file has the ID of its draft: if the save was done although its answer was lost, the next unlock finds it instead of adding it twice.
5. If a draft still can't be saved, the user can keep it for the next unlock, or discard it.

If even the disk can't take the draft, the app keeps the text in memory until the vault is unlocked again, and says not to quit.

**Quitting** waits at most 12 seconds for the texts being saved. If some are still not in the vault, the app asks before it ends, with the reason, as nothing would be shown afterwards.

A draft is part of this Mac's state, next to the journal ([08](08-file-operations.md) §9). Forgetting the vault leaves it there, for when the vault is added again, except with a copy on this Mac: the user is asked first, since the drafts are deleted with the copy.

### 7.2 Idle vaults

A vault is locked when it was not used for the time chosen in Settings. Its use is the input in the windows that show it, the end of an import, an export or another task, and the files read or changed through Finder: the extension dates a file in the shared container (`finder-use/<vault_id>`) each time. Work on a file that another app has already opened can't be seen until it is saved.

An idle vault shown in Finder stays unlocked while Finder still has changes to upload, for one hour more at most: its storage may be away, and the changes are then kept as drafts (§6.4).

### 7.3 Decrypted copies and clipboard

- Quick Look, and files dragged to Finder, need a decrypted copy in a temporary folder (`0700`). It is deleted when it is no longer used, when its vault is locked, and at the app's start after a crash.
- Files copied in the app (§7.5) are decrypted in the same kind of folder, only when another app asks for them, as Finder does to paste them. Nothing tells when it has read them, and it can ask again: these copies are deleted ten minutes after something else is copied, and when the vault is locked. Programs that read the clipboard without being asked also get them.
- Text copied from the editor, files copied or cut in the app, and the recovery key ("Copy"), stay on this Mac (`currentHostOnly`: no Universal Clipboard) and are marked `org.nspasteboard.ConcealedType` and `org.nspasteboard.TransientType`, which most clipboard managers respect. The clipboard is cleared when the vault is locked, when the app quits, and for the recovery key after a minute, unless something else was copied since.
- The recovery key can't be selected, and is typed in a secure field, which can show the words.

### 7.4 Search

The search field of a vault's window (⌘F) finds files and folders of the whole vault by name, never by content (FR-F-08). The names stay in memory: nothing is indexed on the disk. Each result shows its folder, and has the same actions as in its folder; *Show in Enclosing Folder* goes there, and opening a folder ends the search. Files can't be added, nor folders created, during a search, as the folder that would get them isn't shown. At most 500 results are shown, and the app says so.

### 7.5 Cut, copy and paste

Cut, Copy and Paste (⌘X, ⌘C, ⌘V, and the context menu) work on the files and folders of a vault. Paste puts them in the folder shown, or in the folder whose context menu is used. Paste is not available for the folder shown during a search.

- **Copy** in a vault writes no content again ([08](08-file-operations.md)): the new items refer to the same one, without the older versions. In the folder of the original, a number is added to the name. In another one, a name that is taken is asked about, as for a move.
- **Cut** moves the items when they are pasted, once. Other apps get nothing.
- **From the app to Finder:** what was copied can be pasted in Finder, and in the other apps that take files. Its content is the one it had when it was copied. The system gives the app two minutes for each item, and the app doesn't respond meanwhile: larger ones are dragged, or exported.
- **From Finder to the app:** files copied in Finder are added, as when they are dropped.
- Items can't be pasted in another vault.

- **⌥⌘V** moves what was copied in the vault to the folder shown, as if it had been cut. It does nothing with files copied in Finder.

### 7.6 Keyboard shortcuts and undo

The shortcuts are the ones of Finder, except ⌘N (new vault) and ⌘O (open a vault). They are also in the menus, except ⌘↑, ⌘↓ and ⌘⌫, which a menu would keep from the text being edited, even when its command is disabled. A command that has nothing to do beeps.

| Shortcut | Action |
|---|---|
| Return | Rename the selected item |
| ⌘↓, double-click | Open a folder, or export a file |
| ⌘↑ | Go to the enclosing folder |
| ⌘[, ⌘] | Go back and forward in the folders shown. Back also ends a search. Folders that are gone are skipped |
| ⇧⌘N | New folder |
| ⌘D | Duplicate: copy next to the original, with a number |
| ⌘I | Get Info, about the selected item, or the folder shown |
| ⌘⌫ | Move to the recycle bin, without asking. In a text field, it deletes text |
| Space | Quick Look |
| ⌘Z, ⇧⌘Z | Undo and redo |

Undo applies to moves, renames, deletions, copies and new folders, not to files added from Finder, changes to the content of a file, nor what is done in the recycle bin. The app keeps in memory where each item was before and after the action. Undoing makes the opposite change, as a new one: it never goes back to an older state of the vault. What was created goes to the recycle bin.

An item that is no longer where the action left it, as another device or the user changed it since, stays as it is, and the app says so. Nothing is ever replaced by an undo. The history is forgotten when the vault is locked or another one is selected.

## 8. Background maintenance

The main app runs maintenance ([09](09-maintenance.md)) with `NSBackgroundActivityScheduler` while a vault is unlocked, through XPC calls to the extension that owns the engine. Automatic work waits for AC power, pauses in Low Power Mode and can be disabled in Settings. Heavy tasks run with bandwidth limits.

## 9. Distribution

- Developer ID–signed and notarized DMG, plus Homebrew cask. Sparkle 2 for updates (EdDSA-signed appcasts).
  - **To settle before the first public release:** the update signature. Sparkle's EdDSA is Ed25519, which the [US joint statement of 30 December 2026](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) names among the algorithms to replace quickly, and installed copies keep trusting the key and algorithm they shipped with. Options: a stronger signature if Sparkle supports one by then; an additional signature (ECDSA P-384 or ML-DSA) that the app checks before installing; or no built-in updater at first, only the Homebrew cask.
- App Sandbox and Hardened Runtime. Entitlements: app group, Keychain access group, user-selected files (read/write), network client, associated domains (`webcredentials:<domain>`).
- A Mac App Store build is possible later (same sandbox model).
