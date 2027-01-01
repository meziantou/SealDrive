# 16 — Windows application

## 1. Scope

A native Windows app that makes unlocked vaults appear in File Explorer, like OneDrive, using the Windows **Cloud Files API** (a sync root with placeholder files). Any application can open and save files in the vault. Encryption, chunking and sync are done by the same Rust core as the web and macOS apps.

- Minimum version: **Windows 10 2004 (build 19041)**; Windows 11 recommended. x64 and ARM64.
- UI: **WinUI 3** (Windows App SDK) in C# on .NET 10 (LTS).
- Distribution: **unpackaged** (no MSIX): a self-contained folder per architecture, distributed as a zip and later an installer. No package identity is required by any feature below.

## 2. Components

```
SealDrive.exe (WinUI 3 app: main window)
├── SealDrive.Kit         .NET wrapper over the Rust core's C ABI (sealdrive_ffi.dll), shared with tests
├── SealDrive.Windows     Windows integration: Cloud Files sync provider, Windows Hello, Credential Manager,
│                         vault registry
└── sealdrive_ffi.dll     Rust core (sealdrive-ffi built as a cdylib for x86_64/aarch64-pc-windows-msvc)
```

- Unlike macOS, the sync provider runs **inside the app process** (Cloud Files has no extension model): the app must be running for placeholders to be hydrated. It starts at login (Run key, optional) and keeps running, minimized, when its window is closed while a vault is unlocked.
- One engine per unlocked vault, owned by the app. The Explorer integration and the app's own file browser share it, so there is one device identity per vault per Windows user.
- `SealDrive.Kit` only depends on .NET: its tests run on any OS where the Rust library builds (they also run on macOS and Linux in development).

## 3. Vault locations

| Location | How |
|----------|-----|
| Local folder (OneDrive, Google Drive for desktop, Dropbox, external disk, SMB share) | User picks the folder. `LocalFs` backend. |

A vault stored inside another sync client's folder (OneDrive, Dropbox) should be set to "Always keep on this device": an evicted (cloud-only) vault object is read through that client and may be slow or fail offline. The sync root of a vault must never be inside its own storage folder.

Adding a vault that is already listed updates its folder, from the next unlock on; its File Explorer folder doesn't change. If the vault has lost its `sealdrive.json` ([05](05-vault-format.md) §2), the app asks for the password or the recovery phrase, which tells which vault it is.

**Removing** a vault can also delete its File Explorer folder. If the folder holds files that aren't in the vault (new, or changed since the last upload), nothing is removed and the user is told which: unlock the vault to upload them, or keep the folder. Likewise, if saves made on this PC are not in the vault's storage yet (its journal or recovery entries in the local state, e.g. the storage was unreachable), nothing is removed: the user is told to unlock the vault while its storage is reachable, and can remove it anyway only after confirming that those saves are lost.

## 4. Unlocking

### 4.1 Methods

- Password, recovery phrase.
- **Remember with Windows Hello** (FR-K-04): after a successful unlock, the user can store the key bundle so that the next unlock only needs Windows Hello (PIN, face or fingerprint).
- Passkeys: Windows' WebAuthn API (`webauthn.dll`) lets a desktop app use **any** RP ID, so passkey slots created by any web app domain could be used on Windows (unlike macOS, §5 of [12](12-macos-app.md)). It needs the `hmac-secret`/PRF extension of `WebAuthNAuthenticatorGetAssertion`. Planned; not in the first version.

### 4.2 Windows Hello protection

The remembered key bundle must be unusable without the user's Windows Hello gesture, not just hidden:

1. At enrolment, the app creates a Windows Hello key credential named `SealDrive-<vault_id>` (`KeyCredentialManager.RequestCreateAsync`, RSA-2048, TPM-backed where available).
2. It signs a fixed challenge `"SealDrive Windows Hello v1" ‖ vault_id` with it (`RequestSignAsync`, which shows the Windows Hello prompt). RSASSA-PKCS1-v1_5 signatures are deterministic, so the same key always gives the same signature.
3. `kek = HKDF-SHA256(ikm = signature, salt = random 32 bytes, info = "sealdrive windows hello kek")`.
4. The key bundle is encrypted with AES-256-GCM under `kek` (random nonce, AAD = vault ID), then wrapped again with DPAPI (`CurrentUser` scope) and stored in `%LOCALAPPDATA%\SealDrive\remembered\<vault_id>.bin` with the salt and nonce.
5. Unlock: open the key credential, sign the challenge (Windows Hello prompt), derive `kek`, decrypt.

**Not post-quantum.** The key material is an RSA-2048 signature, and the public key is not secret: any process of the user can read it (`KeyCredential.RetrievePublicKey`). With a quantum computer able to run Shor's algorithm, an attacker who can read the user's files could compute the private key and then the signature, without the TPM or the Windows Hello gesture. Only DPAPI would still protect the file, as for any data of the user's account. Windows Hello offers no post-quantum key credential today ([04](04-cryptography.md) §9). Revisit when it does, or when passkey unlock through `webauthn.dll` (§4.1), whose PRF secret is symmetric, can replace this method.

Turning the option off, removing the vault, or a key rotation deletes the file and the key credential (`KeyCredentialManager.DeleteAsync`). Another Windows user, or a copy of the file to another machine, cannot decrypt it (DPAPI and the TPM-bound key).

## 5. Explorer integration (Cloud Files)

### 5.1 Sync roots

- One sync root per vault, at `%USERPROFILE%\SealDrive\<vault name>` by default (the user can choose another empty folder on an NTFS or ReFS volume). A folder belongs to one vault: a second vault with the same name gets `<vault name> (2)`, and choosing a folder that another vault uses is refused.
- Registration (`StorageProviderSyncRootManager.Register`) when the vault is added: ID `SealDrive!<user SID>!<vault_id>`, display name = vault name, icon from the app, version = app version.
  - Hydration policy **FULL** (a file is downloaded whole when opened), population policy **ALWAYS_FULL** (the app creates every placeholder itself), in-sync tracking on, hard links blocked.
  - Unpackaged apps must unregister their sync roots themselves: on vault removal, and from the uninstaller.
- The sync root is **connected** (`CfConnectSyncRoot`) while the vault is unlocked and disconnected when it locks. While disconnected, placeholders that are not downloaded cannot be opened (Explorer shows the cloud-file error "The cloud file provider is not running"), and downloaded files stay readable (§5.5).

### 5.2 Placeholders

- Each vault node is a placeholder whose **file identity** is the 16-byte node ID; size and times come from the node's current version.
- On connect, and after every sync that changed the vault, the provider **reconciles** the sync root with the vault tree:
  - node not on disk → create its placeholder (`CfCreatePlaceholders`), marked in sync;
  - placeholder whose path differs from the node's path → move or rename it;
  - placeholder whose node is no longer active (trashed or purged elsewhere) → delete it;
  - file whose current version changed: if the local copy is in sync, or not downloaded (Windows clears the in-sync mark when a file is renamed or an attribute changes, but there is nothing to upload from it), update the placeholder's metadata and **dehydrate** it (`CfUpdatePlaceholder` with `DEHYDRATE`); if it has local changes, upload them first as a new version **based on the version they were edited from** (a conflict is then recorded by the core, nothing is lost).
- The local name is the vault name mapped to a valid Windows file name ([06](06-index-and-wal.md) §10): `a?b.txt` is shown as `a_b.txt`, or `a_b (1).txt` if that name is taken. Every local path is checked to be directly inside its parent folder. Moving such an item keeps its vault name; renaming it changes it.
- Read-only files are treated like the others: the provider clears the attribute while it changes the file, then puts it back.
- Paths longer than 260 characters work, whatever the PC's settings.
- The vault's recycle bin is not mirrored in Explorer; it is shown in the app (§6).

### 5.3 Callbacks

| Callback | Behaviour |
|----------|-----------|
| `FETCH_DATA` | Decrypts the placeholder's current version part by part in memory and transfers each part at once with `CfExecute(TRANSFER_DATA)` in 4 KiB-aligned blocks (at most 1 MiB each). Windows cancels a request after 60 seconds without a transfer, so the file is never decrypted whole first, and no decrypted temporary file is written. Errors are reported with a `STATUS_CLOUD_FILE_*` status (vault locked, content not synced yet, integrity error). |
| `CANCEL_FETCH_DATA` | Stops the transfer. |
| `NOTIFY_DELETE` | Deleting in Explorer moves the node to the vault's **recycle bin** (`trash`); acknowledged with `ACK_DELETE`. |
| `NOTIFY_RENAME` | Rename or move within the sync root → `move`/`rename` of the node; a move out of the sync root → `trash`. Name conflicts with another device's item are refused with an error status (Explorer shows the error). |

**Applications that save by renaming the old file away** (Word, and all that use `ReplaceFile`): the old file gets a temporary name (`*.tmp`, same folder), the new one takes its place, then the old one is deleted. The vault only sees a new version of the file:

- a rename to a temporary name is not sent to the vault at once; nothing else takes the original name meanwhile;
- when the old file is deleted and there is a file at the original place, nothing is deleted in the vault;
- the new file is uploaded as a version based on the one it replaces;
- a temporary name still there after 5 seconds is a real rename if the original place is empty, or a backup copy (a new file) if it isn't.

### 5.4 Local changes

Cloud Files reports reads, deletes and renames, not new or modified files. A directory watcher (`ReadDirectoryChangesW`) on the sync root, plus a full scan at connect, after each reported change and every 10 minutes, finds:

- a new file or folder (not a placeholder) → upload (`import_file` / `create_folder`), then convert it to a placeholder with the new node ID (`CfConvertToPlaceholder`), in sync;
- a placeholder modified locally (not in sync) → wait until no process has it open for writing (2 s debounce), upload it as a new version based on the version it was fetched as, then mark it in sync.

When nothing changed in the folder nor in the vault, the cycle of every 15 seconds doesn't read the folder. If the watcher stops, it is replaced, and each cycle reads the folder until it works.

Whatever error a cycle meets, it is tried again. The vault's page shows it, and a notification tells about one that lasts.

Links to other folders (junctions, symbolic links) are not uploaded.

Another device may have changed the vault meanwhile:

- a modified file whose node was deleted → uploaded as a new file;
- a folder that was deleted but holds new or modified files here → created again, with those files only;
- a new folder whose name is now a file's → created under a free name (`notes (1)`), like files, and renamed locally.

A file dated in the future is ready once its date and size have stayed the same for a second.

Uploads read the file in place (streamed by the core), through a handle that denies writing to other processes (sharing read and delete only) and that stays open until the file is converted or marked in sync: the vault gets one consistent content, and a change can't happen between the check and the mark. A file whose mark fails or that changed is left not in sync, so the next cycle uploads it again. Files that are open for writing (a sharing violation) are retried at the next cycles, silently; one that stays open for writing but unchanged (date, size, file ID and change-journal USN) for 10 seconds, or when the vault is being locked, is read anyway, and is marked in sync only once nothing has it open for writing and it is still what was read: same stamp and file ID, and same USN or, as closing a handle that wrote moves the USN forward too, same SHA-256 (taken before and after the upload, and not used if they differ). Temporary files of editors (`~$*`, `*.tmp` opened with delete-on-close) are skipped while they exist.

An upload that keeps failing for a file (3 attempts over at least 2 minutes: quota, name refused, storage unreachable) is **reported**: a notification (at most every 30 minutes per file) and an error bar in the vault's page listing the files, until they are uploaded or deleted.

When another device deleted a file or folder, the local copy is deleted bottom-up, each file checked and deleted under one handle no other process shares: only placeholders in sync (or without content here) are deleted. A file that is open is left for the next cycle; one that is new or changed here is kept with its folders (and uploaded again, see above).

**Restarts.** Which vault file each local file shows is kept in `%LOCALAPPDATA%\SealDrive\known\<vault_id>.txt` (vault IDs and relative names, no content): a placeholder that an application replaced by a plain file while the app was not running, or after a crash, is uploaded as a new version based on the version it showed (a version conflict if another device changed it meanwhile), not as a new file. A delete or rename made in the folder while the app is not running (only possible for files with their content here) can't be told from a missing download: the vault item comes back at its place; nothing is lost.

### 5.5 Locking with open files

1. Pending uploads finish (with a "Lock anyway" option; they resume at the next unlock from the journal).
2. The sync root is disconnected.
3. Option **"Remove downloaded files on lock"** (default **on**, as on macOS): downloads in progress are cancelled and waited for, then every in-sync placeholder with content on disk is dehydrated (`CfDehydratePlaceholder`), so no decrypted content stays there. An interrupted download counts: Windows keeps the parts it received, although it shows the file as not downloaded (`OnDiskDataSize` tells). Links (junctions, symbolic links) are not followed: what they lead to is not the vault's. Files open in an application, and those with changes that could not be uploaded, are kept and **reported**: a notification names them (a message when the app quits), and the vault list shows them until they are gone. Every minute, the app tries again to remove those whose content is in the vault. "Always keep on this device" doesn't apply to a locked vault: the mark is removed, then the copy.

If Windows shuts down or the app crashes first, the copies are removed when the app starts again: it connects each locked vault's folder just for that, without its keys.

Downloaded content lives in the sync root folder, protected by the user's NTFS permissions and BitLocker if enabled; this is the same trade-off as macOS and Cryptomator while a vault is unlocked. To limit copies elsewhere on the disk:

- the sync root, every placeholder the provider creates or updates, and every file or folder it uploads get `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`, so Windows Search doesn't copy their content into its index. File Explorer can still cache thumbnails of images and videos (`thumbcache_*.db`) of downloaded files; there is no per-folder switch for that.
- BitLocker's state can't be read without administrator rights (`Win32_EncryptableVolume`), so the vault page shows a one-time, dismissible recommendation to turn on BitLocker or device encryption: decrypted files, and what Windows derives from them (thumbnails, pagefile), may stay readable on the disk after they are removed.

## 6. App

- **Main window** (NavigationView): vault list with lock state; per vault: file browser (folders, import/export, new folder, rename, move to recycle bin, versions, restore), recycle bin (restore, delete permanently, empty), settings (retention, check of written files, maintenance, key slots, devices, statistics), and "Open in File Explorer".
- **Closing the window** only minimizes it while a vault is unlocked: its taskbar button shows that the app still runs. "Lock all" and "Quit" (which locks every vault first) are in the navigation pane. There is no notification-area icon.
- **Notifications** use the Windows App SDK (`AppNotificationManager`). A click opens the window. Quitting removes them from the notification center: they can name vaults and files.
- **General settings**: start at login, auto-lock after idle (not while an import, an export, maintenance or another task of the app runs) / when the session locks / on sleep, remove downloaded files on lock.
- Locking every vault (idle, session lock, sleep, quit) waits for the ones that are being locked, and a vault being unlocked at that moment doesn't open.
- Before the first unlock on this PC, a vault is shown by its public label (marked as unverified) or its short ID.

An import or an export goes on after a file that fails, then lists what failed. One unlock, lock or removal runs at a time for each vault, so that it is never opened twice.

The app starts File Explorer with its full path in the Windows folder. It loads the libraries of Windows from `System32` only, and the core from its own folder: never what has the same name in the current folder.

## 7. Background maintenance

While a vault is unlocked, the app runs maintenance ([09](09-maintenance.md)) when the PC is on AC power and not in battery saver, at most once a day per vault. A run that fails is shown on the vault's page.

## 8. Local state

| Path | Content |
|------|---------|
| `%LOCALAPPDATA%\SealDrive\vaults.json` | Registered vaults: storage, sync root path, label, options. No secrets. |
| `%LOCALAPPDATA%\SealDrive\state\<vault_id>\` | The core's local store (device identity, HLC, journal, caches). |
| `%LOCALAPPDATA%\SealDrive\known\<vault_id>.txt` | Which vault file (node and version IDs) each local file of the vault's folder shows (§5.4). |
| `%LOCALAPPDATA%\SealDrive\remembered\` | Windows Hello–protected key bundles (§4.2). |

## 9. Distribution

- Self-contained, unpackaged builds for `win-x64` and `win-arm64` (Windows App SDK runtime bundled), as zip files; an installer (per-user, no admin rights) registers the start-at-login entry and unregisters sync roots on uninstall.
- Authenticode-signed executables and DLLs when a signing certificate is available; updates are checked against the release feed (later).
