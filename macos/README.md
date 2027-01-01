# SealDrive for macOS

Swift package with:

| Target | What |
|--------|------|
| `CSealDrive` | C module over the Rust static library `libsealdrive_ffi.a` (built by `build-core.sh`). |
| `SealDriveKit` | Swift API: `Connection` (create, probe, unlock), `Vault` (files, folders, recycle bin, versions, conflicts, maintenance), `KeychainUnlock`, `SecretData` (key bytes, erased when released), `VaultRegistry`, `UnsavedTexts` and `DraftSchedule` (edited texts that are not saved yet), `SecretClipboard`, `RunningApp` (tells the extension that the app runs), `ImportReport` (what an import left out, to add later), `ImportProgress` and `TransferSpeed` (how far an import is). |
| `SealDriveFileProvider` | `NSFileProviderReplicatedExtension` showing an unlocked vault in Finder. |
| `SealDriveApp` | SwiftUI menu bar app: add or create vaults, unlock (password, Touch ID; the vault selected last is selected again at the next start, still locked), browse, search by name, cut, copy and paste files (also from and to Finder), delete them, undo (`⌘Z`), the shortcuts of Finder ([spec 12 §7.6](../specs/12-macos-app.md)), import, export, edit text files, versions of files (a window per file), recycle bin, vault settings (compression, retention), a copy on this Mac to work offline, statistics, lock on sleep, screen lock and when it is not used for some time (15 minutes by default, in Settings; files read or saved in Finder count, input in other apps doesn't). |

```bash
./build-core.sh --tests # without --tests for the app: this core accepts the weak passwords of the tests
```

```bash
swift test
```

With the memory and data-race checkers (also run by `scripts/check.sh --sanitizers`):

```bash
swift test --sanitize=address
```

```bash
swift test --sanitize=thread
```

```bash
swift run SealDriveApp
```

`swift run` starts the app without a bundle: everything works except Touch ID (the data protection Keychain
needs a signed app), Finder integration and dragging files to Finder (`build-app.sh` says why). Use it for development only: a debug build has the `get-task-allow`
entitlement, so any process of the user can read its memory, including the keys of unlocked vaults.

## Hardened build

For real vaults, build `build/SealDrive.app`:

```bash
./build-app.sh
```

To also copy it to `/Applications`, in place of the copy already there, quit SealDrive and run this at the root of the repository:

```bash
make install
```

The app is signed with the Hardened Runtime: other processes of the user can neither read the app's memory nor load a library
into it. The script fails if the result is not protected. It needs no Apple Developer account: `build-app.sh` makes an ad hoc
signature, unless `CODESIGN_IDENTITY` names an identity of the keychain. `make install` uses the Apple Development certificate of the
keychain if there is one (`make install CODESIGN_IDENTITY=-` for an ad hoc signature). Limits of an ad hoc signature:

- No Touch ID or Finder integration: macOS stops an ad hoc signed app that has the entitlements they need. The app hides
  both.
- It doesn't prove who built the app. A process that can write to the app's folder can replace the app with a modified one.
- 1Password doesn't fill the password of a vault (see below).
- It can't be notarized: on another Mac, Gatekeeper blocks a downloaded copy until the user allows it.
- It has no App Sandbox: the app can read everything that the user can, and the other programs of the user can read its files.

### Filling the password from a password manager

- **1Password**: click in the password field and press `⌘\` (Universal Autofill). The first time, choose **Always Allow**:
  1Password links the item to the app, and doesn't ask again. 1Password checks the signature of the app and
  doesn't fill an ad hoc signed one. An Apple Development certificate, which `make install` uses by default, is enough
  (tested with 1Password 8.12 on macOS 27.3). 1Password also needs a macOS permission to fill other apps, which gives it
  wide access to the Mac: [its documentation](https://support.1password.com/mac-universal-autofill/) says which one.
- **1Password, through macOS AutoFill**: when it is turned on in the **Autofill** settings of 1Password, macOS suggests
  **1Password…** under the password field. 1Password asks to confirm each time, as
  macOS can't tell it which item is for this app: that needs an associated domain
  ([spec 12 §5](../specs/12-macos-app.md#5-passkeys-and-the-rp-id)). Use `⌘\` to avoid this.
- **Apple Passwords**: macOS offers **Edit > AutoFill > Passwords…** with any signature.

The vault is unlocked as soon as its password is filled. Pasting a password does the same, as the app can't tell them apart.
The recovery key, and the password asked to add a vault without its `sealdrive.json`, always wait for Return or the button.

### What other programs can read

What any program of the user can read, with either build:

- Not encrypted: the names of the vaults and where they are (`vaults.json`), the app's settings, and while a vault is unlocked, the
  temporary copies made for Quick Look and for files dragged to Finder or pasted there, and the files opened in Finder. Once the vault is locked, the app
  deletes these copies. After a crash, they stay until the app is started again.
- Encrypted: the vault, its copy on this Mac, its state and the drafts of edited texts.

FileVault protects the copies when the Mac is off or stolen, but not from these programs. The app warns when it is off, or when
it can't tell.

Changing the password of a vault, on any device, doesn't stop Touch ID on this Mac, as the vault's key stays the same. The app
says so at the next unlock with Touch ID, and offers to forget it. If someone else may know the old password, replace the key too.

Its vault list and device state are in `~/Library/Application Support/SealDrive`: only an app that has the app group
entitlement can use the group's container. An edited text that could not be saved before its vault was locked waits there too,
encrypted, until the vault is unlocked again: don't delete this folder meanwhile.

The app keeps its settings (auto-lock time, automatic maintenance, vault selected last) apart from those of `swift run`.

By default the app checks unlocked vaults for due checkpoints and runs retention, garbage collection and
compaction daily. It waits for AC power and pauses in Low Power Mode. To opt out, turn off **Run automatic
maintenance on AC power** in Settings.

## Finder integration

A File Provider extension only runs inside a signed app bundle. To package it, create an Xcode project with:

1. A macOS app target using `SealDriveApp`'s sources and the `SealDriveKit` package product.
2. A File Provider extension target (`NSExtensionPointIdentifier` = `com.apple.fileprovider-nonui`,
   `NSExtensionPrincipalClass` = `SealDriveFileProvider.SealDriveFileProviderExtension`) linking
   `SealDriveFileProvider`.
3. On both targets: the App Sandbox, the app group `group.net.meziantou.sealdrive` and the keychain access
   group `group.net.meziantou.sealdrive` (the vault list and the session key are shared through them),
   and user-selected read/write files (vault folders).
4. An associated domain `webcredentials:<domain>` for passkeys, with the domain of the hosted web app (spec 12 §5).

The extension serves files only while the app runs. If the app crashes, the extension deletes the keys that it shares.

To check in the real Finder, as no test here can: move a file of a vault to the Trash, and look that nothing appears in `~/.Trash`; force the
app to quit, and look that a file that wasn't opened yet can't be opened any more.

The app and the extension are two devices of the vault, each with its own state directory: their changes merge
like those of any two devices.

With "Keep a copy on this Mac", both use the same copy in the group's container. The extension may not be allowed to reach
the vault's folder: the app then sends the changes made in Finder.
