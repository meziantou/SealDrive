# SealDrive for Windows

A WinUI 3 app that shows each unlocked vault as a folder in File Explorer (like OneDrive), using the Windows
Cloud Files API: files appear as placeholders and are decrypted when an application opens them. The design is in
[specs/16-windows-app.md](../specs/16-windows-app.md); [specs/15](../specs/15-implementation-notes.md) lists the
differences.

| Project | What |
|---------|------|
| `src/SealDrive.Kit` | .NET wrapper over the Rust core's C ABI (`sealdrive_ffi.dll`). No Windows dependency. |
| `src/SealDrive.Windows` | Windows integration without UI: the Cloud Files sync provider, vault registry (`%LOCALAPPDATA%\SealDrive\vaults.json`), Windows Hello unlock, and `VaultManager` (create, add, unlock, lock, remove). |
| `src/SealDrive.App` | The app (`SealDrive.exe`): vault list, file browser, recycle bin, versions, vault and app settings, notifications, auto-lock, background maintenance. Unpackaged and self-contained. |
| `tests/SealDrive.Kit.Tests` | Wrapper tests (also on macOS and Linux). |
| `tests/SealDrive.Windows.Tests` | File Explorer integration and vault management, on a real sync root. Windows only. |

## Requirements

- Windows 10 2004 (build 19041) or later, x64 or ARM64. Development: the .NET 10 SDK.
- Rust stable with the `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` targets, and the Visual Studio
  Build Tools with the "MSVC x64/x86" and "MSVC ARM64" components (to build the core for both architectures).

## Build

```powershell
./build-core.ps1
```

```powershell
dotnet publish src/SealDrive.App -c Release -r win-x64 -o publish/win-x64
```

```powershell
dotnet publish src/SealDrive.App -c Release -r win-arm64 -o publish/win-arm64
```

Each `publish/<rid>` folder is the whole app (the .NET runtime and Windows App SDK included, about 250 MB): copy it
and run `SealDrive.exe`. `--background` starts it minimized (what "Start at sign-in" uses).
The app keeps one instance per user: starting it again shows the running instance's window.

The XAML compiler only runs on Windows: on macOS and Linux, build the other projects one by one (the solution
includes the app).

## Tests

```powershell
./build-core.ps1 -Tests
```

```powershell
dotnet test tests/SealDrive.Kit.Tests -p:CoreProfile=checks
```

```powershell
dotnet test tests/SealDrive.Windows.Tests -p:CoreProfile=checks
```

The first command builds a core that accepts the fast, weak passwords of the tests, in another folder (`checks`) than
the one the app uses.

If `dotnet test` reports no test project, run the test executable directly:
`tests\SealDrive.Windows.Tests\bin\Debug\net10.0-windows10.0.19041.0\SealDrive.Windows.Tests.exe`.

The File Explorer tests create real sync roots in `%TEMP%` (registered as filter-only sync roots, not shown in the
navigation pane) and play the user from a separate PowerShell process: Windows doesn't notify a sync provider of
deletes and renames made by its own process. They cover downloads on open, uploads of new files and folders,
edits as new versions (including saves that replace the file, as most applications do), deletes to the recycle
bin, renames and moves, changes and name clashes from another device, conflicting edits, and locking.

Not covered by automated tests: the app's UI, Windows Hello (it needs a user at the PC), and Credential Manager
when run over SSH (no credential store in that logon session; the test is skipped).

## How the File Explorer integration works

- Unlocking connects the vault's sync root (`%USERPROFILE%\SealDrive\<vault name>` by default) and creates a
  placeholder for every file and folder. Opening a file decrypts it into the placeholder.
- Deleting and renaming in File Explorer are reported by Windows and applied to the vault (a delete moves the item
  to the vault's recycle bin). New and changed files are found by scanning the folder when a directory watcher reports a
  change, and every 10 minutes in case it missed one, then uploaded once they have not changed for a second.
- Changes from other devices are pulled every 15 seconds and applied to the folder. After each save, the provider
  remembers the exact version it uploaded as the base of the next edit. A concurrent edit from another device
  becomes a version conflict to resolve in the app, even if the local file is saved again.
- Locking uploads pending changes, removes the decrypted copies (unless turned off for the vault), and disconnects
  the folder: files are still listed, but can't be opened until the next unlock.
- A file that is open in an application when the vault locks, or that could not be uploaded, stays decrypted on the
  disk. A notification and the vault list say which ones. Those that are in the vault are removed within a minute after
  the application closes them; the others are uploaded at the next unlock. Office lock files (`~$…`), `desktop.ini` and
  `Thumbs.db` are never uploaded, and not reported.
- Links to other folders (junctions, symbolic links) are ignored: they are not uploaded, and neither locking nor
  deleting the vault's folder touches what they lead to.
- Two vaults never share a folder: a second vault named "Photos" gets `Photos (2)`.
- When syncing fails, it is tried again, and the page of the vault says why; a notification follows after two minutes.
- `%LOCALAPPDATA%\SealDrive\app.log` holds the problems, without names or paths: IDs, error codes and stacks only.
- If the list of vaults (`vaults.json`) is damaged, it is renamed and the app starts with an empty one. A vault that is
  added again gets its folder and local state back.
- The app must be running for the folder to work: closing the window only minimizes it while a vault is
  unlocked. "Quit", in the window, locks every vault and stops the app.
