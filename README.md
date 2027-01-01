# SealDrive

Client-side encrypted vaults for files and folders, designed for cloud storage: a vault is a folder of
immutable, encrypted objects (no object is ever modified in place), safe to sync with OneDrive, Google Drive,
Dropbox or S3, and safe to use from several devices at the same time. Names and folder structure
are hidden from the storage provider. It can see when something is added, about how much, and so the approximate size of a
file that is large (over 1 MiB) or added alone. [How the storage works](docs/storage-overview.md) explains saving, the recycle bin,
several devices and users, and integrity; the [format specification](docs/storage-format.md) has what is needed to write
another implementation. The design is in [specs/](specs/README.md); [specs/15](specs/15-implementation-notes.md)
lists where this first implementation differs.

## Layout

| Path | What |
|------|------|
| `crates/sealdrive-core` | The engine: format, cryptography (AES-256-GCM + HKDF, Argon2id), packs, write-ahead log, checkpoints, sync, recycle bin, versions, GC, migration. |
| `crates/sealdrive-cli` | `sealdrive` command line client. |
| `crates/sealdrive-wasm` | WebAssembly bindings of the core for the web app, to read vaults. |
| `crates/sealdrive-ffi` | C ABI of the core for native apps. |
| `docs/` | How the storage works: [overview](docs/storage-overview.md) and [format specification](docs/storage-format.md). |
| `server/` | `sealdrive-server` (ASP.NET Core): gives browsers read access to the vaults of a computer, and serves the web app. It never sees keys or plaintext, and never writes to a vault. |
| `web/` | Web app (React + TypeScript), to read vaults from a phone. Decryption happens in a worker in the browser. |
| `macos/` | macOS app (SwiftUI menu bar app, File Provider extension sources), see [macos/README.md](macos/README.md). |
| `windows/` | Windows app (WinUI 3, unlocked vaults in File Explorer through the Cloud Files API), see [windows/README.md](windows/README.md). |
| `fuzz/` | Fuzz targets for the parsers, the multi-device merge, the chunker and packs, see [fuzz/README.md](fuzz/README.md). |
| `scripts/check.sh` | Local quality gate: rustfmt, clippy, rustdoc, cargo-shear, cargo-deny, the tests of the core, server, web app, .NET wrapper and macOS app, and optional fuzzing, Miri and sanitizers. |

## Build

Requirements: Rust (stable), a C compiler, Node.js 22+, the .NET 11 SDK for the server, and for the web app the `wasm32-unknown-unknown` target and the
matching `wasm-bindgen` CLI:

```bash
rustup target add wasm32-unknown-unknown
```

```bash
cargo install wasm-bindgen-cli --version 0.2.130 --locked
```

```bash
cargo build --release
```

The macOS app, copied to `/Applications` (quit SealDrive first if it runs):

```bash
make install
```

The server, with the web app, which this command builds too:

```bash
cd server/src/SealDrive.Server && dotnet publish --output ../../../artifacts/server
```

## Reading vaults from a phone

The server gives a browser read access to the vaults of a computer: browse, search, preview, download. Files are decrypted in the
browser. Nothing can be changed this way: use the apps or the CLI for that.

> [!WARNING]
> **The server has no login. Use it through a VPN (Tailscale, WireGuard…) or on a network you trust, and never publish it on the
> internet.** Anyone who can reach it can copy your encrypted vaults, then try passwords on their own computer for as long as they
> want. The password of the vault is the only protection: choose a long one.

Only `Folders` is required. Each one is a vault, or directly contains vaults:

```bash
SealDrive__Folders__0="$HOME/OneDrive/Vaults" ./artifacts/server/SealDrive.Server
```

Then open http://localhost:8080. To open it from other devices, choose the address to listen on and the name that you type in their browser,
for example in `sealdrive-server.json`:

```json
{
  "SealDrive": {
    "Folders": ["/home/me/OneDrive/Vaults"],
    "Listen": "100.101.102.103:8080", // default: 127.0.0.1:8080, this computer only
    "HostNames": ["my-server", "100.101.102.103"] // requests for any other name are refused
  }
}
```

The server reads this file in the current folder, or the one that `SEALDRIVE_CONFIG` names. Environment variables win over
it. All the options are in [specs/11](specs/11-server.md) §6.

- **HTTPS:** passkeys and the installed app need it, even through a VPN; the rest works without. The server speaks plain HTTP, so
  put a proxy on the same computer, and add its name to `HostNames`. With Tailscale, `tailscale serve 8080` is enough, and `Listen` can stay as it is.
- **OneDrive, Dropbox…:** set the folder to "Always keep on this device" on the server's computer. A file that is only in the cloud
  can't be read, or only after a download.
- **Large files:** browsers without a save picker (phones, Firefox, Safari) hold a download in memory, up to 1 GiB. Chrome and Edge on a
  computer write files of at least 16 MiB, and ZIPs of folders, straight to the disk.
- **App files:** production builds pin them by hash. For signed releases, see the
  [Ed25519 deployment instructions](specs/10-web-app.md#optional-signed-releases). Signing is optional and does not remove the need to
  trust the computer that serves the app.

### Container

Each [release](#releases) publishes the image `ghcr.io/meziantou/sealdrive-server`, with its version and `latest` as tags. While the
package is private, run `docker login ghcr.io` first, with a token that has the scope `read:packages`.

To build it yourself instead, and load it into Docker as `meziantou/sealdrive-server`:

```bash
cd server/src/SealDrive.Server && dotnet publish -t:PublishContainer
```

It serves the vaults of the folder `/vaults` on port 8080, has no shell, and writes nothing. Mount your folder read-only, and run it as a
user who can read it:

```bash
docker run -d --name sealdrive --read-only --cap-drop ALL \
  --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:8080:8080 \
  -v "$HOME/OneDrive/Vaults:/vaults:ro" \
  -e SealDrive__HostNames__0=my-server.example.ts.net \
  ghcr.io/meziantou/sealdrive-server
```

The example publishes the port on this computer only, for `tailscale serve` or another proxy. Without one, replace `127.0.0.1` with the
address of this computer in the VPN. Docker opens published ports in the firewall of the computer: don't leave the address out.
On a Mac with Apple silicon, which emulates x64, add `--tmpfs /tmp`: the emulator writes there.

The image is for Linux x64.

## Command line

The CLI works on the folder of a vault:

```bash
./target/release/sealdrive --vault ~/OneDrive/MyVault create --name "My vault" --recovery-key
```

```bash
./target/release/sealdrive --vault ~/OneDrive/MyVault put ~/Documents/report.pdf /
```

### Working with files

To avoid repeating them, options can come from the environment: `SEALDRIVE_VAULT` and `SEALDRIVE_PASSWORD`. Without a password, the CLI asks for it.

| Command | Effect |
|---------|--------|
| `put <local>... <folder>` | Uploads files, or folders with their content, into a vault folder. |
| `write <path> [<local file>]` | Writes one file at an exact path, from a local file or the standard input. |
| `mkdir <path>` | Creates a folder and its parents. |
| `get <path> <local>` | Downloads a file or a folder. |
| `cat <path>` | Writes the content of a file to the standard output. |
| `ls [-l] [-R] [<path>]` | Lists a folder. `-l` adds the size and the last write, `-R` lists everything below. |
| `stat <path>...` | Size, last write, dates in the vault, ID, versions, device that wrote it, conflicts. |
| `mv`, `cp` | Moves or renames, copies. |
| `rm [--permanent] <path>...` | Moves items to the recycle bin, or deletes them for good. |
| `purge [-R] [--max-versions N] [--trash] <path>...` | Deletes the old versions of files for good, keeping the `N` newest, including the current one (default 1). `-R` (`--recursive`) processes every file of a folder and its subfolders. `--trash` also empties the recycle bin. |
| `search <text>`, `versions <path>`, `trash ls` | Finds items by name, lists versions and the recycle bin. `search` finds the names that contain the text or, with `*` or `?`, the whole names that match: `search '*.txt'`. |

`sealdrive --help` lists the other commands. `put` and `write` refuse to replace a file unless `--on-conflict` is
`new-version`, `keep-both` or `skip`. `put` counts skipped files separately from uploads. `put` refuses pipes, sockets and devices (they are skipped inside
folders), and does not save a file that changes while it is read. `get` restores the modification time of the version
you download, including an older version. `get` never replaces a local file: existing files are reported as errors (the
others are still downloaded) unless you pass `--overwrite` (`-f`).

With `write`, use `set -o pipefail` in scripts: a command that fails before the pipe looks like the end of the file.
A file larger than 64 MiB cannot be piped from a command that uses the same vault, because each would wait for the other.
Use `cp`, or `get` and then `write`.

### Working offline

`--offline-copy <folder>` (or `SEALDRIVE_OFFLINE_COPY`), used with `--vault`, keeps a full encrypted copy of
the vault on this computer. Commands use it, so they also work when the NAS can't be reached.

```bash
./target/release/sealdrive --vault /Volumes/nas/MyVault --offline-copy ~/VaultCopy offline sync
```

| Command | Effect |
|---------|--------|
| `offline sync` | Sends your changes, gets those of the other devices, and copies the content of every file. |
| `offline status` | Shows what is not copied yet, in both directions. |
| `offline remove [--discard-pending]` | Deletes the copy. Refuses if it has changes that the storage doesn't have, unless `--discard-pending`. |

The other commands also exchange changes with the storage before and after they run, but only `offline sync` copies the
content of files. Without the storage, they warn that changes are saved in the copy only. A file edited in both places gets a
version conflict, and both versions are kept. Maintenance, `verify` and the unlock methods need the storage.

The copy is not a backup: deletions reach it too. Someone who gets the copy can try passwords on it, as with the vault itself.

### Scripts

`--format json` prints one JSON document on stdout (`cat` always writes the raw content). Sizes are in bytes. Dates are in
Unix milliseconds: `mtime` is the last write of the file itself, and `modified_ms` its last change in the vault,
including a move. Warnings and errors are JSON objects on stderr, one per line: `{"warning": "..."}` or
`{"error": "...", "code": "not_found"}`. A failed save also reports `"outcome_unknown": true` when the change may still be
applied at the next sync: check before retrying.

```bash
./target/release/sealdrive --format json stat /report.pdf
```

| Exit code | `code` | Meaning |
|-----------|--------|---------|
| 0 | | Success. |
| 1 | `partial`, `vault_not_found`, `update_required`, `invalid_argument`, `integrity`... | Any other error. `partial`: some files of a `put` or `get` failed, or `maintenance` left something out because of a damaged object. `update_required`: a newer version of SealDrive has changed the vault, which is read-only until you update this program. `source_changed`: the file given to `write` changed while it was being read, so nothing was saved. |
| 2 | | Wrong usage. The message is always plain text. |
| 3 | | `verify` found problems. |
| 4 | `not_found` | No such path, version or recycle bin item. |
| 5 | `name_conflict` | Something with this name already exists. |
| 6 | `wrong_credentials` | Wrong password or recovery key. |
| 7 | `permission_denied` | The storage refused access. |
| 8 | `storage_unavailable` | The storage cannot be reached. |

The human output can change between versions; scripts should use JSON.

### Passwords and unlock methods

A new password needs 12 characters, and must not be one that programs try first. `--allow-weak-password` accepts any, for
scripts and tests. When the CLI shows a new recovery key on a terminal, it then asks for three of its words.

**Changing a password does not, on its own, lock out someone who knows the old one.** The storage provider, a
backup or a sync client may keep a copy of the old key file, and devices that remember the vault (Touch ID,
Windows Hello, the Finder) keep their saved keys. If the old password or a removed unlock method may be known
to someone else, also rotate the master key:

```bash
./target/release/sealdrive --vault ~/OneDrive/MyVault slots passwd --rotate --recovery-key
./target/release/sealdrive --vault ~/OneDrive/MyVault slots rm <slot-id> --rotate
```

`--rotate` (and `rotate-key`) replaces **every** unlock method by the new password, plus a new recovery key
with `--recovery-key` (printed once), and re-encrypts the vault. Add other passwords and passkeys again
afterwards, unlock again on your other devices and turn Touch ID or Windows Hello on again there.

## Checking and recovering a vault

```bash
./target/release/sealdrive --vault ~/OneDrive/MyVault verify --full
```

`verify` checks the structure and pack sizes. **It can pass even if bytes in a file have changed.**
Use `verify --full` to authenticate stored data and check every retained version, including files in
the recycle bin. A damaged pack and an unreadable file are different findings: another copy may still
be intact. `--format json` includes the affected object and version IDs. Both checks exit with status 3 for
`PROBLEMS` or `INCOMPLETE`. With an offline copy, `--full` also checks the copy, and repairs it from the storage.

- **Incomplete check:** let storage finish syncing, unlock with the latest credentials if prompted
  and repeat the check. If a save is pending, keep the source files and the device's local app data.
  Restore missing objects from backup and run `sync` on that device. The encrypted journal can retry
  publication but does not contain the file bytes.
- **Damaged data:** preserve the vault and restore missing objects from an independent, versioned backup.
  Uploading known-good files with deduplication enabled can also replace damaged matching chunks.
  Check again and try restoring from a fresh client. Keep backups even after a successful full check.
- **Lost `sealdrive.json`:** unlock the vault as usual, with its password, recovery key or a passkey. The file is written
  again by the apps and the CLI. The server doesn't show the vault meanwhile. The
  `keys` folder can't be made again: without it, restore it from a backup.
- **Newer version:** once a newer version of SealDrive has changed the vault in a way that this one doesn't know, this one only
  reads it, so that it never deletes what it can't understand. Update it to write again.
- **Unexpected rollback:** check your sync service and backups before accepting the older state.
  Detection depends on what this device has seen. A fresh device cannot establish freshness.
- **Exposed master key:** revoke storage access and move the files to a new vault with new credentials.
  Changing the password or rotating the key in place does not revoke old copies or storage access.

After an extended absence a writer refreshes its view before publishing. If a device detects a large
clock change or cannot establish how old the vault is (after a long absence, for example), it defers automatic deletion for
a grace period (default 14 days). If the date of the computer is right, don't wait: "The date is right…" in the apps, or
`sealdrive maintenance --confirm-date`. Check the clocks on all devices. If only **orphan cleanup** is deferred, let the
fallback checkpoint finish syncing and run `verify --full`. If maintenance reports **problems**, it did everything
else: run `verify --full` to find the damaged files. See [maintenance](specs/09-maintenance.md).

While files are added, the macOS app shows the progress, the speed, the time left and the queue below the files, with a
button to stop. If an import is stopped or interrupted (storage unreachable, lock), the app lists the files that are not in the vault. The
list stays until you choose **Forget List**, or quit. **Try Again** adds only those files, without duplicating the ones already saved.

macOS can list, but not open, files of some network shares (SMB): those whose name is stored on the server with separate accents (Unicode NFD).
SealDrive can't read them either, and says so in the list. Rename them on the server, then choose **Try Again**. On a Linux server,
`convmv -f utf8 -t utf8 --nfc -r FOLDER` shows what it would rename, and does it with `--notest`.

## Tests

CI runs them too, for each pull request and on the main branch ([Releases](#releases)).
Run them locally with:

```bash
cargo test --workspace --profile checks
```

Rust tests: published test vectors, a [reference vault](crates/sealdrive-core/tests/vaults/README.md) that the
code must open, single-client scenarios, multi-client scenarios (concurrent edits, cycles, purge vs edit,
concurrent checkpoints and maintenance, crash recovery, rollback detection, randomized convergence), and
CLI end-to-end tests with concurrent processes and crashes. A longer randomized run:

```bash
SD_FUZZ_SEEDS=400 cargo test --profile checks -p sealdrive-core --test multi_client fuzz_many -- --ignored
```

Server (API, configuration, storage):

```bash
cd server && dotnet test
```

Browser end-to-end tests start a real server serving `web/dist`, and change its vaults with the CLI meanwhile:

```bash
cd web && npx playwright install chromium && npx playwright test
```

macOS (Swift tests through the C ABI):

```bash
cd macos && ./build-core.sh --tests && swift test
```

Windows (.NET tests through the C ABI, and the File Explorer integration), on a Windows machine:

```powershell
cd windows; ./build-core.ps1 -Tests; dotnet test tests/SealDrive.Kit.Tests -p:CoreProfile=checks; dotnet test tests/SealDrive.Windows.Tests -p:CoreProfile=checks
```

The wrapper's tests (`tests/SealDrive.Kit.Tests`) also run on macOS and Linux after `./build-core.sh`.

These options build a core that accepts the fast, weak passwords of the tests, in `target/checks`. The builds of
`target/release` never do: run the scripts without them for the apps.

## Changing the storage

**Every change to the storage must be backward compatible**: new code must open, read, change and migrate all the vaults that
exist, and go on with what a device has kept locally. Read the [rules](docs/storage-format.md#compatibility) first. The tests
`vectors` and `reference` of `crates/sealdrive-core` check it: if one fails, fix the code, never the published values or the
[reference vaults](crates/sealdrive-core/tests/vaults/README.md).

## Releases

[ci.yml](.github/workflows/ci.yml) builds the apps and the server, and runs all the tests, for each pull request. On the main branch, it
then publishes a [GitHub release](https://github.com/meziantou/SealDrive/releases) and the [container image](#container). A
change of the documentation alone makes no release.

| File of the release | |
|---|---|
| `SealDrive-<version>-macos-arm64.zip` | The macOS app, for Apple silicon. Its signature is ad hoc ([limits](macos/README.md#hardened-build)): macOS blocks it until you allow it in **System Settings > Privacy & Security**. |
| `SealDrive-<version>-windows-x64.zip`, `…-arm64.zip` | The Windows app. It is not signed: SmartScreen warns the first time. |
| `sealdrive-server-<version>.zip` | The server with the web app. It needs the ASP.NET Core 11 runtime: `dotnet SealDrive.Server.dll`. |
| `SHA256SUMS` | The hashes of the other files. |

The version is the one of the last release with its last number increased. To release a new minor or major version, set it in the root
`Cargo.toml`. The other files that have a version get it during the build (`scripts/set-version.sh`).

## Code quality

`scripts/check.sh` runs the tests of the server, of the web app in a browser, of the .NET wrapper and, on a Mac, of the macOS app, and every Rust check: formatting (`rustfmt.toml`), clippy with warnings as errors (for every
feature set, for WebAssembly, and for the fuzz targets), rustdoc, unused dependencies
([cargo-shear](https://github.com/Boshen/cargo-shear)), the dependency policy in `deny.toml` (security advisories, licences compatible with MIT, crates.io only) and the
tests. Slower checks are opt-in:

- `--fuzz SECONDS` runs each fuzz target; see [fuzz/README.md](fuzz/README.md).
- `--miri` runs the C ABI tests (`crates/sealdrive-ffi/tests/abi.rs`, which call the library the way the macOS
  app does) under [Miri](https://github.com/rust-lang/miri), which reports undefined behaviour in the `unsafe`
  code: dangling or double-freed pointers, out-of-bounds reads, leaks, data races. It takes several minutes. The
  tests are interpreted as Linux (Miri emulates `epoll`, not `kqueue`) and without the `native-zstd` feature (Miri
  cannot run C code).
- `--sanitizers` runs the Swift tests with AddressSanitizer (memory errors on both sides of the C ABI, since it
  also watches the Rust library's allocations) and ThreadSanitizer (data races in the Swift code).
- `--proptest CASES` reruns the property tests with more cases (they run with a small default in the normal
  test pass): `crates/sealdrive-core/tests/prop_chunker.rs` (chunk bounds, streaming and append stability)
  and `prop_sync.rs` (one device against a model of the tree, several devices converging through a simulated
  sync service, no acknowledged write lost, maintenance never changing what users see). proptest shrinks a
  failure to a short sequence and saves it in `<test>.proptest-regressions` next to the test, to commit: it is
  replayed first on every run. Set `SD_TRACE=1` to print each event of a multi-device case.
- `--all` runs all of them.

```bash
scripts/check.sh --all
```

### Lint policy

The lints for the main workspace are set in `[workspace.lints]` of the root `Cargo.toml`:

- Clippy rejects `unwrap()` and `unwrap_err()` even in tests; the separate fuzz workspace enforces the same rule.
- clippy's `pedantic`, `nursery` and `cargo` groups, and restriction lints chosen for security-sensitive code: no
  `expect`, `panic!` or `unreachable!`; no unchecked indexing, slicing or arithmetic; no `as` cast that
  truncates or loses the sign; no leftover `dbg!` or `println!`; one operation per `unsafe` block, with a
  `// SAFETY:` comment. The few lints left off are listed there with the reason.
- rustc lints beyond the defaults (Rust 2018 idioms, needlessly public items, trivial casts…). `unsafe` is
  forbidden (`#![forbid(unsafe_code)]`) in every crate except the C ABI.
- Release builds keep the integer overflow checks (`overflow-checks = true`): an overflow the lints missed stops
  the operation instead of silently wrapping around.

Code that handles untrusted data (objects read from the storage, changes from other devices, arguments of the C ABI and of the WebAssembly API) returns an error instead of panicking. Where a lint is
wrong, or an invariant is local and obvious, the exception is written `#[expect(lint, reason = "…")]` on the
smallest item: `#[allow]` is rejected, and an `expect` that no longer matches anything is itself a warning, so an
exception can't outlive its reason. Tests may use `expect()` with a diagnostic, panic and index (`clippy.toml`).

## License

MIT.
