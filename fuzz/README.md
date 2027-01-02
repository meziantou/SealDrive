# Fuzz targets

[cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz.html) (libFuzzer) targets for the code that handles
input SealDrive does not control. They need a nightly toolchain:

```bash
rustup toolchain install nightly --profile minimal
```

```bash
cargo install --locked cargo-fuzz
```

Run one target (from this folder) until stopped, or for a fixed time:

```bash
cargo +nightly fuzz run merge -- -max_total_time=300
```

`scripts/check.sh` always compiles and lints the targets; with `--fuzz 30` it also runs each one for 30 seconds.
A failing input is saved in `artifacts/<target>/`; replay it with `cargo +nightly fuzz run <target> artifacts/<target>/<file>`, then add a regular test for it once
fixed. `corpus/` keeps the inputs found so far, so later runs start from there (both folders are git-ignored).

| Target | What it checks |
|---|---|
| `object_parsing` | Everything read from storage before authentication (object headers, packs, logs, checkpoints, the vault marker, public labels, key slots, recovery phrases): never a panic, random bytes never authenticate, and no accepted Argon2id parameters cost more than the limit. |
| `decoders` | Decoders that run after authentication (blobs, log segments, checkpoints, index pages, pack directories, chunk lists, index records), whose input comes from a device that may be buggy or compromised. |
| `merge` | Operations from several devices: the state and the view never panic, and the view is the same whatever order the operations arrive in. |
| `chunker` | Content-defined chunking: chunks rebuild the input, respect the size bounds, and do not depend on how the input is split into writes. |
| `pack_roundtrip` | Packs read back what was written, and changing any single byte is detected. |

The server is not in this list: the .NET test `AcceptedInputsAreAlwaysSafe` gives it random object names and ranges.
