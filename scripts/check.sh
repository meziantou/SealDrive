#!/usr/bin/env bash
# Quality gate, also run by CI (.github/workflows/check.yml): formatting, lints, dependency policy and tests, plus slower opt-in checks.
# Exits non-zero on the first failure.
#
#   scripts/check.sh                 formatting, clippy (fuzz targets included), rustdoc, unused dependencies, cargo-deny, Rust tests,
#                                    server, web app in a browser, .NET wrapper, and on macOS the Swift package
#   scripts/check.sh --fuzz 30       also run every fuzz target for 30 seconds
#   scripts/check.sh --proptest 2000 also rerun the property tests with 2000 cases each
#   scripts/check.sh --miri          also run the C ABI tests under Miri (undefined behaviour; several minutes)
#   scripts/check.sh --sanitizers    also run the Swift tests with AddressSanitizer and ThreadSanitizer (macOS)
#   scripts/check.sh --all           everything above (fuzzing 30 s per target, 2000 property-test cases)
#
# Nothing here leaves a build with the features of the tests in target/release: they are in target/checks.
#
# Setup: the .NET 10 and 11 SDKs; Node.js, then in web/: npm ci && npx playwright install chromium; cargo install wasm-bindgen-cli; rustup component add rustfmt clippy; rustup target add wasm32-unknown-unknown;
#        cargo install --locked cargo-deny cargo-fuzz cargo-shear; rustup toolchain install nightly --profile minimal;
#        rustup +nightly component add miri rust-src; rustup +nightly target add aarch64-unknown-linux-gnu
set -euo pipefail
cd "$(dirname "$0")/.."

fuzz_seconds=0
proptest_cases=0
miri=0
sanitizers=0
while (( $# > 0 )); do
  case "$1" in
    --fuzz) fuzz_seconds="${2:?usage: scripts/check.sh --fuzz SECONDS}"; shift 2 ;;
    --proptest) proptest_cases="${2:?usage: scripts/check.sh --proptest CASES}"; shift 2 ;;
    --miri) miri=1; shift ;;
    --sanitizers) sanitizers=1; shift ;;
    --all) fuzz_seconds=30; proptest_cases=2000; miri=1; sanitizers=1; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

step() { printf '\n==> %s\n' "$*"; }

step "Formatting (rustfmt)"
cargo fmt --all --check
(cd fuzz && cargo fmt --check)

# Each feature set compiles different code: lint them all. The lint policy is in the root Cargo.toml.
step "Lints (clippy: every feature set, native and WebAssembly)"
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p sealdrive-core -p sealdrive-ffi --no-default-features --all-targets -- -D warnings
cargo clippy -p sealdrive-core -p sealdrive-wasm --target wasm32-unknown-unknown -- -D warnings

# The fuzz targets are their own workspace: nothing above compiles them.
step "Fuzz targets (clippy)"
(cd fuzz && cargo clippy --bins -- -D warnings)

step "Documentation (rustdoc: broken links and markup)"
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items

step "Unused dependencies (cargo-shear)"
cargo shear

step "Dependencies (cargo-deny: advisories, licences, bans, sources)"
cargo deny check

# Warnings are errors.
step "Server (.NET: analyzers and tests)"
(cd server && dotnet test --configuration Release)

step "Tests"
cargo test --workspace --profile checks

# Also builds the programs as they are released.
step "Web app (build, and tests in a browser)"
(cd web && npm run build && npm run test:e2e)

step "No feature of the tests in what is released"
cargo build --release -p sealdrive-cli -p sealdrive-ffi
if grep -l SEALDRIVE_INSECURE_TEST_KDF target/release/sealdrive target/release/libsealdrive_ffi.a; then
  echo "these builds accept weak passwords" >&2
  exit 1
fi

step ".NET wrapper of the Windows app"
windows/build-core.sh
(cd windows && dotnet test tests/SealDrive.Kit.Tests -p:CoreProfile=checks)
# Most of these tests need Windows, like the app itself: they are only compiled. The others run here.
(cd windows/tests/SealDrive.Windows.Tests && dotnet build --output bin/check -p:CoreProfile=checks &&
  dotnet exec bin/check/SealDrive.Windows.Tests.dll $(printf -- '-class SealDrive.Windows.Tests.%s ' ListUpdateTests LogTextTests ScanScheduleTests VaultRegistryTests))

if [[ "$(uname)" == Darwin ]]; then
  step "macOS app (build and tests)"
  macos/build-core.sh --tests
  (cd macos && swift test)
fi

if (( fuzz_seconds > 0 )); then
  step "Fuzzing (${fuzz_seconds}s per target)"
  for target in $(cd fuzz && cargo +nightly fuzz list); do
    echo "--- $target"
    (cd fuzz && cargo +nightly fuzz run "$target" -- -max_total_time="$fuzz_seconds" -rss_limit_mb=2048 -max_len=65536)
  done
fi

if (( proptest_cases > 0 )); then
  step "Property tests (${proptest_cases} cases each)"
  PROPTEST_CASES="$proptest_cases" cargo test --profile checks -p sealdrive-core --test prop_chunker --test prop_sync
fi

if (( miri )); then
  # Miri emulates Linux system calls best (epoll for the async runtime), so the tests are interpreted as Linux.
  # Without the default features: zstd is C code, which Miri cannot run.
  step "Miri: C ABI tests checked for undefined behaviour"
  MIRIFLAGS="-Zmiri-disable-isolation" cargo +nightly miri test --target aarch64-unknown-linux-gnu \
    -p sealdrive-ffi --no-default-features --test abi
fi

if (( sanitizers )); then
  step "Swift tests with AddressSanitizer and ThreadSanitizer"
  macos/build-core.sh --tests
  (cd macos && swift test --sanitize=address && swift test --sanitize=thread)
fi

step "All checks passed"
