#!/bin/sh
# Builds the Rust core as a static library for the Swift package.
#
#   macos/build-core.sh           for the app
#   macos/build-core.sh --tests   for `swift test`: accepts the fast, weak passwords of the tests. Never for the app.
set -eu
cd "$(dirname "$0")/.."
# Same minimum macOS version as Package.swift.
export MACOSX_DEPLOYMENT_TARGET=15.0
case "${1:-}" in
  "") profile=release; features= ;;
  --tests) profile=checks; features=insecure-tests ;;
  *) echo "unknown option: $1" >&2; exit 2 ;;
esac
cargo build --profile "$profile" -p sealdrive-ffi --features "$features"
# Alone in its folder: the linker prefers a .dylib, which the app would then load from Cargo's folder.
mkdir -p target/macos
cp "target/$profile/libsealdrive_ffi.a" target/macos/libsealdrive_ffi.a
cp crates/sealdrive-ffi/include/sealdrive.h macos/Sources/CSealDrive/include/sealdrive.h
