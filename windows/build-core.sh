#!/bin/sh
# Builds the Rust core for this machine, to run SealDrive.Kit's tests on macOS or Linux:
#
#   ./build-core.sh && dotnet test tests/SealDrive.Kit.Tests -p:CoreProfile=checks
#
# This core accepts the fast, weak passwords of the tests: never for the app, which build-core.ps1 is for.
set -eu
cd "$(dirname "$0")/.."
cargo build --profile checks -p sealdrive-ffi --features insecure-tests
