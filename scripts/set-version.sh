#!/usr/bin/env bash
# Sets the version of what is built next, for a release: scripts/set-version.sh 1.2.3
# CI runs it in its own copy: there is nothing to commit.
set -euo pipefail
cd "$(dirname "$0")/.."

version="${1:?usage: scripts/set-version.sh VERSION}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "not a version: $version" >&2; exit 2; }

set_version() { # FILE PATTERN REPLACEMENT
  sed "s|$2|$3|" "$1" > "$1.new"
  cat "$1.new" > "$1"
  rm "$1.new"
  grep -qF "$3" "$1" || { echo "no version in $1" >&2; exit 1; }
}
# Of the workspace: the only one at the start of a line. Cargo updates Cargo.lock at the next build.
set_version Cargo.toml '^version = "[0-9.]*"' "version = \"$version\""
set_version server/src/SealDrive.Server/SealDrive.Server.csproj '<Version>[0-9.]*</Version>' "<Version>$version</Version>"
set_version windows/Directory.Build.props '<Version>[0-9.]*</Version>' "<Version>$version</Version>"
