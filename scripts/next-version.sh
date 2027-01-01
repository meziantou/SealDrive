#!/usr/bin/env bash
# Prints the version of the next release. Reads the tags of the existing releases on the standard input, one per line:
#
#   gh release list --limit 1000 --json tagName --jq '.[].tagName' | scripts/next-version.sh
#
# It is the highest release with its last number increased, or the version of Cargo.toml when that one is higher: change it there
# to release a new minor or major version.
set -euo pipefail
cd "$(dirname "$0")/.."

declared="$(sed -n 's/^version = "\([0-9]*\.[0-9]*\.[0-9]*\)"$/\1/p' Cargo.toml | head -n 1)"
[[ -n "$declared" ]] || { echo "no version in Cargo.toml" >&2; exit 1; }

highest="$(sed -n 's/^v\([0-9]*\.[0-9]*\.[0-9]*\)$/\1/p' | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)"
next="$declared"
if [[ -n "$highest" ]]; then
  next="$(printf '%s\n%s\n' "$declared" "${highest%.*}.$(( ${highest##*.} + 1 ))" | sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1)"
fi
echo "$next"
