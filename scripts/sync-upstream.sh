#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Copies testssl.sh, its CREDITS.md and the data files testssl.go embeds from one testssl.sh commit into
# upstream/, records that commit in upstream/COMMIT and regenerates the cipher lists taken from the script.
#
#   scripts/sync-upstream.sh 3.3dev      update to the head of a branch, or to a full commit hash
#   scripts/sync-upstream.sh             copy the commit in upstream/COMMIT again; CI runs this and fails on
#                                        any difference, so upstream/ is always testssl.sh's files unchanged
#
# Only the files already in upstream/etc are copied: add a new one by hand first.
set -euo pipefail
cd "$(dirname "$0")/.."

repo=${TESTSSL_REPO:-https://github.com/testssl/testssl.sh}
ref=${1:-$(cut -d' ' -f1 upstream/COMMIT)}

tmp=$(mktemp -d)
trap '[ -d "$tmp" ] && rm -rf -- "$tmp"' EXIT
git -C "$tmp" init -q
git -C "$tmp" fetch -q --depth 1 "$repo" "$ref"
git -C "$tmp" checkout -q FETCH_HEAD

cp "$tmp/testssl.sh" "$tmp/CREDITS.md" upstream/
for f in upstream/etc/*; do
	cp "$tmp/etc/${f##*/}" "$f"
done
git -C "$tmp" log -1 --format='%H %cs %s' >upstream/COMMIT
go generate ./...
