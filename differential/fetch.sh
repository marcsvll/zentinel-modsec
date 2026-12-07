#!/usr/bin/env bash
# Fetches the C libinjection this directory compares against: release 4.0.3, the one the
# libinjectionrs port follows (it was translated from 85e252a and ported forward), by
# commit, with the tarball's sha256 checked. The checkout lands in differential/libinjection-c/,
# which git ignores: no C source is committed here.
set -euo pipefail
cd "$(dirname "$0")"
COMMIT=40946c5c6a0800a6d6c77d829635e66a6353a934
SHA256=e477b72d1e223ebeeffc2889cbf7b81072ad5ed9c4892309ad2a688010c55d94
DEST=libinjection-c
if [ -f "$DEST/.commit" ] && [ "$(cat "$DEST/.commit")" = "$COMMIT" ]; then
  echo "differential: libinjection $COMMIT already in differential/$DEST"; exit 0
fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl -fsSL "https://github.com/libinjection/libinjection/archive/$COMMIT.tar.gz" -o "$tmp/c.tgz"
echo "$SHA256  $tmp/c.tgz" | sha256sum -c - >/dev/null
rm -rf "$DEST"; mkdir "$DEST"
tar -xzf "$tmp/c.tgz" -C "$DEST" --strip-components=1
echo "$COMMIT" > "$DEST/.commit"
echo "differential: libinjection $COMMIT fetched into differential/$DEST"
