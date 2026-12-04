#!/usr/bin/env bash
# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
#
# Builds the pinned OpenSSL that the compatibility lab runs against. The tarball
# hash is checked, so the same source is used everywhere. Takes a few minutes on
# one core; a distribution or vendor build of OpenSSL 3.5+ works too, and the lab
# records whichever binary you point it at.
#
#   ./lab/compatibility/bootstrap-openssl.sh [prefix]
#   TAHSIN_OPENSSL=$PWD/.openssl-3.5.9/bin/openssl node lab/compatibility/run.js
set -euo pipefail

VERSION=3.5.9
SHA256=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
PREFIX=${1:-$PWD/.openssl-$VERSION}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

curl -fsSL -o "$WORK/openssl.tar.gz" \
  "https://github.com/openssl/openssl/releases/download/openssl-$VERSION/openssl-$VERSION.tar.gz"
echo "$SHA256  $WORK/openssl.tar.gz" | sha256sum -c -

tar -xzf "$WORK/openssl.tar.gz" -C "$WORK"
cd "$WORK/openssl-$VERSION"
./Configure --prefix="$PREFIX" --openssldir="$PREFIX/ssl" no-docs no-tests no-shared
make -j"$(nproc 2>/dev/null || echo 2)"
make install_sw

echo "built: $PREFIX/bin/openssl"
"$PREFIX/bin/openssl" version
