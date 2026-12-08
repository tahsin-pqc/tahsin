#!/bin/sh
# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
# Rebuild the CLI artifacts that carried the v1.29.31 loopback private key, and prove the rebuilds do not
# carry it. Prepared artifacts only: this script never uploads, never tags, never publishes, and refuses
# to stamp a rebuild with a version string a released artifact already uses. Two different files must
# never answer `pqcheck version` with the same version.
#
#   sh scripts/rebuild-cli-artifacts.sh <version> [outdir]
#
# What it builds on this machine: the single-file CLI, the .deb, and the executable for the host platform
# (Node single-executable application, the same recipe .github/workflows/cli-build.yml uses). The other
# platforms need their own runners: a Windows .exe and a macOS arm64 binary cannot be produced here, and
# the script says so instead of pretending.
set -eu
V="${1:-}"
OUT="${2:-dist/closure}"
if [ -z "$V" ]; then
  echo "usage: sh scripts/rebuild-cli-artifacts.sh <version> [outdir]" >&2
  echo "  <version> must differ from the released version in cli/VERSION: a rebuild is not that release." >&2
  exit 2
fi
RELEASED="$(cat cli/VERSION)"
if [ "$V" = "$RELEASED" ]; then
  echo "refusing to stamp a rebuild with the released version $RELEASED." >&2
  echo "pass a version that says what this is, e.g. $RELEASED+keyless.1" >&2
  exit 2
fi
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) HOST=linux-x64 ;;
  Darwin-arm64) HOST=macos-arm64 ;;
  *) HOST="" ;;
esac

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
mkdir -p "$OUT"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Build in a copy: the checkout keeps its own version string, and nothing here writes into it.
mkdir -p "$TMP/tree"
( cd "$ROOT" && tar -cf - --exclude=.git --exclude=dist --exclude=verify-bundle.json . ) | ( cd "$TMP/tree" && tar -xf - )
printf '%s\n' "$V" > "$TMP/tree/cli/VERSION"

echo "== single-file CLI"
( cd "$TMP/tree" && node cli/build.js )
cp "$TMP/tree/dist/pqcheck.js" "$OUT/pqcheck.js"
chmod 0755 "$OUT/pqcheck.js"
"$OUT/pqcheck.js" version

echo "== debian package"
( cd "$TMP/tree" && sh packaging/build-deb.sh )
cp "$TMP/tree/dist/pqcheck_${V}_all.deb" "$OUT/"

echo "== executable for this platform (${HOST:-unsupported here})"
if [ -n "$HOST" ]; then
  ( cd "$TMP/tree" && printf '{"main":"dist/pqcheck.js","output":"dist/sea-prep.blob","disableExperimentalSEAWarning":true}\n' > dist/sea.json \
    && node --experimental-sea-config dist/sea.json )
  cp "$(node -p 'process.execPath')" "$OUT/pqcheck-$HOST"
  if npx --yes postject@1.0.0-alpha.6 "$OUT/pqcheck-$HOST" NODE_SEA_BLOB "$TMP/tree/dist/sea-prep.blob" \
      --sentinel-fuse NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2; then
    chmod +x "$OUT/pqcheck-$HOST"
    "$OUT/pqcheck-$HOST" version || echo "BLOCKED: the executable built but did not run here"
  else
    echo "BLOCKED: postject could not be fetched (no network, or npm is unavailable). The executable was not produced."
    rm -f "$OUT/pqcheck-$HOST"
  fi
else
  echo "BLOCKED: no executable recipe for $(uname -s)-$(uname -m) here."
fi
echo "BLOCKED: pqcheck-win-x64.exe and pqcheck-macos-arm64 need their own runners (see cli-build.yml, 'executables' job)."

echo "== does any rebuild carry the key?"
FAIL=0
for f in "$OUT"/pqcheck.js "$OUT"/pqcheck-*; do
  [ -f "$f" ] || continue
  case "$f" in *.deb) continue ;; esac
  if node scripts/scan-secrets.js "$f" > "$TMP/scan.txt" 2>&1; then
    echo "clean: $(basename "$f") ($(wc -c < "$f") bytes)"
  else
    echo "DIRTY: $(basename "$f")"; cat "$TMP/scan.txt"; FAIL=1
  fi
done
# A .deb is compressed: the payload has to be unpacked before it can be read.
for d in "$OUT"/*.deb; do
  [ -f "$d" ] || continue
  rm -rf "$TMP/deb"; dpkg-deb -x "$d" "$TMP/deb"
  if node scripts/scan-secrets.js "$TMP/deb" > "$TMP/scan.txt" 2>&1; then
    echo "clean: $(basename "$d") ($(wc -c < "$d") bytes, payload unpacked)"
  else
    echo "DIRTY: $(basename "$d")"; cat "$TMP/scan.txt"; FAIL=1
  fi
done

echo "== manifest"
( cd "$OUT" && sha256sum * > SHA256SUMS-cli.txt && cat SHA256SUMS-cli.txt )
cat > "$OUT"/REBUILD.txt <<EOF
Prepared rebuild, $(date -u +%Y-%m-%dT%H:%M:%SZ)

version: $V (released version is $RELEASED; this is not it)
built from: the tree this script is in
not published: nothing here has been uploaded, tagged or released
checked: scripts/scan-secrets.js reports no private key in any artifact above
EOF
[ "$FAIL" -eq 0 ] || { echo "one or more rebuilds carry key material: do not ship them" >&2; exit 1; }
echo "done: $OUT"
