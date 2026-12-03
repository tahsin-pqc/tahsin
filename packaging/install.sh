#!/bin/sh
# Installs the pqcheck command-line tool. Needs Node.js 18 or newer. Does not need root: without root it installs under ~/.local.
#   curl -fsSL https://github.com/tahsin-pqc/tahsin/releases/latest/download/install.sh | sh
# Options (environment): PQCHECK_VERSION=1.24.2  PREFIX=/usr/local  PQCHECK_FILE=/path/to/pqcheck.js (offline install from a file you already hold)
set -eu
REPO="tahsin-pqc/tahsin"
say() { printf '%s\n' "$*"; }
die() { printf 'install: %s\n' "$*" >&2; exit 1; }
command -v node >/dev/null 2>&1 || die "Node.js 18+ is required and was not found. Kali: apt install nodejs. Termux: pkg install nodejs. macOS: brew install node."
NV="$(node -p 'process.versions.node.split(".")[0]')"; [ "$NV" -ge 18 ] || die "Node.js 18 or newer is required, found $(node -v)"
if [ -n "${PREFIX:-}" ]; then P="$PREFIX"; elif [ "$(id -u)" = 0 ]; then P=/usr/local; else P="$HOME/.local"; fi
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
if [ -n "${PQCHECK_FILE:-}" ]; then cp "$PQCHECK_FILE" "$TMP/pqcheck.js"
else
  command -v curl >/dev/null 2>&1 || die "curl is required to download (or set PQCHECK_FILE to a pqcheck.js you already have)"
  V="${PQCHECK_VERSION:-}"; if [ -n "$V" ]; then BASE="https://github.com/$REPO/releases/download/v$V"; else BASE="https://github.com/$REPO/releases/latest/download"; fi
  curl -fsSL "$BASE/pqcheck.js" -o "$TMP/pqcheck.js" || die "download failed from $BASE"
  curl -fsSL "$BASE/SHA256SUMS-cli.txt" -o "$TMP/SUMS" || die "could not download SHA256SUMS-cli.txt"
  WANT="$(grep ' pqcheck.js$' "$TMP/SUMS" | cut -d' ' -f1)"; [ -n "$WANT" ] || die "pqcheck.js is not listed in SHA256SUMS-cli.txt"
  if command -v sha256sum >/dev/null 2>&1; then GOT="$(sha256sum "$TMP/pqcheck.js" | cut -d' ' -f1)"; else GOT="$(shasum -a 256 "$TMP/pqcheck.js" | cut -d' ' -f1)"; fi
  [ "$WANT" = "$GOT" ] || die "checksum mismatch: expected $WANT, got $GOT. Nothing was installed."
  say "checksum ok: $GOT"
fi
mkdir -p "$P/lib/pqcheck" "$P/bin"
install -m 0755 "$TMP/pqcheck.js" "$P/lib/pqcheck/pqcheck.js"
# Termux has no /usr/bin/env, so the "#!/usr/bin/env node" line in pqcheck.js cannot run there. Use a tiny wrapper that calls node directly.
case "$P" in *com.termux*) WRAP=1;; *) WRAP=0;; esac; [ -x /usr/bin/env ] || WRAP=1
rm -f "$P/bin/pqcheck"
CMDS="scan host web look osint import export verify scope selftest doctor keygen dash chain diff config report repo update-check serve"
for c in $CMDS; do rm -f "$P/bin/pqcheck-$c"; done
if [ "$WRAP" = 1 ]; then printf '#!/bin/sh\nexec node "%s/lib/pqcheck/pqcheck.js" "$@"\n' "$P" > "$P/bin/pqcheck"; chmod 0755 "$P/bin/pqcheck"; say "no /usr/bin/env here (Termux): installed a wrapper that calls node directly"
else ln -s "$P/lib/pqcheck/pqcheck.js" "$P/bin/pqcheck"; fi
# one entry point per command (pqcheck-scan ...): the name picks the command, so each also runs as plain "pqcheck scan"
for c in $CMDS; do
  if [ "$WRAP" = 1 ]; then printf '#!/bin/sh\nexec node "%s/lib/pqcheck/pqcheck.js" %s "$@"\n' "$P" "$c" > "$P/bin/pqcheck-$c"; chmod 0755 "$P/bin/pqcheck-$c"; else ln -s "$P/lib/pqcheck/pqcheck.js" "$P/bin/pqcheck-$c"; fi
done
"$P/bin/pqcheck" version || die "installed file did not run"
case ":$PATH:" in *":$P/bin:"*) ;; *) say "note: add $P/bin to your PATH";; esac
say "installed to $P/bin/pqcheck. Try: pqcheck doctor"
