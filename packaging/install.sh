#!/bin/sh
# Installs the pqcheck command-line tool. Needs Node.js 18 or newer. Does not need root: without root it installs under ~/.local.
#   curl -fsSL https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.54/install.sh | sh
# Options (environment): PQCHECK_VERSION=1.29.54  PREFIX=/usr/local  PQCHECK_FILE=/path/to/pqcheck.js (offline install from a file you already hold)
# Remove it again: sh install.sh --uninstall   (through curl: curl -fsSL .../install.sh | sh -s -- --uninstall)
# It removes only files this script wrote, and leaves any other file where it is, naming it in the output.
# The one thing it never leaves behind, on install or on uninstall, is a file that carries the loopback private key
# removed in GHSA-5qfq-96qp-h265: an old build, or the backup an earlier upgrade made, is deleted and named.
set -eu
REPO="tahsin-pqc/tahsin"
say() { printf '%s\n' "$*"; }
die() { printf 'install: %s\n' "$*" >&2; exit 1; }
if [ -n "${PREFIX:-}" ]; then P="$PREFIX"; elif [ "$(id -u)" = 0 ]; then P=/usr/local; else P="$HOME/.local"; fi
JS="$P/lib/pqcheck/pqcheck.js"
REC="$P/lib/pqcheck/pqcheck.installed.sha256"
CMDS="scan host web look osint import export verify scope selftest doctor keygen dash chain diff config report repo update-check serve"
hash_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
# The loopback private key that shipped in the CLI artifacts from v1.21.1 through v1.29.31 (GHSA-5qfq-96qp-h265) is
# identified by a 32-character slice of its body, the same slice the published advisory gives. A file that carries it
# is an affected build, and this installer never leaves one behind: not as the installed file, and not as a backup an
# earlier upgrade made. Reading the file is enough; nothing here runs it.
KEY_SLICE='BKUwggShAgEAAoIBAQCUX1CQe7AbdGRB'
carries_key() { grep -q -F -- "$KEY_SLICE" "$1" 2>/dev/null; }
# A file is ours when it is a symlink to the installed pqcheck.js, or a wrapper whose second line is exactly the exec
# line this script writes. A comment that happens to mention the path is not enough.
ours() { # $1 file, $2 command name (empty for the plain pqcheck entry point)
  [ -e "$1" ] || [ -L "$1" ] || return 1
  if [ -L "$1" ]; then [ "$(readlink "$1")" = "$JS" ] || return 1; return 0; fi
  [ "$(sed -n '1p' "$1" 2>/dev/null)" = '#!/bin/sh' ] || return 1
  [ "$(sed -n '2p' "$1" 2>/dev/null)" = "exec node \"$JS\"${2:+ $2} \"\$@\"" ] || return 1
  return 0
}
remove_install() {
  n=0; kept=""; risky=""
  for c in "" $CMDS; do
    f="$P/bin/pqcheck${c:+-$c}"
    if ours "$f" "$c"; then rm -f "$f"; n=$((n+1)); elif [ -e "$f" ] || [ -L "$f" ]; then kept="$kept $f"; fi
  done
  if [ -f "$JS" ]; then
    if [ -f "$REC" ] && [ "$(hash_of "$JS")" = "$(cat "$REC")" ]; then rm -f "$JS"; n=$((n+1))
    elif carries_key "$JS"; then rm -f "$JS"; n=$((n+1)); risky="$risky $JS"
    else kept="$kept $JS"; fi
  fi
  # The record goes only when it holds a hash this installer could have written. A file with anything else in it at
  # that path is somebody else's, and it stays where it is, named in the output like any other kept file.
  if [ -f "$REC" ]; then
    rec="$(cat "$REC" 2>/dev/null || true)"
    case "$rec" in
      *[!0-9a-f]*) kept="$kept $REC" ;;
      *) if [ "${#rec}" -eq 64 ]; then rm -f "$REC"; else kept="$kept $REC"; fi ;;
    esac
  fi
  # Everything else under lib/pqcheck: a backup an earlier upgrade left, or a file this installer did not write. The
  # header promises that a file left behind is named. A file that carries the loopback key is removed and named,
  # because an uninstall that ends with a private key still on disk has not finished the job.
  if [ -d "$P/lib/pqcheck" ]; then
    for f in "$P/lib/pqcheck"/* "$P/lib/pqcheck"/.[!.]*; do
      [ -e "$f" ] || [ -L "$f" ] || continue
      if carries_key "$f"; then rm -f "$f"; n=$((n+1)); risky="$risky $f"; else kept="$kept $f"; fi
    done
  fi
  rmdir "$P/lib/pqcheck" 2>/dev/null || true
  say "uninstall: removed $n file(s) from $P."
  if [ -n "$kept" ]; then say "uninstall: left these in place:$kept"; else say "uninstall: nothing else was touched."; fi
  if [ -n "$risky" ]; then say "uninstall: removed these because they carry the loopback private key named in GHSA-5qfq-96qp-h265:$risky"; fi
}
# Decommissioning is exactly when Node may be gone, so --uninstall runs before the Node check.
if [ "${1:-}" = "--uninstall" ]; then remove_install; exit 0; fi
command -v node >/dev/null 2>&1 || die "Node.js 18+ is required and was not found. Kali: apt install nodejs. Termux: pkg install nodejs. macOS: brew install node."
NV="$(node -p 'process.versions.node.split(".")[0]')"; [ "$NV" -ge 18 ] || die "Node.js 18 or newer is required, found $(node -v)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
if [ -n "${PQCHECK_FILE:-}" ]; then cp "$PQCHECK_FILE" "$TMP/pqcheck.js"
else
  command -v curl >/dev/null 2>&1 || die "curl is required to download (or set PQCHECK_FILE to a pqcheck.js you already have)"
  # The version is baked in, never "latest": between the signing push and the release publish, latest still names the
  # previous release, and a reader following the site's one-liner would install that build with a passing checksum.
  V="${PQCHECK_VERSION:-1.29.54}"; BASE="https://github.com/$REPO/releases/download/v$V"
  curl -fsSL "$BASE/pqcheck.js" -o "$TMP/pqcheck.js" || die "download failed from $BASE"
  curl -fsSL "$BASE/SHA256SUMS-cli.txt" -o "$TMP/SUMS" || die "could not download SHA256SUMS-cli.txt"
  WANT="$(grep ' pqcheck.js$' "$TMP/SUMS" | cut -d' ' -f1)"; [ -n "$WANT" ] || die "pqcheck.js is not listed in SHA256SUMS-cli.txt"
  GOT="$(hash_of "$TMP/pqcheck.js")"
  [ "$WANT" = "$GOT" ] || die "checksum mismatch: expected $WANT, got $GOT. Nothing was installed."
  say "checksum ok: $GOT"
fi
# A file that was already there and that this installer did not write is moved aside, never overwritten.
keep_foreign() { # $1 path, $2 command name, $3 = js for the installed script itself
  [ -e "$1" ] || [ -L "$1" ] || return 0
  if [ "${3:-}" = js ]; then
    if [ -f "$REC" ] && [ "$(hash_of "$1")" = "$(cat "$REC")" ]; then return 0; fi
    # Not the build this record describes. If it carries the loopback key it is the artifact the advisory tells
    # people to remove, so it is removed here and named; keeping it as a .bak would leave a private key on disk
    # and call it a successful upgrade.
    if carries_key "$1"; then
      rm -f "$1" && say "removed the previous build at $1: it carries the loopback private key named in GHSA-5qfq-96qp-h265, so it is not kept"
      return 0
    fi
  else
    ours "$1" "$2" && return 0
  fi
  B="$1.bak-$(date +%Y%m%d%H%M%S)"
  mv -f "$1" "$B" && say "kept the file that was already there as $B"
}
mkdir -p "$P/lib/pqcheck" "$P/bin"
# An upgrade made before this version left the previous build as pqcheck.js.bak-<timestamp>. When that file carries
# the loopback key it is exactly the artifact the advisory tells people to get rid of, so this run removes it and
# says which file it removed. Upgrading was the documented remedy; it must not leave the key behind.
for f in "$P/lib/pqcheck"/pqcheck.js.bak-*; do
  [ -e "$f" ] || continue
  carries_key "$f" || continue
  rm -f "$f" && say "removed $f: it carries the loopback private key named in GHSA-5qfq-96qp-h265"
done
keep_foreign "$JS" '' js
for c in "" $CMDS; do keep_foreign "$P/bin/pqcheck${c:+-$c}" "$c" ''; done
install -m 0755 "$TMP/pqcheck.js" "$JS"
hash_of "$JS" > "$REC"
# Termux has no /usr/bin/env, so the "#!/usr/bin/env node" line in pqcheck.js cannot run there. Use a tiny wrapper that calls node directly.
case "$P" in *com.termux*) WRAP=1;; *) WRAP=0;; esac; [ -x /usr/bin/env ] || WRAP=1
rm -f "$P/bin/pqcheck"
for c in $CMDS; do rm -f "$P/bin/pqcheck-$c"; done
if [ "$WRAP" = 1 ]; then printf '#!/bin/sh\nexec node "%s" "$@"\n' "$JS" > "$P/bin/pqcheck"; chmod 0755 "$P/bin/pqcheck"; say "no /usr/bin/env here (Termux): installed a wrapper that calls node directly"
else ln -s "$JS" "$P/bin/pqcheck"; fi
# one entry point per command (pqcheck-scan ...): the name picks the command, so each also runs as plain "pqcheck scan"
for c in $CMDS; do
  if [ "$WRAP" = 1 ]; then printf '#!/bin/sh\nexec node "%s" %s "$@"\n' "$JS" "$c" > "$P/bin/pqcheck-$c"; chmod 0755 "$P/bin/pqcheck-$c"; else ln -s "$JS" "$P/bin/pqcheck-$c"; fi
done
"$P/bin/pqcheck" version || { remove_install; die "the installed file did not run; removed what was installed"; }
case ":$PATH:" in *":$P/bin:"*) ;; *) say "note: add $P/bin to your PATH";; esac
say "installed to $P/bin/pqcheck. Try: pqcheck doctor"
