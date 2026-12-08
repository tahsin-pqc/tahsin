#!/bin/sh
# Runs every pqcheck command once, on this machine, against a throwaway openssl s_server on 127.0.0.1, and prints what happened.
# Installed as pqcheck-verify-install (Debian package). Also: sh packaging/verify-install.sh   (needs pqcheck on PATH, or PQCHECK=/path)
# Writes only inside a temporary directory, which it removes. Contacts nothing outside this machine unless you pass --online.
#   --online   also run look, osint and update-check, which use the internet (crt.sh and GitHub for the last two)
# Exit 0 only if every command behaved as expected. Paste the whole output if something fails.
set -u
PQ="${PQCHECK:-pqcheck}"; ONLINE=0; [ "${1:-}" = "--online" ] && ONLINE=1
command -v "$PQ" >/dev/null 2>&1 || { echo "pqcheck is not on PATH (set PQCHECK=/path/to/pqcheck)"; exit 2; }
W="$(mktemp -d)"; SRV=""; trap '[ -n "$SRV" ] && kill "$SRV" 2>/dev/null; rm -rf "$W"' EXIT
# Resolve this script's own directory before the cd below: after it, a relative $0 no longer names
# this script, and the example capture would not be found when the script is run from the repository.
cd "$W"
PASS=0; FAIL=0; SKIP=0
# t NAME OKCODES CMD...: runs CMD, passes when its exit code is in OKCODES (space separated)
t() { n="$1"; ok="$2"; shift 2; "$@" >"$n.out" 2>&1; rc=$?; case " $ok " in *" $rc "*) PASS=$((PASS+1)); st=ok;; *) FAIL=$((FAIL+1)); st=FAIL;; esac
  printf '%-5s %-22s exit=%s  %s\n' "$st" "$n" "$rc" "$(grep -v '^\s*$' "$n.out" | head -1 | cut -c1-90)"; [ "$st" = FAIL ] && sed 's/^/        /' "$n.out" | head -8; return 0; }
skip() { SKIP=$((SKIP+1)); printf '%-5s %-22s %s\n' SKIP "$1" "$2"; }
echo "pqcheck verify-install on $(uname -sr), node $(node -v 2>/dev/null || echo missing), $(command -v "$PQ")"
t version 0 "$PQ" version
t help 0 "$PQ" help
t doctor 0 "$PQ" doctor
t selftest 0 "$PQ" selftest
# The documented remedy for GHSA-5qfq-96qp-h265 is to upgrade, so a machine that ran the upgrade must not still hold a
# file carrying that key. This looks where this pqcheck is installed, not the whole disk: a backup an older installer
# left beside the program is the case that got missed.
KEY_SLICE='BKUwggShAgEAAoIBAQCUX1CQe7AbdGRB'
LIBD="$(dirname "$(command -v "$PQ")")/../lib/pqcheck"
if [ -d "$LIBD" ]; then
  # This script carries the same slice in order to look for it, so it is never a hit: the file that does the
  # looking is the one file in the directory whose presence proves nothing. The affected artifact is a build
  # of pqcheck.js, and a backup an older installer left is named pqcheck.js.bak-<timestamp>.
  hits="$(grep -rlF -- "$KEY_SLICE" "$LIBD" 2>/dev/null | grep -v -E '/verify-install(\.sh)?$' || true)"
  if [ -n "$hits" ]; then FAIL=$((FAIL+1)); printf '%-5s %-22s %s\n' FAIL key-material "carries the loopback key named in GHSA-5qfq-96qp-h265: $hits"
  else PASS=$((PASS+1)); printf '%-5s %-22s %s\n' ok key-material "no file under $LIBD carries the loopback key"; fi
else skip key-material "no $LIBD on this machine"; fi
t keygen 0 "$PQ" keygen --key key.json
# a local TLS server to probe: only openssl is needed
PORT=14443
if command -v openssl >/dev/null 2>&1 && openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=localhost >/dev/null 2>&1; then
  openssl s_server -accept $PORT -key k.pem -cert c.pem -www >s.log 2>&1 & SRV=$!; sleep 1
else SRV=""; fi
t scope-add 0 "$PQ" scope add 127.0.0.1
t scope-refuses-no-consent 2 "$PQ" scan 127.0.0.1 --ports $PORT --key key.json --out nc.json
t scope-consent 0 "$PQ" scope consent 127.0.0.1 --person "verify-install" --email "verify@example.invalid" --note "own throwaway server"
t scope-show 0 "$PQ" scope show
if [ -n "$SRV" ]; then
  t scan "0 1" "$PQ" scan 127.0.0.1 --ports $PORT --key key.json --out scan.json
  t host "0 1" "$PQ" host 127.0.0.1 --ports $PORT --key key.json --previous scan.json --out host.json
  t web "0 1" "$PQ" web 127.0.0.1 --ports $PORT --key key.json --out web.json --max-pages 3 --delay-ms 100
  t verify 0 "$PQ" verify scan.json --key key.json
  t report 0 "$PQ" report scan.json --out report.html
  t dash 0 "$PQ" dash scan.json --once
  t chain "0 1" "$PQ" chain scan.json host.json
  t diff "0 1" "$PQ" diff scan.json host.json
  t export-msf "0 1" "$PQ" export --to msf scan.json --out scan.rc
else for c in scan host web verify report dash chain diff export-msf; do skip "$c" "no openssl here, so no local server to probe"; done; fi
# No capture ships in the package: pass one of your own to exercise the importer.
EX="${PQCHECK_EXAMPLE:-}"
if [ -n "$EX" ] && [ -f "$EX" ]; then t import "0 1" "$PQ" import "$EX" --own 10.0.0.9 --key key.json --out imp.json; else skip import "set PQCHECK_EXAMPLE=/path/to/capture (nmap XML, pcap, testssl JSON) to test the importer"; fi
t config 0 "$PQ" config
t repo 0 "$PQ" repo "$W"
t look-refuses-ip 2 "$PQ" look 127.0.0.1
t osint-refuses-undeclared 2 "$PQ" osint example.org
# the pqcheck-NAME entry points are the same program
for c in scan web; do command -v "pqcheck-$c" >/dev/null 2>&1 && t "entry-pqcheck-$c" 2 "pqcheck-$c" || skip "entry-pqcheck-$c" "pqcheck-$c is not on PATH"; done
command -v pqcheck-doctor >/dev/null 2>&1 && t entry-pqcheck-doctor 0 pqcheck-doctor || skip entry-pqcheck-doctor "not on PATH"
if [ $ONLINE = 1 ]; then
  t look-example.org "0 1" "$PQ" look example.org
  t update-check 0 "$PQ" update-check
  "$PQ" scope add example.org >/dev/null 2>&1; "$PQ" scope consent example.org --person verify-install --email verify@example.invalid >/dev/null 2>&1
  t osint "0 1" "$PQ" osint example.org
else skip look-example.org "needs the internet: run with --online"; skip update-check "needs the internet: run with --online"; skip osint "needs the internet: run with --online"; fi
echo; echo "$PASS ok, $FAIL failed, $SKIP skipped. Skipped means not run, not passed."
[ "$FAIL" -eq 0 ]
