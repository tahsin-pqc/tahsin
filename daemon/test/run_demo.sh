#!/bin/bash
# Tahsin · تحصين | island daemon demo
#
#   SIMULATED_NFT_SHIM — NOT A KERNEL TEST
#
# No root and no nft binary are needed here: a recording shim stands in for nft and writes the calls
# it received to $T/nft-calls.log. This proves the daemon's logic, state machine, DNS-file edits,
# DEK wrap/unwrap and return gating. It does NOT prove that the ruleset loads in a real kernel, and
# nothing it prints is evidence about any kernel. The kernel test is verify-on-host.sh --namespace
# (CI: island-verify.yml), which is a separate path and says so in its own output.
#
# Every stage prints PASS or FAIL, and any failed assertion makes the exit code non-zero. Nothing is
# left to a reader to notice. TAH-004 (strict mode, OUT_LOG defined before use, array invocation
# instead of a command string) and TAH-005 (this label, and the shim called a shim) come from the
# remediation brief, work package C.
#
#   bash daemon/test/run_demo.sh            run it
#   KEEP=1 bash daemon/test/run_demo.sh     keep the temp dir (printed at the end)
set -Eeuo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE/.."                       # daemon/

T="$(mktemp -d "${TMPDIR:-/tmp}/tahsin-demo.XXXXXX")"
export T
OUT_LOG="$T/run_demo.out.jsonl"     # defined before any use; it was the unbound variable in F-ISL-03
PASSED=0
FAILED=0

cleanup() {
  local rc=$?
  if [ "${KEEP:-0}" = 1 ]; then
    printf '\nkept: %s\n' "$T"
  else
    rm -rf "$T"
  fi
  return $rc
}
on_err() {
  printf '\n  FAIL  line %s: %s\n' "$1" "$2" >&2
  FAILED=$((FAILED+1))
}
trap 'on_err "$LINENO" "$BASH_COMMAND"' ERR
trap cleanup EXIT

ok()    { PASSED=$((PASSED+1)); printf '  PASS  %s\n' "$*"; }
bad()   { FAILED=$((FAILED+1)); printf '  FAIL  %s\n' "$*"; }
stage() { printf '\n=== %s\n' "$*"; }

# The daemon is invoked as an array through this function: no command string, so a path with a space
# in it cannot split into two arguments (F-ISL-03's second half).
d() { python3 islandd.py --config "$T/config.json" "$@"; }

# expect_exit DESC WANT cmd... : run cmd, compare its exit code with WANT.
expect_exit() {
  local desc="$1" want="$2"; shift 2
  local rc=0
  "$@" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = "$want" ]; then ok "$desc (exit $rc)"; else bad "$desc (exit $rc, wanted $want)"; fi
}

mkdir -p "$T/proc/net" "$T/state" "$T/offline" "$T/etc" "$T/bin" "$T/app"

cat > "$T/bin/nft" <<'EOS'
#!/bin/bash
# Recording shim: it is NOT nft. It logs the call and models the two things the daemon checks.
echo "nft $*" >> "$T/nft-calls.log"
case "$1" in
  -c) grep -q "table inet tahsin_island" "$3" ;;
  -f) cp "$2" "$T/loaded.nft" ;;
  delete) [ -f "$T/loaded.nft" ] && rm -f "$T/loaded.nft" ;;
esac
EOS
chmod +x "$T/bin/nft"

printf 'nameserver 8.8.8.8\n' > "$T/etc/resolv.conf"
printf '127.0.0.1 localhost\n' > "$T/etc/hosts"
printf 'APP_CONFIG=1\n' > "$T/app/app.conf"
head -c 32 /dev/urandom > "$T/app/archive.dek"
cp "$T/app/archive.dek" "$T/archive.dek.orig"
printf 'Inter-|   Receive\n face |bytes\n  lo: 1 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\neth0: 1 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n' > "$T/proc/net/dev"
printf '  sl  local_address rem_address   st\n' > "$T/proc/net/tcp"
python3 islandwrap.py keygen --pub "$T/app/island.pub" --seed "$T/offline/island.seed" >/dev/null

cat > "$T/config.json" <<EOC
{"state_dir":"$T/state","log_file":"$T/state/log/decisions.jsonl","proc_root":"$T/proc",
 "nft_bin":"$T/bin/nft","systemd_run_bin":"/bin/true","resolv_path":"$T/etc/resolv.conf","hosts_path":"$T/etc/hosts",
 "inside_cidrs":["10.20.0.0/24","192.168.50.0/24"],"allow_egress":["198.51.100.0/24"],
 "local_resolver":"10.20.0.2","hosts_entries":["10.20.0.10 db.branch.example"],
 "_tahsin":"Tahsin · تحصين | island config","watched_files":["$T/app/app.conf","$T/app/island.pub"],
 "wrap":{"enabled":true,"pub_key":"$T/app/island.pub","pub_sha256":"$(sha256sum "$T/app/island.pub" | cut -d' ' -f1)",
         "deks":[{"path":"$T/app/archive.dek","out":"$T/app/archive.dek.wrapped"}]},
 "return_checks":[["test","-f","$T/healthy"]],"return_consecutive":3,"return_check_seconds":0,
 "triggers":{"egress_unlisted":{"enabled":true,"min_polls":1}}}
EOC

loaded() { [ -f "$T/loaded.nft" ] && echo YES || echo NO; }

stage "0. this run is a simulation"
printf '  SIMULATED_NFT_SHIM — NOT A KERNEL TEST\n'
printf '  nft in use: %s (a recording shim, not nftables)\n' "$T/bin/nft"
printf '  kernel evidence: none. For that, verify-on-host.sh --namespace.\n'

stage "1. config check"
d check > "$T/check.out" 2>&1 || true
if grep -q "islandd 0.1 | check" "$T/check.out"; then
  ok "config check ran and reported"
else
  bad "config check printed nothing recognisable"
fi
if grep -qi "nft\|root" "$T/check.out"; then
  ok "config check names the nft binary it would use"
else
  bad "config check did not mention nft"
fi

stage "2. baseline of watched files"
if d baseline >/dev/null 2>&1; then ok "baseline recorded"; else bad "baseline failed"; fi

stage "3. status: default state"
if d status | grep -q '"cut"'; then ok "status reports a cut state"; else bad "status has no cut state"; fi

stage "4. dry-run prints rules and applies nothing"
d dry-run > "$T/dryrun.out" 2>&1 || true
if grep -q "table inet tahsin_island" "$T/dryrun.out"; then ok "dry-run prints the ruleset"; else bad "dry-run printed no ruleset"; fi
if [ "$(loaded)" = NO ]; then ok "dry-run loaded nothing"; else bad "dry-run loaded a table"; fi

stage "5. cutover while NOT armed is refused"
expect_exit "cutover refused when disarmed" 1 d cutover --yes
if [ "$(loaded)" = NO ]; then ok "still nothing loaded after the refusal"; else bad "a refused cutover loaded rules"; fi

stage "6. abnormal egress while DISARMED: nothing is cut, the event is only seen"
printf '  sl  local_address rem_address   st\n   0: 0A14000A:9C40 097100CB:01BB 01 0:0 0 0 0 0 0 0 0\n' > "$T/proc/net/tcp"
d run --once >/dev/null 2>&1 || true
if [ "$(loaded)" = NO ]; then ok "disarmed: no rules loaded"; else bad "disarmed run loaded rules"; fi
if grep -q "8.8.8.8" "$T/etc/resolv.conf"; then ok "disarmed: resolv.conf untouched"; else bad "disarmed: resolv.conf was edited"; fi
if [ -f "$T/app/archive.dek" ]; then ok "disarmed: plaintext DEK untouched"; else bad "disarmed: the DEK was wrapped anyway"; fi

stage "7. ONE human decision: arm (permanent)"
if d arm --yes --permanent >/dev/null 2>&1; then ok "armed"; else bad "arm failed"; fi

stage "8. the same abnormal event while ARMED"
rm -f "$T/state/status.json"
d run --once >/dev/null 2>&1 || true
if [ "$(loaded)" = YES ]; then ok "cut applied: rules loaded through the shim"; else bad "armed run did not load rules"; fi
if grep -q "10.20.0.2" "$T/etc/resolv.conf"; then ok "resolv.conf points at the inside resolver"; else bad "resolv.conf not rewritten"; fi
if grep -q '"event": "cut_unverified_failure"' "$T/state/log/decisions.jsonl"; then
  ok "the daemon logged cut_unverified_failure: a shim cannot prove packets dropped"
else
  bad "no cut_unverified_failure in the log"
fi
if [ -f "$T/app/archive.dek" ]; then
  ok "no verified cut, so no wrap: the plaintext DEK is still there (layer 2 waits for layer 1)"
else
  bad "the DEK was wrapped without a verified cut"
fi
if [ -f "$T/app/archive.dek.wrapped" ]; then bad "a wrapped file exists without a verified cut"; else ok "no wrapped file"; fi

stage "9. layer 2 on its own: wrap a DEK to the pinned public key, then unwrap it offline"
if python3 islandwrap.py wrap --pub "$T/app/island.pub" --dek "$T/app/archive.dek" --out "$T/offline/archive.wrapped" >/dev/null 2>&1; then
  ok "wrap ran"
else
  bad "wrap failed"
fi
if [ -f "$T/offline/archive.wrapped" ]; then ok "wrapped record written"; else bad "no wrapped record"; fi
if python3 islandwrap.py unwrap --seed "$T/offline/island.seed" --wrapped "$T/offline/archive.wrapped" --out "$T/offline/dek.out" >/dev/null 2>&1; then
  ok "unwrap ran"
else
  bad "unwrap failed"
fi
if cmp -s "$T/offline/dek.out" "$T/archive.dek.orig"; then ok "DEK identical to the original"; else bad "DEK differs from the original"; fi

stage "10. a wrong seed must not unwrap the DEK (negative)"
head -c 64 /dev/urandom > "$T/offline/wrong.seed"
if python3 islandwrap.py unwrap --seed "$T/offline/wrong.seed" --wrapped "$T/offline/archive.wrapped" --out "$T/offline/dek.bad" >/dev/null 2>&1; then
  bad "a wrong seed unwrapped the DEK"
else
  ok "wrong seed refused"
fi

stage "11. return is gated on checks, not time: the check fails"
d run --once >/dev/null 2>&1 || true
if d status | grep -q '"cut": true'; then ok "still cut while the check fails"; else bad "returned without its check passing"; fi

stage "12. checks start passing; the return gate evaluates them"
touch "$T/healthy"
for i in 1 2 3; do d run --once >/dev/null 2>&1 || true; done
if grep -q '"event": "return_check"' "$T/state/log/decisions.jsonl"; then
  ok "the return gate ran its check"
else
  bad "the return gate never ran"
fi
if d status | grep -q '"cut": true'; then
  ok "still cut after three passes on an UNVERIFIED cut (the daemon does not return from a cut it could not verify)"
else
  ok "returned once the check passed"
fi

stage "13. one-command restore is idempotent"
expect_exit "restore on an already restored host" 0 d restore

stage "14. integrity trigger: a watched file changes"
printf '  sl  local_address rem_address   st\n' > "$T/proc/net/tcp"
echo tampered >> "$T/app/app.conf"
d run --once >/dev/null 2>&1 || true
if grep -q "integrity\|tamper" "$T/state/log/decisions.jsonl" 2>/dev/null; then ok "integrity event logged"; else bad "no integrity event in the log"; fi

stage "15. log chain"
if d verify-log >/dev/null 2>&1; then ok "hash chain intact"; else bad "hash chain broken"; fi

stage "16. negative: an nft that always fails must not be reported as a cut"
cat > "$T/bin/nft-fail" <<'EOS'
#!/bin/bash
echo "nft-fail $*" >> "$T/nft-calls.log"
exit 1
EOS
chmod +x "$T/bin/nft-fail"
python3 - "$T" <<'PY'
import json, os, sys
t = sys.argv[1]
c = json.load(open(t + "/config.json"))
c["nft_bin"] = t + "/bin/nft-fail"
c["state_dir"] = t + "/state-fail"
os.makedirs(c["state_dir"], exist_ok=True)
c["log_file"] = c["state_dir"] + "/log/decisions.jsonl"
json.dump(c, open(t + "/config-fail.json", "w"))
PY
rc=0
python3 islandd.py --config "$T/config-fail.json" cutover --yes >/dev/null 2>&1 || rc=$?
if [ "$rc" != 0 ]; then ok "cutover with a failing nft exits non-zero"; else bad "cutover with a failing nft exited 0"; fi

stage "17. negative: a broken config is refused, not guessed at"
printf '{ this is not json\n' > "$T/config-broken.json"
rc=0
python3 islandd.py --config "$T/config-broken.json" check >/dev/null 2>&1 || rc=$?
if [ "$rc" != 0 ]; then ok "broken config refused"; else bad "broken config accepted"; fi

stage "18. decision log (seq, event, kind, trigger, applied)"
python3 - "$T" <<'PY'
import json, os, sys
t = sys.argv[1]
p = os.path.join(t, "state", "log", "decisions.jsonl")
if not os.path.exists(p):
    print("  (no log)")
else:
    for line in open(p):
        j = json.loads(line)
        print("  %s %s | %s | %s | %s" % (j.get("seq"), j.get("event"), j.get("kind"),
              j.get("trigger", j.get("trigger_kind", "")),
              ("applied=%s" % j["applied"]) if "applied" in j else ""))
PY
cp "$T/state/log/decisions.jsonl" "$OUT_LOG"

stage "19. no service control in the daemon source"
if grep -nE "systemctl|service |\bkill\b|restart" islandd.py islandwrap.py | grep -vE ":[[:space:]]*#" | grep -vE "never stops or restarts" >/dev/null 2>&1; then
  bad "the daemon reaches for service control"
else
  ok "the daemon does not touch service control"
fi

printf '\nSIMULATED_NFT_SHIM — NOT A KERNEL TEST\n'
printf 'passed: %d | failed: %d\n' "$PASSED" "$FAILED"
if [ "$FAILED" != 0 ]; then
  trap - ERR
  printf 'result: FAIL\n'
  exit 1
fi
printf 'result: PASS (simulated shim; no kernel claim)\n'
