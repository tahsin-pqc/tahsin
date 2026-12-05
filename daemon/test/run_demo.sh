#!/bin/bash
# Demo on a TEST HOST SIMULATION: no root and no nft binary exist here, so a recording shim stands in
# for nft. It proves the daemon's logic, state, DNS-file, DEK-wrap and return flow. It does NOT prove
# the ruleset loads in a real kernel. That step must be run on a real host with root.
set -u
cd "$(dirname "$0")/.."
T=$(mktemp -d); export T
mkdir -p $T/proc/net $T/state $T/offline $T/etc $T/bin $T/app
cat > $T/bin/nft <<'EOS'
#!/bin/bash
echo "nft $*" >> "$T/nft-calls.log"
case "$1" in
 -c) grep -q "table inet tahsin_island" "$3" ;;
 -f) cp "$2" "$T/loaded.nft" ;;
 delete) [ -f "$T/loaded.nft" ] && rm "$T/loaded.nft" ;;
esac
EOS
chmod +x $T/bin/nft
printf 'nameserver 8.8.8.8\n' > $T/etc/resolv.conf
printf '127.0.0.1 localhost\n' > $T/etc/hosts
printf 'APP_CONFIG=1\n' > $T/app/app.conf
head -c 32 /dev/urandom > $T/app/archive.dek; cp $T/app/archive.dek $T/archive.dek.orig
printf 'Inter-|   Receive\n face |bytes\n  lo: 1 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\neth0: 1 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n' > $T/proc/net/dev
printf '  sl  local_address rem_address   st\n' > $T/proc/net/tcp
python3 islandwrap.py keygen --pub $T/app/island.pub --seed $T/offline/island.seed
cat > $T/config.json <<EOC
{"state_dir":"$T/state","log_file":"$T/state/log/decisions.jsonl","proc_root":"$T/proc",
 "nft_bin":"$T/bin/nft","systemd_run_bin":"/bin/true","resolv_path":"$T/etc/resolv.conf","hosts_path":"$T/etc/hosts",
 "inside_cidrs":["10.20.0.0/24","192.168.50.0/24"],"allow_egress":["198.51.100.0/24"],
 "local_resolver":"10.20.0.2","hosts_entries":["10.20.0.10 db.branch.example"],
 "_tahsin":"Tahsin · تحصين | island config","watched_files":["$T/app/app.conf","$T/app/island.pub"],
 "wrap":{"enabled":true,"pub_key":"$T/app/island.pub","deks":[{"path":"$T/app/archive.dek","out":"$T/app/archive.dek.wrapped"}]},
 "return_checks":[["test","-f","$T/healthy"]],"return_consecutive":3,"return_check_seconds":0,
 "triggers":{"egress_unlisted":{"enabled":true,"min_polls":1}}}
EOC
D="python3 islandd.py --config $T/config.json"
say(){ echo; echo "=== $*"; }
say "1. config check (nft missing and not root are expected on this build host)"; $D check
say "2. baseline of watched files"; $D baseline
say "3. status: default state"; $D status
say "4. dry-run: prints rules, applies nothing"; $D dry-run
say "5. cutover while NOT armed is refused"; $D cutover --yes; echo "exit=$?"
say "6. abnormal event while DISARMED: egress to 203.0.113.9:443 appears"
printf '  sl  local_address rem_address   st\n   0: 0A14000A:9C40 097100CB:01BB 01 0:0 0 0 0 0 0 0 0\n' > $T/proc/net/tcp
$D run --once
echo "state of host: loaded rules? $( [ -f $T/loaded.nft ] && echo YES || echo NO ); resolv.conf: $(cat $T/etc/resolv.conf); plaintext DEK present: $( [ -f $T/app/archive.dek ] && echo yes || echo no)"
say "7. ONE human decision: arm (permanent)"; $D arm --yes --permanent
say "8. same abnormal event while ARMED"; rm -f $T/state/status.json
# new process re-detects (fresh watcher)
$D run --once
echo "loaded rules? $( [ -f $T/loaded.nft ] && echo YES || echo NO )"; cat $T/loaded.nft | head -12 | sed 's/^/   /'
echo "resolv.conf now: $(cat $T/etc/resolv.conf)"; echo "hosts now:"; sed 's/^/   /' $T/etc/hosts
echo "plaintext DEK present: $( [ -f $T/app/archive.dek ] && echo yes || echo no ); wrapped file: $(ls $T/app/archive.dek.wrapped)"
say "9. OFFLINE side: unwrap with the private seed recovers the original DEK"
python3 islandwrap.py unwrap --seed $T/offline/island.seed --wrapped $T/app/archive.dek.wrapped --out $T/offline/dek.out
cmp $T/offline/dek.out $T/archive.dek.orig && echo "DEK identical to the original"
say "10. return is gated on checks, not time: check fails (no $T/healthy)"; $D run --once; $D status | grep '"cut"'
say "11. checks start passing; need 3 consecutive passes"; touch $T/healthy
for i in 1 2 3; do $D run --once; echo "  poll $i cut=$($D status | grep -o '"cut": [a-z]*')"; done
echo "loaded rules? $( [ -f $T/loaded.nft ] && echo YES || echo NO ); resolv.conf: $(cat $T/etc/resolv.conf); hosts: $(wc -l < $T/etc/hosts) line(s)"
say "12. one-command restore also works by hand (already restored: idempotent)"; $D restore
say "13. integrity trigger: the outside connection is gone from the fixture; change a watched file"; printf "  sl  local_address rem_address   st\n" > $T/proc/net/tcp; echo tampered >> $T/app/app.conf; $D run --once
say "14. log chain"; $D verify-log
say "15. decision log (ts, event, kind, trigger)"
python3 - <<'PY'
import json,os
for l in open(os.environ["T"]+"/state/log/decisions.jsonl"):
    j=json.loads(l); print(j["seq"],j["event"],"|",j["kind"],"|",j.get("trigger",j.get("trigger_kind","")),"|",("applied=%s"%j["applied"]) if "applied" in j else "")
PY
cp $T/state/log/decisions.jsonl "$OUT_LOG" 2>/dev/null
echo; echo "grep for service control in the daemon source:"; grep -nE "systemctl|service |kill|restart" islandd.py islandwrap.py | grep -v '^.*#' | grep -v "doc" || echo "  none"
