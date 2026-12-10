#!/bin/bash
# Builds a daemon state dir by running the real islandd code against the recording nft shim.
# Usage: make_fixture.sh OUTDIR   -> OUTDIR/status.json and OUTDIR/decisions.jsonl (state: CUT, return checks failing)
# status.json is the name the page reads (write_status in islandd.py). state.json in a state directory is the
# daemon's own internal state, a different file with a different shape, so it is never the one to publish.
set -eu
cd "$(dirname "$0")/.."
OUT=$1; T=$(mktemp -d); export T
mkdir -p $T/proc/net $T/state $T/bin $T/etc $T/app $OUT
cat > $T/bin/nft <<'EOS'
#!/bin/bash
echo "nft $*" >> "$T/nft-calls.log"
case "$1" in -c) grep -q "table inet tahsin_island" "$3" ;; -f) cp "$2" "$T/loaded.nft" ;; delete) [ -f "$T/loaded.nft" ] && rm "$T/loaded.nft" ;; esac
EOS
chmod +x $T/bin/nft
echo 'nameserver 8.8.8.8' > $T/etc/resolv.conf; echo '127.0.0.1 localhost' > $T/etc/hosts
echo APP=1 > $T/app/app.conf; head -c 32 /dev/urandom > $T/app/archive.dek; head -c 32 /dev/urandom > $T/app/backup.dek
python3 islandwrap.py keygen --pub $T/app/island.pub --seed $T/offline.seed >/dev/null
printf 'Inter-|\n face |\n lo: 1 1 0 0 0 0 0 0 5 1 0 0 0 0 0 0\neth0: 1 1 0 0 0 0 0 0 5 1 0 0 0 0 0 0\n' > $T/proc/net/dev
printf 'sl\n' > $T/proc/net/tcp
cat > $T/config.json <<EOC
{"state_dir":"$T/state","log_file":"$T/state/log/decisions.jsonl","proc_root":"$T/proc","nft_bin":"$T/bin/nft","systemd_run_bin":"/bin/true",
 "resolv_path":"$T/etc/resolv.conf","hosts_path":"$T/etc/hosts","poll_seconds":5,"inside_cidrs":["10.20.0.0/24","192.168.50.0/24"],
 "local_resolver":"10.20.0.2","hosts_entries":["10.20.0.10 db.branch.example"],"watched_files":["$T/app/app.conf"],
 "wrap":{"enabled":true,"pub_key":"$T/app/island.pub","deks":[{"path":"$T/app/archive.dek","out":"$T/app/archive.dek.wrapped"},{"path":"$T/app/backup.dek","out":"$T/app/backup.dek.wrapped"}]},
 "return_checks":[["test","-f","$T/healthy"]],"return_consecutive":3,"return_check_seconds":0,
 "triggers":{"egress_unlisted":{"min_polls":1}}}
EOC
D="python3 islandd.py --config $T/config.json"
$D baseline >/dev/null; $D run --once >/dev/null
printf 'sl\n 0: 0A14000A:9C40 097100CB:01BB 01 0:0 0 0 0 0 0 0 0\n' > $T/proc/net/tcp
$D run --once >/dev/null            # disarmed: dry-run only
$D arm --yes --permanent >/dev/null
$D run --once >/dev/null            # armed: cutover
$D run --once >/dev/null; $D run --once >/dev/null   # return checks fail (no $T/healthy)
cp $T/state/status.json $OUT/status.json; cp $T/state/log/decisions.jsonl $OUT/decisions.jsonl
echo "fixture written to $OUT (shim nft: this is NOT a real cutover)"
