#!/bin/bash
# Tahsin · تحصين | verify-on-host.sh
# Run the island-mode sequence ONCE on a Linux machine you have root on, and print one block of results to paste back.
# Needs: bash, python3, nft (nftables), tar, base64. Installs nothing. Fetches nothing. Sends nothing anywhere.
#
#   sudo bash verify-on-host.sh                dry-run: checks, plan, probe baseline. Changes NOTHING on the host.
#   sudo bash verify-on-host.sh --do-it        ONE real cutover for a short window, then restore. Read below first.
#
# What --do-it does: loads the island nft table (default-deny in and out except loopback and the addresses listed
# as inside), tests packets with a control, wraps a THROWAWAY test key, holds for --window seconds, then restores.
# It does NOT edit /etc/resolv.conf or /etc/hosts (it works on copies) and it does not touch any of your data.
# Restore is unconditional: an EXIT/INT/TERM/HUP trap removes the table, and a separate detached watchdog removes it
# after the window plus 45 s even if this script is killed with SIGKILL.
# Over SSH: your client address is added to the inside list so your session keeps working. If it cannot be found
# the script refuses, unless you pass --inside CIDR yourself. If you are on a remote console or a VM console that
# is not reached through an address on that list, you can lose it for the window. Use the local console if unsure.
#
# Options: --do-it  --window SECONDS (default 5, max 60)  --canary HOST:PORT (outside TCP target, repeatable)
#          --namespace (real cut inside a throwaway network namespace joined to this host by a veth pair: real kernel, real nft,
#          real drop, but the host's own network stack is NOT cut. Needs root, ip, nsenter, unshare. For CI runners.)
#          --inside CIDR (repeatable)  --allow-listing-only  --show-targets  --keep  -h
#
# Honest limit: this is one run on one host on one date. See the last line of the output.
SIG="Tahsin · تحصين"
MODE=dry; SCOPE=host; WINDOW=5; CANARIES=""; INSIDE=""; ALLOW_LIST=0; SHOW=0; KEEP=0
say() { printf '%s | verify-on-host | %s\n' "$SIG" "$*"; }
refuse() { say "REFUSED: $*"; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --do-it) MODE=real ;;
    --namespace) MODE=real; SCOPE=namespace ;;
    --window) shift; WINDOW="${1:-}" ;;
    --canary) shift; CANARIES="$CANARIES,${1:-}" ;;
    --inside) shift; INSIDE="$INSIDE,${1:-}" ;;
    --allow-listing-only) ALLOW_LIST=1 ;;
    --show-targets) SHOW=1 ;;
    --keep) KEEP=1 ;;
    -h|--help) sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) refuse "unknown option: $1 (try -h)" ;;
  esac
  shift
done
case "$WINDOW" in ''|*[!0-9]*) refuse "--window needs a whole number of seconds" ;; esac
[ "$WINDOW" -le 60 ] || refuse "--window is capped at 60 seconds. A one-shot proof does not need longer."
for c in $(echo "$CANARIES" | tr ',' ' '); do case "$c" in *:[0-9]*) ;; *) refuse "--canary wants HOST:PORT, got: $c" ;; esac; done

# ---- prerequisites (refuse clearly, change nothing) ----
[ "$(uname -s)" = Linux ] || refuse "this is not Linux ($(uname -s)). nftables is a Linux kernel feature."
command -v python3 >/dev/null || refuse "python3 not found. Install it first; this script installs nothing."
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3,8) else 1)' || refuse "python3 older than 3.8."
for t in tar base64 sed od head awk timeout id setsid; do command -v $t >/dev/null || refuse "$t not found."; done
NFT="${TAHSIN_VERIFY_NFT:-$(command -v nft || true)}"     # TAHSIN_VERIFY_NFT: test hook only, see ALLOW_SHIM below
[ -n "$NFT" ] && [ -x "$NFT" ] || refuse "nft not found. Install nftables (for example: apt install nftables). This script installs nothing, and without nft there is nothing to test."
if [ "$(head -c4 "$NFT" | od -An -tx1 | tr -d ' \n')" = 7f454c46 ]; then NFT_ELF=yes; else NFT_ELF=no; fi
if [ "$NFT_ELF" = no ] && [ "${TAHSIN_VERIFY_ALLOW_SHIM:-0}" != 1 ]; then
  refuse "$NFT is not a compiled binary (a script or shim). A result from it would prove nothing about a kernel."
fi
if [ "$SCOPE" = namespace ]; then for t in ip nsenter unshare; do command -v $t >/dev/null || refuse "$t not found (--namespace needs iproute2 and util-linux)."; done; fi
ISROOT=0; [ "$(id -u)" = 0 ] && ISROOT=1
[ "$MODE" = dry ] || [ "$ISROOT" = 1 ] || refuse "--do-it needs root (loading nft rules). Run with sudo."
if [ "$ISROOT" = 1 ]; then
  "$NFT" list tables >/dev/null 2>&1 || refuse "root, but 'nft list tables' fails: no netlink access (a container without CAP_NET_ADMIN? an old kernel without nf_tables?). Nothing was changed."
  if [ "$SCOPE" = host ] && "$NFT" list table inet tahsin_island >/dev/null 2>&1; then
    refuse "a table inet tahsin_island is already loaded (an island cut may be in force). Run 'islandd restore' for that install, or: nft delete table inet tahsin_island. Nothing was changed."
  fi
fi

# ---- unpack the daemon from this file ----
W=$(mktemp -d /tmp/tahsin-verify.XXXXXX) || refuse "cannot create a temp dir"
chmod 700 "$W"
mkdir -p "$W/state" "$W/etc" "$W/app" "$W/keys"
sed '1,/^__PAYLOAD__$/d' "$0" | base64 -d | tar xzf - --no-same-owner -C "$W" 2>/dev/null || { rm -rf "$W"; refuse "this file is damaged: the embedded daemon would not unpack. Download it again."; }
[ -f "$W/islandd.py" ] && [ -f "$W/vhelper.py" ] || { rm -rf "$W"; refuse "embedded daemon incomplete."; }
# ---- what is inside this file, by hash (TAH-003) ----
# The verifier ships a copy of the daemon. This prints the sha256 of every component it carries, so a
# run can be tied to exact bytes and a drift between this copy and the repository can be seen and
# named instead of assumed absent. scripts/check-island-bundle.py compares these same bytes.
MANIFEST=""
for c in islandd.py islandwrap.py islanddiscover.py vhelper.py; do
  if [ -f "$W/$c" ]; then
    h=$(python3 -c "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "$W/$c")
    MANIFEST="$MANIFEST$h  $c"$'\n'
  else
    MANIFEST="$MANIFEST$(printf '%064d' 0)  $c  MISSING"$'\n'
  fi
done
printf '%s' "$MANIFEST" > "$W/island-manifest.txt"
LISTENER_PID=""; WATCHDOG_PID=""; NS_PID=""; NSX=""; VETH_H="tvh$$"; HOSTLISTEN_PID=""; CUT_STARTED=0; DONE=0; RESTORE_NOTE="not applicable (dry-run)"; RESTORE_OK=""

cleanup() {
  [ "$DONE" = 1 ] && return
  DONE=1
  trap '' INT TERM HUP
  if [ "$CUT_STARTED" = 1 ]; then
    say "restoring the network path (always)"
    timeout 30 $D restore >/dev/null 2>&1
    $NSX "$NFT" delete table inet tahsin_island >/dev/null 2>&1
    if $NSX "$NFT" list table inet tahsin_island >/dev/null 2>&1; then
      RESTORE_NOTE="FAILED: the island table is STILL LOADED. Run: sudo nft delete table inet tahsin_island"
      say "!!! $RESTORE_NOTE"
    fi
  fi
  [ -n "$WATCHDOG_PID" ] && kill "$WATCHDOG_PID" 2>/dev/null
  [ -n "$LISTENER_PID" ] && kill "$LISTENER_PID" 2>/dev/null
  [ -n "$HOSTLISTEN_PID" ] && kill "$HOSTLISTEN_PID" 2>/dev/null
  if [ -n "$NS_PID" ]; then kill "$NS_PID" 2>/dev/null; ip link del "$VETH_H" >/dev/null 2>&1; fi
  if [ "$KEEP" = 1 ]; then say "kept $W (contains a throwaway test key and the log)"; else rm -rf "$W"; fi
}
trap 'cleanup' EXIT
trap 'say "interrupted"; cleanup; exit 130' INT TERM HUP

KERNEL="$(uname -srm)"
NFTVER="$("$NFT" --version 2>/dev/null | head -1)"; [ -n "$NFTVER" ] || NFTVER="version not reported"
SHA_D=$(python3 -c "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest()[:16])" "$W/islandd.py")
SHA_W=$(python3 -c "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest()[:16])" "$W/islandwrap.py")
PYV=$(python3 -c 'import sys;print("%d.%d.%d"%sys.version_info[:3])')
say "mode: $MODE | kernel: $KERNEL | nft: $NFTVER | compiled binary: $NFT_ELF | root: $ISROOT"
say "components (sha256, from the payload this file carries):"
while IFS= read -r line; do [ -n "$line" ] && say "  $line"; done < "$W/island-manifest.txt"
say "daemon islandd sha256 (short): $SHA_D | islandwrap sha256 (short): $SHA_W"
[ "$NFT_ELF" = yes ] || say "WARNING: shim nft (test hook). This run is NOT evidence about any kernel."

# ---- namespace scope: a throwaway netns joined by a veth pair; everything below runs inside it ----
EXTRA_CONTROL=""
if [ "$SCOPE" = namespace ]; then
  say "scope: NAMESPACE. The cut happens in a throwaway network namespace joined to this host by a veth pair, NOT in this host's own network stack. It is a real kernel drop only if nft is a compiled binary (it is $NFT_ELF)."
  unshare -n sleep $((WINDOW + 150)) &
  NS_PID=$!
  for i in 1 2 3 4 5 6 7 8 9 10; do [ "$(readlink /proc/$NS_PID/ns/net 2>/dev/null)" != "$(readlink /proc/$$/ns/net)" ] && [ -e /proc/$NS_PID/ns/net ] && break; sleep 0.2; done
  [ "$(readlink /proc/$NS_PID/ns/net 2>/dev/null)" != "$(readlink /proc/$$/ns/net)" ] || refuse "could not create a network namespace (unshare -n failed). Nothing was changed."
  NSX="nsenter -t $NS_PID -n"
  VETH_N="tvn$$"
  ip link add "$VETH_H" type veth peer name "$VETH_N" 2>/dev/null || refuse "cannot create a veth pair (no CAP_NET_ADMIN, or no veth support). Nothing was changed."
  ip link set "$VETH_N" netns "$NS_PID" || refuse "cannot move the veth into the namespace."
  ip addr add 10.77.0.1/24 dev "$VETH_H"; ip addr add 10.77.1.1/32 dev "$VETH_H"; ip link set "$VETH_H" up
  $NSX ip link set lo up; $NSX ip addr add 10.77.0.2/24 dev "$VETH_N"; $NSX ip link set "$VETH_N" up
  $NSX ip route add 10.77.1.1/32 dev "$VETH_N"
  INSIDE="10.77.0.0/24"
  PA=$(python3 -c 'import socket;s=socket.socket();s.bind(("10.77.0.1",0));print(s.getsockname()[1])')
  PB=$(python3 -c 'import socket;s=socket.socket();s.bind(("10.77.1.1",0));print(s.getsockname()[1])')
  python3 - "$PA" "$PB" <<'PY' &
import socket, sys, select
ss = []
for ip, port in (("10.77.0.1", int(sys.argv[1])), ("10.77.1.1", int(sys.argv[2]))):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((ip, port)); s.listen(16); ss.append(s)
while True:
    for s in select.select(ss, [], [])[0]:
        c, _ = s.accept(); c.close()
PY
  HOSTLISTEN_PID=$!
  sleep 0.4
  EXTRA_CONTROL="10.77.0.1:$PA"; CANARIES="$CANARIES,10.77.1.1:$PB"
  $NSX "$NFT" list tables >/dev/null 2>&1 || refuse "inside the namespace 'nft list tables' fails: this kernel or runner cannot do nftables in a namespace. Nothing was cut."
elif [ -n "${SSH_CONNECTION:-}" ]; then
  CLIENT=$(echo "$SSH_CONNECTION" | awk '{print $1}')
  [ -n "$CLIENT" ] && INSIDE="$INSIDE,$CLIENT$(case "$CLIENT" in *:*) echo /128;; *) echo /32;; esac)"
  say "ssh session detected: the client address is kept reachable (inside list)"
elif command -v ss >/dev/null; then
  PEERS=$(ss -Htn state established '( sport = :22 )' 2>/dev/null | awk '{print $4}' | sed 's/:[0-9]*$//; s/^\[//; s/\]$//' | sort -u)
  for p in $PEERS; do INSIDE="$INSIDE,$p$(case "$p" in *:*) echo /128;; *) echo /32;; esac)"; done
  [ -n "$PEERS" ] && say "established connections to port 22 found: those peers are kept reachable (inside list)"
fi
if [ "$MODE" = real ] && [ "$SCOPE" = host ] && [ -z "${INSIDE//,/}" ]; then
  if [ -n "${SSH_CONNECTION:-}${SSH_CLIENT:-}${SSH_TTY:-}" ]; then
    refuse "you look to be on SSH but your client address could not be found. Pass --inside YOUR.IP/32 so you keep your session. Nothing was changed."
  fi
  say "no remote session detected: only loopback stays reachable. Use the local console and nothing else."
fi
INSIDE="${INSIDE#,}"

D="$NSX python3 $W/islandd.py --config $W/config.json"
H="$NSX python3 $W/vhelper.py"
# ---- control listener on loopback, config, throwaway key ----
CP=$($NSX python3 - <<'PY'
import socket, sys
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()
PY
)
$NSX python3 - "$CP" <<'PY' &
import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(16)
while True:
    c, _ = s.accept(); c.close()
PY
LISTENER_PID=$!
sleep 0.4
cp /etc/resolv.conf "$W/etc/resolv.conf" 2>/dev/null || : > "$W/etc/resolv.conf"
cp /etc/hosts "$W/etc/hosts" 2>/dev/null || : > "$W/etc/hosts"
WRAP=0; WRAPSKIP=""
if python3 "$W/islandwrap.py" selftest >/dev/null 2>&1; then
  python3 "$W/islandwrap.py" keygen --pub "$W/keys/island.pub" --seed "$W/keys/island.seed" >/dev/null 2>&1 && WRAP=1
  head -c 32 /dev/urandom > "$W/app/test.dek"; cp "$W/app/test.dek" "$W/app/test.dek.orig"
else
  WRAPSKIP="SKIPPED: python 'cryptography' with ML-KEM is not available here (the daemon needs it for layer 2). The cut is still tested."
fi
export V_EXTRA_CONTROL="$EXTRA_CONTROL" V_NORES=$([ "$SCOPE" = namespace ] && echo 1 || echo 0) V_SCOPE="$SCOPE" V_INSIDE="$INSIDE" V_CANARIES="${CANARIES#,}" V_CONTROL_PORT="$CP" V_NFT="$NFT" V_WRAP="$WRAP"
$H mkconfig "$W" || { say "could not write the config"; exit 2; }

say "--- 1. daemon config check ---"
$D check 2>&1 | sed 's/^/  /'
say "--- 2. dry-run: the rules and files a cutover would touch (nothing applied) ---"
$D dry-run 2>&1 | sed 's/^/  /' | head -80
if [ "$ISROOT" = 1 ]; then
  if $NSX "$NFT" -c -f "$W/state/last-dryrun.nft" >/dev/null 2>&1; then say "nft -c accepts the ruleset on this kernel: yes (syntax and kernel support, nothing loaded)"
  else say "nft -c REJECTED the ruleset on this kernel:"; $NSX "$NFT" -c -f "$W/state/last-dryrun.nft" 2>&1 | sed 's/^/  /'; fi
else
  say "nft -c skipped: not root"
fi
say "--- 3. probe baseline (host NOT cut) ---"
$D run --once >/dev/null 2>&1
$H sample "$W" pre-cut >/dev/null
$H baseline "$W"; BRC=$?
export V_SCOPE="$SCOPE" V_MODE="$MODE" V_KERNEL="$KERNEL" V_NFTVER="$NFTVER" V_NFT_ELF="$NFT_ELF" V_SHA_D="$SHA_D" V_SHA_W="$SHA_W" V_PY="$PYV" V_SHOW="$SHOW"
if [ -n "$WRAPSKIP" ]; then export V_WRAPRESULT="$WRAPSKIP"; fi

if [ "$MODE" = dry ]; then
  if [ "$BRC" != 0 ]; then say "note: a real run would be REFUSED as things stand (no informative outside probe or no working control). Add --canary HOST:PORT for an outside TCP target this host can reach."; fi
  $H report "$W"
  say "dry-run done. Nothing on this host was changed. For the real run: sudo bash $0 --do-it"
  exit 0
fi

# ---- real run ----
if [ "$BRC" != 0 ] && [ "$ALLOW_LIST" != 1 ]; then
  $H report "$W" | tail -3
  refuse "the baseline has no informative outside probe and a working control, so a cut could only ever be 'listing only', which proves nothing about packets. Add --canary HOST:PORT (an outside TCP address this host can reach now), or pass --allow-listing-only to run anyway. Nothing was cut."
fi
if [ "$SCOPE" = namespace ]; then
  say "namespace cut: this host's own network is not touched, so no countdown"
else
  say "REAL CUTOVER in 5 seconds for ~$((WINDOW + 20)) seconds. Ctrl-C now to abort. Restore is automatic."
  sleep 5 & wait $!
fi
if [ "$SCOPE" = namespace ]; then
  setsid bash -c "sleep $((WINDOW + 45)); kill $NS_PID; ip link del $VETH_H" >/dev/null 2>&1 &
else
  setsid bash -c "sleep $((WINDOW + 45)); '$NFT' delete table inet tahsin_island" >/dev/null 2>&1 &
fi
WATCHDOG_PID=$!
$D arm --yes --hours 0.1 >/dev/null 2>&1 || refuse "arm failed"
CUT_STARTED=1
say "--- 4. cutover (rules, then verify, then wrap) ---"
timeout 120 $D cutover --yes --reason "verify-on-host" 2>&1 | sed 's/^/  /' | tail -5
say "holding the cut for ${WINDOW}s"
sleep "$WINDOW" & wait $!      # interruptible: a signal runs the restore trap at once
$H sample "$W" during-cut >/dev/null
# wrap round trip with the throwaway seed (done while still cut; it touches only files in the temp dir)
if [ "$WRAP" = 1 ]; then
  if [ -f "$W/app/test.dek.wrapped" ] && [ ! -f "$W/app/test.dek" ]; then
    if python3 "$W/islandwrap.py" unwrap --seed "$W/keys/island.seed" --wrapped "$W/app/test.dek.wrapped" --out "$W/app/roundtrip.dek" >/dev/null 2>&1 && cmp -s "$W/app/roundtrip.dek" "$W/app/test.dek.orig"; then
      export V_WRAPRESULT="test DEK wrapped, plaintext file name removed (best effort), unwrapped with the throwaway seed to identical bytes: OK" V_WRAP_OK=1
    else export V_WRAPRESULT="wrapped file exists but the unwrap round trip FAILED" V_WRAP_OK=0; fi
  else export V_WRAPRESULT="wrap did NOT complete (wrapped file missing or plaintext still present)" V_WRAP_OK=0; fi
fi
say "--- 5. restore ---"
timeout 30 $D restore >/dev/null 2>&1
$NSX "$NFT" delete table inet tahsin_island >/dev/null 2>&1
if $NSX "$NFT" list table inet tahsin_island >/dev/null 2>&1; then
  RESTORE_OK=0; RESTORE_NOTE="FAILED: island table still loaded. Run: sudo nft delete table inet tahsin_island"
else
  CUT_STARTED=0   # restored; the trap has nothing more to do
  sleep 1
  $H sample "$W" after-restore >/dev/null
  RESTORE_OK=1; RESTORE_NOTE="island table removed from the kernel$([ "$SCOPE" = namespace ] && echo " (namespace)"): yes | resolv.conf and hosts on this host were never edited"
fi
export V_RESTORE="$RESTORE_NOTE" V_RESTORE_OK="$RESTORE_OK"
$H report "$W"
[ "$RESTORE_OK" = 1 ]
exit $?
__PAYLOAD__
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
