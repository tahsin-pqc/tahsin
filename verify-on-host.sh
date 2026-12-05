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
Pn8+fz5//sWf/x+7zXG/ALgBAA==
