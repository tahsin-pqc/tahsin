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
