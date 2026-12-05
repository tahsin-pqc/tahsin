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
