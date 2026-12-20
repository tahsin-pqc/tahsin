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
