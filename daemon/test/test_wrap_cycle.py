"""Layer 2: the wrap only runs on a verified cut, and the states a DEK can be in are told apart.

The wrap itself is a recording shim, so this is ordering and state logic, not ML-KEM (islandwrap.py
selftest covers the crypto, and daemon/test/test_restore.py covers wrap/unwrap end to end).

Rewritten for TAH-002: the daemon that actually runs on a kernel (the one the verifier carries) wraps
AFTER the cut is verified, not inside cutover(). The old version of this file asserted the smaller
daemon's flow, which wrapped inside cutover, and it went red the moment daemon/ was reconciled.
"""
import os
import sys
import json
import tempfile
import types

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import islandd

T = tempfile.mkdtemp()
for d in ("bin", "state", "app", "etc"):
    os.makedirs(os.path.join(T, d))
nft = os.path.join(T, "bin", "nft")
open(nft, "w").write(
    '#!/bin/bash\n'
    'echo "nft $*" >> "%s/nft-calls.log"\n'
    'case "$1" in -c) grep -q "table inet tahsin_island" "$3" ;; '
    '-f) cp "$2" "%s/loaded.nft" ;; '
    'delete) [ -f "%s/loaded.nft" ] || exit 1; rm -f "%s/loaded.nft" ;; esac\n' % (T, T, T, T))
os.chmod(nft, 0o755)
open(os.path.join(T, "etc", "resolv.conf"), "w").write("nameserver 8.8.8.8\n")
open(os.path.join(T, "etc", "hosts"), "w").write("127.0.0.1 localhost\n")
open(os.path.join(T, "app", "island.pub"), "wb").write(b"recording-public-key")
dek = os.path.join(T, "app", "archive.dek")
out = dek + ".wrapped"

calls = []


def wrap_file(pub, dek_path, out_path, expected_pub_sha256=None):
    """Same contract as islandwrap.wrap_file, minus the crypto."""
    calls.append({"dek": dek_path, "ruleset_loaded_first": os.path.exists(os.path.join(T, "loaded.nft")),
                  "replaced": os.path.exists(out_path), "pin": expected_pub_sha256})
    with open(out_path, "w") as f:
        json.dump({"kem_ct": "ct-%d" % len(calls), "label": os.path.abspath(dek_path),
                   "pub_sha256": expected_pub_sha256 or "rec"}, f)
    size = os.path.getsize(dek_path)
    with open(dek_path, "r+b") as f:
        f.write(b"\0" * size)
    os.remove(dek_path)
    return {"dek": dek_path, "wrapped_file": out_path, "pub_sha256": expected_pub_sha256 or "rec", "bytes": size}


fake = types.ModuleType("islandwrap")
fake.wrap_file = wrap_file
sys.modules["islandwrap"] = fake

PIN = "a" * 64
cfg = islandd.merge(islandd.DEFAULTS, {
    "state_dir": os.path.join(T, "state"), "log_file": os.path.join(T, "state", "decisions.jsonl"),
    "proc_root": os.path.join(T, "proc"), "nft_bin": nft, "systemd_run_bin": "/bin/true",
    "resolv_path": os.path.join(T, "etc", "resolv.conf"), "hosts_path": os.path.join(T, "etc", "hosts"),
    "inside_cidrs": ["10.20.0.0/24"], "auto_restore_minutes": 0,
    "wrap": {"enabled": True, "pub_key": os.path.join(T, "app", "island.pub"), "pub_sha256": PIN,
             "deks": [{"path": dek, "out": out}]},
    "triggers": {"egress_unlisted": {"enabled": False}, "beacon": {"enabled": False},
                 "volume": {"enabled": False}, "integrity": {"enabled": False}, "advisory": {"enabled": False}},
})
os.makedirs(cfg["state_dir"], exist_ok=True)
log = islandd.Log(cfg)
ok = 0


def check(desc, cond):
    global ok
    assert cond, desc
    ok += 1
    print("  PASS  %s" % desc)


def events():
    p = cfg["log_file"]
    return [json.loads(l) for l in open(p)] if os.path.exists(p) else []


# 1. No pin, no wrap: an unpinned key is refused before any crypto happens.
open(dek, "wb").write(b"k" * 32)
cfg_nopin = json.loads(json.dumps(cfg))
cfg_nopin["wrap"]["pub_sha256"] = ""
res = islandd.run_wrap(cfg_nopin, log)
check("an unpinned public key is refused", res and "pub_sha256" in res[0].get("error", ""))
check("nothing was wrapped", calls == [])

# 2. Pinned: the wrap runs, the plaintext goes, and the pin reaches wrap_file on the same bytes.
res = islandd.run_wrap(cfg, log)
check("the pinned wrap ran", len(calls) == 1)
check("the pin was passed through to the wrap", calls[0]["pin"] == PIN)
check("the plaintext DEK was removed", not os.path.exists(dek))
check("the wrapped record exists", os.path.exists(out))
check("the result is marked complete", res[0].get("wrap_complete") is True)
entry = [e for e in events() if e["event"] == "dek_wrap"][-1]
check("the log records the pin and that the private key is not on the host",
      entry["evidence"]["pinned_pub_sha256"] == PIN and entry["evidence"]["private_key_on_host"] is False)
check("the log marks the wrap complete", entry["evidence"]["complete"] is True)

# 3. Plaintext gone but a valid wrapped record present: a genuine skip, still complete, no second wrap.
res = islandd.run_wrap(cfg, log)
check("a valid wrapped record with no plaintext is a skip, not an error",
      res[0].get("skipped") and res[0].get("wrap_complete") is True)
check("a skip does not call wrap again", len(calls) == 1)

# 4. Neither plaintext nor a valid record: incomplete, and named as a failure.
os.remove(out)
res = islandd.run_wrap(cfg, log)
check("a DEK that is nowhere is an error, not a skip",
      res[0].get("error") and not res[0].get("skipped") and res[0].get("wrap_complete") is False)
check("the incomplete wrap is logged as incomplete",
      [e for e in events() if e["event"] == "dek_wrap"][-1]["evidence"]["complete"] is False)

# 5. The cut comes first: with no verified cut, proceed_after_cut does not wrap.
open(dek, "wb").write(b"k" * 32)
open(out, "w").write(json.dumps({"kem_ct": "ct-old", "pub_sha256": PIN}))
os.remove(out)
st = islandd.State(cfg)
assert islandd.cutover(cfg, st, log, "test cut", {"t": 1}, "manual", True) is True
before = len(calls)
islandd.proceed_after_cut(cfg, islandd.State(cfg), log)
check("an unverified cut does not wrap", len(calls) == before)
check("the plaintext DEK is still there after the unverified cut", os.path.exists(dek))

print("WRAP GATING OK: pin required, wrap after the cut, skip vs missing told apart (%d checks)" % ok)
