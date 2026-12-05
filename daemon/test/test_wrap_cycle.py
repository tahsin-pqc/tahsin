"""Layer 2 lifecycle: cut-then-wrap order, and a second cutover after an offline unwrap re-wraps.

The wrap is a recording shim, so this test exercises the daemon's ordering and state logic, not
ML-KEM itself (islandwrap.py selftest covers the crypto).
"""
import os, sys, json, tempfile, types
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
    'delete) [ -f "%s/loaded.nft" ] && rm "%s/loaded.nft" ;; esac\n' % (T, T, T, T))
os.chmod(nft, 0o755)
open(os.path.join(T, "etc", "resolv.conf"), "w").write("nameserver 8.8.8.8\n")
open(os.path.join(T, "etc", "hosts"), "w").write("127.0.0.1 localhost\n")
open(os.path.join(T, "app", "island.pub"), "wb").write(b"recording-public-key")
dek = os.path.join(T, "app", "archive.dek")
out = dek + ".wrapped"
open(dek, "wb").write(b"k" * 32)

calls = []


def wrap_file(pub, dek_path, out_path):
    """Same contract as islandwrap.wrap_file, minus the crypto."""
    calls.append({"dek": dek_path, "ruleset_loaded_first": os.path.exists(os.path.join(T, "loaded.nft")),
                  "replaced": os.path.exists(out_path)})
    with open(out_path, "w") as f:
        json.dump({"kem_ct": "ct-%d" % len(calls), "label": os.path.abspath(dek_path), "pub_sha256": "rec"}, f)
    size = os.path.getsize(dek_path)
    with open(dek_path, "r+b") as f:
        f.write(b"\0" * size)
    os.remove(dek_path)
    return {"dek": dek_path, "wrapped_file": out_path, "pub_sha256": "rec", "bytes": size}


fake = types.ModuleType("islandwrap")
fake.wrap_file = wrap_file
sys.modules["islandwrap"] = fake

cfg = islandd.merge(islandd.DEFAULTS, {
    "state_dir": os.path.join(T, "state"), "log_file": os.path.join(T, "state", "decisions.jsonl"),
    "proc_root": os.path.join(T, "proc"), "nft_bin": nft, "systemd_run_bin": "/bin/true",
    "resolv_path": os.path.join(T, "etc", "resolv.conf"), "hosts_path": os.path.join(T, "etc", "hosts"),
    "inside_cidrs": ["10.20.0.0/24"], "auto_restore_minutes": 0,
    "wrap": {"enabled": True, "pub_key": os.path.join(T, "app", "island.pub"),
             "deks": [{"path": dek, "out": out}]},
    "triggers": {"egress_unlisted": {"enabled": False}, "beacon": {"enabled": False},
                 "volume": {"enabled": False}, "integrity": {"enabled": False}, "advisory": {"enabled": False}},
})
os.makedirs(cfg["state_dir"], exist_ok=True)
log = islandd.Log(cfg)

# 1. First cutover: the ruleset is applied first, then the DEK is wrapped and its plaintext deleted.
st = islandd.State(cfg)
assert islandd.cutover(cfg, st, log, "test cutover 1", {"t": 1}, "manual", True) is True
assert len(calls) == 1, calls
assert calls[0]["ruleset_loaded_first"] is True, "wrap ran before the ruleset was loaded: %r" % (calls,)
assert not os.path.exists(dek), "plaintext DEK survived the wrap"
assert os.path.exists(out)
st = islandd.State(cfg)
assert st.d["last_cutover"]["wrap_complete"] is True, st.d["last_cutover"]

# 2. Network returns. The key does NOT come back with it (unwrap is offline only).
islandd.restore(cfg, st, log, who="operator")
assert not os.path.exists(dek)

# 3. A person unwraps offline and returns the key to the host, then the island cuts again.
open(dek, "wb").write(b"k" * 32)
st = islandd.State(cfg)
assert islandd.cutover(cfg, st, log, "test cutover 2 after offline unwrap", {"t": 2}, "manual", True) is True
assert len(calls) == 2, "the second cutover did not wrap the returned key: %r" % (calls,)
assert calls[1]["ruleset_loaded_first"] is True, calls
assert calls[1]["replaced"] is True, "the stale wrapped record was not replaced: %r" % (calls,)
assert not os.path.exists(dek), "the returned plaintext DEK was left on the host"
rec = json.load(open(out))
assert rec["kem_ct"] == "ct-2", rec
st = islandd.State(cfg)
assert st.d["last_cutover"]["wrap_complete"] is True
assert st.d["last_cutover"]["wrapped"][0].get("replaced_existing") is True, st.d["last_cutover"]["wrapped"]

# 4. A DEK that is neither on the host nor wrapped must be reported as incomplete, not skipped.
os.remove(out)
st = islandd.State(cfg)
assert islandd.cutover(cfg, st, log, "test cutover 3", {"t": 3}, "manual", True) is True
st = islandd.State(cfg)
assert st.d["last_cutover"]["wrap_complete"] is False, st.d["last_cutover"]
w = st.d["last_cutover"]["wrapped"][0]
assert w.get("error") and not w.get("skipped"), w

# 5. Plaintext gone but a valid wrapped record present is a genuine skip, and still complete.
open(out, "w").write(json.dumps({"kem_ct": "ct-9", "pub_sha256": "rec"}))
st = islandd.State(cfg)
islandd.cutover(cfg, st, log, "test cutover 4", {"t": 4}, "manual", True)
st = islandd.State(cfg)
assert st.d["last_cutover"]["wrap_complete"] is True, st.d["last_cutover"]
assert st.d["last_cutover"]["wrapped"][0].get("skipped"), st.d["last_cutover"]["wrapped"][0]
assert len(calls) == 2, "a skip must not call wrap: %r" % (calls,)

print("WRAP CYCLE OK: cut before wrap, re-wrap after offline unwrap, missing-everywhere reported incomplete")
