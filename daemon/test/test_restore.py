"""Restore paths for the island daemon: success, a second restore, a timed restore, a daemon stop
mid-cut, and a ruleset that will not load.

Everything here runs against a recording nft shim, so this is state-machine evidence, not kernel
evidence: it shows what the daemon does and records, not that nftables drops a packet. The kernel
side is verify-on-host.sh --namespace (CI: island-verify.yml).

TAH-006: before this file the only restore test was the happy path inside test_wrap_cycle.py.
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import islandd

T = tempfile.mkdtemp()
for d in ("bin", "state", "app", "etc", "proc"):
    os.makedirs(os.path.join(T, d))

# The shim models the three calls the daemon makes, and can be told to fail either of them through
# control files, so a failure case needs no second script.
NFT = os.path.join(T, "bin", "nft")
with open(NFT, "w") as f:
    f.write('#!/bin/bash\n'
            'echo "nft $*" >> "%s/nft-calls.log"\n'
            'case "$1" in\n'
            '  -c) grep -q "table inet tahsin_island" "$3" ;;\n'
            '  -f) [ -f "%s/fail-load" ] && exit 1; cp "$2" "%s/loaded.nft" ;;\n'
            '  delete) [ -f "%s/fail-delete" ] && exit 1; [ -f "%s/loaded.nft" ] || exit 1; rm -f "%s/loaded.nft" ;;\n'
            'esac\n' % (T, T, T, T, T, T))
os.chmod(NFT, 0o755)

RESOLV = os.path.join(T, "etc", "resolv.conf")
HOSTS = os.path.join(T, "etc", "hosts")
with open(RESOLV, "w") as f:
    f.write("nameserver 8.8.8.8\n")
with open(HOSTS, "w") as f:
    f.write("127.0.0.1 localhost\n")

cfg = islandd.merge(islandd.DEFAULTS, {
    "state_dir": os.path.join(T, "state"), "log_file": os.path.join(T, "state", "decisions.jsonl"),
    "proc_root": os.path.join(T, "proc"), "nft_bin": NFT, "systemd_run_bin": os.path.join(T, "bin", "systemd-run"),
    "resolv_path": RESOLV, "hosts_path": HOSTS,
    "inside_cidrs": ["10.20.0.0/24"], "local_resolver": "10.20.0.2",
    "hosts_entries": ["10.20.0.10 db.branch.example"],
    "auto_restore_minutes": 0,
    "wrap": {"enabled": False, "pub_key": "", "deks": []},
    "triggers": {"egress_unlisted": {"enabled": False}, "beacon": {"enabled": False},
                 "volume": {"enabled": False}, "integrity": {"enabled": False}, "advisory": {"enabled": False}},
})
os.makedirs(cfg["state_dir"], exist_ok=True)
log = islandd.Log(cfg)

# systemd-run stand-in: records the timer the daemon asks for, so the timeout path is observable
# without systemd and without waiting for a timer to fire.
SYSD = os.path.join(T, "bin", "systemd-run")
with open(SYSD, "w") as f:
    f.write('#!/bin/bash\necho "$*" >> "%s/timers.log"\nexit 0\n' % T)
os.chmod(SYSD, 0o755)


def events():
    out = []
    p = cfg["log_file"]
    if os.path.exists(p):
        for line in open(p):
            out.append(json.loads(line))
    return out


def loaded():
    return os.path.exists(os.path.join(T, "loaded.nft"))


def fresh_state():
    """A clean state dir between cases: the daemon reads state from disk, so cases must not share it."""
    for name in os.listdir(cfg["state_dir"]):
        p = os.path.join(cfg["state_dir"], name)
        if os.path.isfile(p) and name != "decisions.jsonl":
            os.remove(p)
    return islandd.State(cfg)


ok = 0


def check(desc, cond):
    global ok
    assert cond, desc
    ok += 1
    print("  PASS  %s" % desc)


# 1. success: a cut, then a restore that removes the table and puts the DNS files back.
st = fresh_state()
assert islandd.cutover(cfg, st, log, "test cut 1", {"t": 1}, "manual", True) is True
check("cutover applied the ruleset through the shim", loaded())
check("cutover rewrote resolv.conf to the inside resolver", "10.20.0.2" in open(RESOLV).read())
check("cutover wrote the island hosts block", "db.branch.example" in open(HOSTS).read())
assert islandd.restore(cfg, st, log, who="operator") is True
st = islandd.State(cfg)
check("restore removed the table", not loaded())
check("restore put resolv.conf back", open(RESOLV).read().strip() == "nameserver 8.8.8.8")
check("restore removed the hosts block", "db.branch.example" not in open(HOSTS).read())
check("state says not cut, phase returned", st.d["cut"] is False and st.d.get("phase") == "returned")
last = [e for e in events() if e["event"] == "restore"][-1]
check("the restore was logged with nft rc 0", last["evidence"]["nft_delete_table"]["rc"] == 0)

# 2. a second restore, when the table is already gone: nft fails, the daemon says so, state is clean.
st = fresh_state()
st.d["cut"] = True
st.save()
rc = islandd.restore(cfg, st, log, who="operator")
st = islandd.State(cfg)
check("a restore with no table reports the nft failure instead of claiming success", rc is False)
check("a failed nft delete still leaves the state not cut", st.d["cut"] is False)
check("the failed delete is recorded, not swallowed", [e for e in events() if e["event"] == "restore"][-1]["evidence"]["nft_delete_table"]["rc"] != 0)

# 3. restore puts the DNS files back even when nft itself fails: the files must not stay island-shaped.
st = fresh_state()
assert islandd.cutover(cfg, st, log, "test cut before a failing restore", {"t": 3}, "manual", True) is True
open(os.path.join(T, "fail-delete"), "w").close()
with open(RESOLV, "w") as f:
    f.write("nameserver 10.20.0.2\n")
rc = islandd.restore(cfg, st, log, who="operator")
check("a restore whose nft delete fails still puts resolv.conf back from the cutover backup",
      open(RESOLV).read().strip() == "nameserver 8.8.8.8")
check("and it reports the failure rather than a clean restore", rc is False)
os.remove(os.path.join(T, "fail-delete"))
st = fresh_state()

# 4. timeout: with auto_restore_minutes set, the cutover schedules a timer and says so.
cfg["auto_restore_minutes"] = 5
st = fresh_state()
islandd.cutover(cfg, st, log, "test cut with a timer", {"t": 4}, "manual", True)
timers = open(os.path.join(T, "timers.log")).read() if os.path.exists(os.path.join(T, "timers.log")) else ""
check("a timed restore asks systemd for a timer", "--on-active=5m" in timers)
entry = [e for e in events() if e["event"] in ("cutover_applied", "cutover_dry_run")][-1]
check("the timer is recorded on the cutover entry with its rc", (entry.get("auto_restore") or {}).get("rc") == 0)
check("the timer entry says the cut is not yet verified", "Not yet verified" in (entry.get("note") or ""))
st = islandd.State(cfg)
cfg["auto_restore_minutes"] = 0
islandd.restore(cfg, st, log, who="operator")

# 5. a ruleset that will not load: no cut, no half-applied state, and a log entry that says aborted.
open(os.path.join(T, "fail-load"), "w").close()
st = fresh_state()
rc = islandd.cutover(cfg, st, log, "test cut that cannot load", {"t": 5}, "manual", True)
st = islandd.State(cfg)
check("a ruleset that will not load makes cutover return False", rc is False)
check("a ruleset that will not load leaves the state not cut", st.d["cut"] is False)
check("nothing was left loaded", not loaded())
failed = [e for e in events() if e["event"] == "cutover_failed"][-1]
check("the failure is logged with applied=False", failed.get("applied") is False)
check("a ruleset that will not load does not leave island DNS behind",
      open(RESOLV).read().strip() == "nameserver 8.8.8.8")
check("a ruleset that will not load does not leave the island hosts block behind",
      "db.branch.example" not in open(HOSTS).read())
check("the log says the DNS files were put back", bool((failed.get("evidence") or {}).get("dns_undone")))
os.remove(os.path.join(T, "fail-load"))

# 6. a daemon stop mid-cut does NOT silently restore: the cut stays and the log says it was left as is.
st = fresh_state()
islandd.cutover(cfg, st, log, "test cut before the daemon stops", {"t": 6}, "manual", True)
args = type("A", (), {"once": True})()
islandd.cmd_run(cfg, args)
st = islandd.State(cfg)
stop = [e for e in events() if e["event"] == "daemon_stop"][-1]
check("stopping the daemon leaves the cut in force", loaded())
check("the daemon_stop entry records that the cut was left as is", stop["evidence"]["cut_state_left_as_is"] is True)
check("the state still says cut after the stop", st.d["cut"] is True)
islandd.restore(cfg, st, log, who="operator")
check("an explicit restore after the stop still works", not loaded())

# 7. a hosts file with a byte that is not UTF-8 (a name in a comment, an editor's encoding): the restore
#    must still put the network back, must still record it, and must not leave the state saying "cut".
#    Before this case, strip_block() raised UnicodeDecodeError AFTER the nft table was already deleted, so
#    the state still said cut and the running daemon re-applied the cut on its next poll.
st = fresh_state()
islandd.cutover(cfg, st, log, "test cut before a non-UTF-8 hosts file", {"t": 7}, "manual", True)
with open(HOSTS, "ab") as f:
    f.write(b"# caf\xe9-router\n")
before = open(HOSTS, "rb").read()
rc = islandd.restore(cfg, st, log, who="operator")
st = islandd.State(cfg)
after = open(HOSTS, "rb").read()
check("a restore over a non-UTF-8 hosts file does not raise", rc is True)
check("it removed the island block", b"db.branch.example" not in after)
check("it left the file's own bytes alone", after == b"127.0.0.1 localhost\n# caf\xe9-router\n")
check("it put resolv.conf back", open(RESOLV).read().strip() == "nameserver 8.8.8.8")
check("the table is gone", not loaded())
check("the state says not cut, so no poll re-applies the cut", st.d["cut"] is False)
last = [e for e in events() if e["event"] == "restore"][-1]
check("the restore is in the log", last["evidence"]["nft_delete_table"]["rc"] == 0)
check("no DNS step is recorded as failed", not last["evidence"].get("dns_errors"))
with open(HOSTS, "wb") as f:
    f.write(b"127.0.0.1 localhost\n")

print("RESTORE PATHS OK: success, repeat, nft failure with file restore, timer, load failure, stop, non-UTF-8 hosts (%d checks)" % ok)
