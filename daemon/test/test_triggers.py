"""Unit tests for the beacon and volume heuristics, with synthetic /proc fixtures."""
import os, sys, tempfile, copy
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import islandd
T = tempfile.mkdtemp(); os.makedirs(T + "/net")
def tcp(rows):
    open(T + "/net/tcp", "w").write("hdr\n" + "".join("0: 0A14000A:9C40 %s 01 x\n" % r for r in rows))
def dev(tx): open(T + "/net/dev", "w").write("h\nh\n lo: 0 0 0 0 0 0 0 0 5 0 0 0 0 0 0 0\neth0: 0 0 0 0 0 0 0 0 %d 0 0 0 0 0 0 0\n" % tx)
cfg = islandd.merge(islandd.DEFAULTS, {"state_dir": T + "/s", "log_file": T + "/s/l", "proc_root": T, "poll_seconds": 5,
      "inside_cidrs": ["10.20.0.0/24"], "triggers": {"egress_unlisted": {"enabled": False}}})
st = islandd.State(cfg)
# beacon: connection appears every 60s exactly, 7 times
w = islandd.Watcher(cfg, st); fired = []
t = 1000.0
for i in range(8):
    tcp(["097100CB:01BB"]); fired += w.poll(t); t += 5
    tcp([]); fired += w.poll(t); t += 55
print("beacon regular 60s:", [f[0] for f in fired])
assert any(f[0] == "beacon" for f in fired)
# jittery intervals must NOT fire
w = islandd.Watcher(cfg, st); fired = []; t = 0.0
for g in [20, 90, 35, 140, 25, 70, 200, 45]:
    tcp(["097100CB:01BB"]); fired += w.poll(t); t += 5; tcp([]); fired += w.poll(t); t += g
print("beacon irregular:", [f[0] for f in fired]); assert not fired
# volume
cfg2 = copy.deepcopy(cfg); cfg2["triggers"]["beacon"]["enabled"] = False
w = islandd.Watcher(cfg2, st); fired = []; tx = 0; t = 0.0
for i in range(30): tx += 5 * 20000; dev(tx); fired += w.poll(t); t += 5   # ~20 KB/s baseline
print("volume baseline phase:", fired); assert not fired
for i in range(4): tx += 5 * 20000000; dev(tx); fired += w.poll(t); t += 5   # 20 MB/s
print("volume spike:", [(f[0], f[1]["bytes_per_sec"]) for f in fired]); assert fired and fired[0][0] == "volume"
print("ALL OK")
