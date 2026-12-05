#!/usr/bin/env python3
# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Tahsin · تحصين | Island daemon (islandd) v0.1 - prototype.

What it does: watches a few heuristic signals on a Linux host and, when armed,
runs a deterministic cutover: default-deny network egress and ingress except
the inside subnets you list, plus local DNS. Logs every decision with evidence.

What it does not do: it does not detect attacks reliably, prevent attacks, or
secure anything. Every trigger is a heuristic and is labelled as one. The
cutover is deterministic; the detection is not. It never stops or restarts
any service, makes no network calls, and starts DISARMED (dry-run only).

Python standard library only. Needs the nft binary and root to apply.
"""
import argparse, collections, hashlib, ipaddress, json, os, shutil, signal
import subprocess, sys, tempfile, time

VERSION = "0.1"
SIG = "Tahsin \u00b7 \u062a\u062d\u0635\u064a\u0646"   # signature: same form, same first position everywhere
TABLE = "tahsin_island"
HEUR_NOTE = ("Heuristic signal. It can be wrong in both directions. "
             "It is not detection of an attack.")

DEFAULTS = {
    "state_dir": "/var/lib/tahsin-island",
    "log_file": "/var/log/tahsin-island/decisions.jsonl",
    "proc_root": "/proc",
    "nft_bin": "nft",
    "systemd_run_bin": "systemd-run",
    "resolv_path": "/etc/resolv.conf",
    "hosts_path": "/etc/hosts",
    "poll_seconds": 5,
    "inside_cidrs": [],            # REQUIRED to cut over: local subnets that stay reachable (include admin)
    "allow_egress": [],            # hosts/CIDRs that are normal outbound for this host (used by triggers only)
    "local_resolver": "",          # IP of a local resolver; empty = do not touch resolv.conf
    "hosts_entries": [],           # ["10.0.0.5 db.example.internal"]
    "watched_files": [],           # integrity triggers
    "advisory_file": "",           # local file a human or another tool drops; daemon never fetches anything
    "auto_restore_minutes": 0,     # 0 = off. N = schedule `restore` N minutes after a real cutover
    "dry_run_cooldown_seconds": 300,
    "arm_default_hours": 24,
    "wrap": {                      # layer 2: ML-KEM-768 wrap of DEKs at cutover (needs python 'cryptography')
        "enabled": False,
        "pub_key": "",             # PUBLIC key file only. The private seed must never be on this host.
        "deks": [],                # [{"path": "/var/lib/app/archive.dek", "out": "/var/lib/app/archive.dek.wrapped"}]
    },
    "return_checks": [],           # commands (argv lists) that must all exit 0 before the network comes back
    "return_consecutive": 3,       # checks must pass this many times in a row
    "return_check_seconds": 60,
    "return_builtin_integrity": True,   # also require every baseline file to match its hash
    "triggers": {
        "egress_unlisted": {"enabled": True, "min_polls": 2},
        "beacon": {"enabled": True, "min_events": 6, "max_cv": 0.10},
        "volume": {"enabled": True, "warmup_polls": 24, "factor": 8.0,
                   "min_bytes_per_sec": 1000000, "sustain_polls": 3},
        "integrity": {"enabled": True},
        "advisory": {"enabled": True},
    },
}


def merge(a, b):
    out = dict(a)
    for k, v in b.items():
        out[k] = merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_cfg(path):
    cfg = DEFAULTS
    if path and os.path.exists(path):
        with open(path) as f:
            txt = "".join(l for l in f if not l.lstrip().startswith("//"))
        cfg = merge(DEFAULTS, json.loads(txt))
        cfg.pop("_tahsin", None)
    elif path:
        sys.exit("config not found: %s" % path)
    return cfg


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


# ---------------------------------------------------------------- log
class Log:
    """Append-only JSON lines. Each line carries the hash of the previous one.
    That exposes accidental edits. It does not stop someone with root."""
    def __init__(self, cfg):
        self.path = cfg["log_file"]
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.prev = "0" * 64
        self.seq = 0
        if os.path.exists(self.path):
            last = None
            with open(self.path) as f:
                for last in f:
                    pass
            if last:
                try:
                    j = json.loads(last)
                    self.prev, self.seq = j["hash"], j["seq"]
                except Exception:
                    pass

    def write(self, event, kind, evidence=None, **extra):
        self.seq += 1
        body = {"tahsin": SIG, "seq": self.seq, "ts": now(), "event": event, "kind": kind,
                "evidence": evidence or {}, "prev": self.prev}
        if kind == "heuristic":
            body["note"] = HEUR_NOTE
        body.update(extra)
        h = hashlib.sha256((self.prev + json.dumps(body, sort_keys=True)).encode()).hexdigest()
        body["hash"] = h
        self.prev = h
        ordered = dict([("tahsin", SIG)] + [(k, body[k]) for k in sorted(body) if k != "tahsin"])
        with open(self.path, "a") as f:
            f.write(json.dumps(ordered) + "\n")
        return body


# ---------------------------------------------------------------- state
class State:
    def __init__(self, cfg):
        self.dir = cfg["state_dir"]
        os.makedirs(self.dir, exist_ok=True)
        self.path = os.path.join(self.dir, "state.json")
        self.d = {"armed": False, "armed_until": 0, "armed_by": "", "cut": False,
                  "cut_at": "", "baseline": {}, "advisory_mtime": 0}
        if os.path.exists(self.path):
            with open(self.path) as f:
                self.d.update(json.load(f))

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.d, f, indent=1, sort_keys=True)
        os.replace(tmp, self.path)

    def is_armed(self):
        return bool(self.d["armed"]) and time.time() < self.d["armed_until"]


# ---------------------------------------------------------------- ruleset
def split_cidrs(items):
    v4, v6 = [], []
    for c in items:
        n = ipaddress.ip_network(c, strict=False)
        (v4 if n.version == 4 else v6).append(str(n))
    return v4, v6


def gen_ruleset(cfg):
    if not cfg["inside_cidrs"]:
        raise ValueError("inside_cidrs is empty. Refusing to generate a cutover: "
                         "that would cut you off from your own network and the tool cannot know your subnets.")
    v4, v6 = split_cidrs(cfg["inside_cidrs"])
    o = []
    o.append("# %s | islandd %s | island ruleset. Default-deny in both directions except inside subnets." % (SIG, VERSION))
    o.append("add table inet %s" % TABLE)
    o.append("delete table inet %s   # makes this file safe to load twice" % TABLE)
    o.append("table inet %s {" % TABLE)
    o.append("  # Inside subnets: the only addresses this host may talk to during the cut.")
    o.append("  set inside4 { type ipv4_addr; flags interval; %s}" %
             ("elements = { %s } " % ", ".join(v4) if v4 else ""))
    o.append("  set inside6 { type ipv6_addr; flags interval; %s}" %
             ("elements = { %s } " % ", ".join(v6) if v6 else ""))
    o.append("  chain input {")
    o.append("    type filter hook input priority -10; policy drop;")
    o.append("    iif lo accept                       # local services must still reach each other")
    o.append("    ct state invalid drop               # packets that belong to no connection")
    o.append("    ip saddr @inside4 accept            # inside hosts keep using this host (also replies from inside)")
    o.append("    ip6 saddr @inside6 accept           # same, IPv6")
    o.append("    ip6 saddr fe80::/10 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept  # IPv6 link neighbour discovery")
    o.append("    limit rate 3/minute log prefix \"island-in-drop: \"  # rate-limited log of what is blocked")
    o.append("  }")
    o.append("  chain output {")
    o.append("    type filter hook output priority -10; policy drop;")
    o.append("    oif lo accept                       # local services must still reach each other")
    o.append("    ip daddr @inside4 accept            # inside only")
    o.append("    ip6 daddr @inside6 accept           # inside only, IPv6")
    o.append("    ip6 daddr { fe80::/10, ff02::/16 } icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } accept  # IPv6 link neighbour discovery")
    o.append("    limit rate 3/minute log prefix \"island-out-drop: \"  # rate-limited log of what is blocked")
    o.append("  }")
    o.append("  chain forward {")
    o.append("    type filter hook forward priority -10; policy drop;  # this host does not route for others")
    o.append("  }")
    o.append("}")
    o.append("# Note: there is no blanket 'established' accept. Connections that were already open to")
    o.append("# outside addresses stop passing packets too. Their sockets time out on their own.")
    return "\n".join(o) + "\n"


MARK_B, MARK_E = "# BEGIN Tahsin-island", "# END Tahsin-island"


def dns_plan(cfg):
    plan = []
    if cfg["local_resolver"]:
        ipaddress.ip_address(cfg["local_resolver"])
        plan.append(("resolv", cfg["resolv_path"], "nameserver %s\n" % cfg["local_resolver"]))
    if cfg["hosts_entries"]:
        block = MARK_B + "\n" + "\n".join(cfg["hosts_entries"]) + "\n" + MARK_E + "\n"
        plan.append(("hosts", cfg["hosts_path"], block))
    return plan


# ---------------------------------------------------------------- nft + cutover
def run_nft(cfg, args, stdin=None):
    p = subprocess.run([cfg["nft_bin"]] + args, capture_output=True, text=True, input=stdin)
    return p.returncode, (p.stdout + p.stderr).strip()


def cutover(cfg, st, log, reason, evidence, kind, apply):
    """Deterministic. apply=False prints and logs the plan only."""
    rules = gen_ruleset(cfg)
    plan = dns_plan(cfg)
    sha = hashlib.sha256(rules.encode()).hexdigest()
    rule_path = os.path.join(st.dir, "island.nft" if apply else "last-dryrun.nft")
    with open(rule_path, "w") as f:
        f.write(rules)
    wplan = wrap_plan(cfg)
    ev = {"wrap_plan": wplan, "reason": reason, "trigger_evidence": evidence, "ruleset_file": rule_path, "ruleset_sha256": sha,
          "dns_changes": [{"what": w, "path": p, "content": c} for w, p, c in plan]}
    if not apply:
        log.write("cutover_dry_run", "deterministic", ev, mode="dry-run", applied=False, trigger_kind=kind)
        st.d["last_dry_run"] = {"ts": now(), "reason": reason, "ruleset_sha256": sha, "trigger_kind": kind}
        st.save()
        print("DRY RUN: nothing was applied. Rules that would be loaded:\n")
        print(rules)
        for w, p, c in plan:
            print("Would change %s (%s) to:\n%s" % (w, p, c))
        for x in wplan:
            print("Would wrap DEK %s -> %s (ML-KEM-768), then overwrite and delete the plaintext DEK." % (x["path"], x["out"]))
        return False
    rc, out = run_nft(cfg, ["-c", "-f", rule_path])
    if rc != 0:
        log.write("cutover_aborted", "deterministic", dict(ev, nft_check_output=out), applied=False,
                  note="nft check failed, nothing was changed")
        print("ABORTED: nft rejected the ruleset, nothing changed:\n" + out)
        return False
    backups = {}
    for w, p, c in plan:
        bk = os.path.join(st.dir, w + ".backup")
        if os.path.exists(p) and not os.path.exists(bk):
            shutil.copy2(p, bk)
        backups[w] = bk if os.path.exists(bk) else ""
    rc, out = run_nft(cfg, ["-f", rule_path])
    if rc != 0:
        log.write("cutover_failed", "deterministic", dict(ev, nft_output=out), applied=False)
        print("FAILED: " + out)
        return False
    for w, p, c in plan:
        if w == "resolv":
            with open(p, "w") as f:
                f.write(c)
        else:
            txt = open(p).read() if os.path.exists(p) else ""
            txt = strip_block(txt)
            with open(p, "w") as f:
                f.write(txt + ("" if txt.endswith("\n") or not txt else "\n") + c)
    st.d.update({"cut": True, "cut_at": now(), "backups": backups, "return_ok": 0})
    st.save()
    wrapped = run_wrap(cfg, log)
    if cfg["wrap"]["enabled"]:
        wrap_complete = bool(wrapped) and all(x.get("wrap_complete") for x in wrapped)
    else:
        wrap_complete = True
    ev["wrap_complete"] = wrap_complete
    timer = None
    if cfg["auto_restore_minutes"] > 0:
        me = os.path.abspath(sys.argv[0])
        rc2, out2 = subprocess.run([cfg["systemd_run_bin"], "--on-active=%dm" % cfg["auto_restore_minutes"],
                                    "--unit=tahsin-island-restore", sys.executable, me, "--config",
                                    ARGS_CONFIG, "restore"], capture_output=True, text=True).returncode, ""
        timer = {"minutes": cfg["auto_restore_minutes"], "rc": rc2}
    log.write("cutover_applied", "deterministic", ev, mode="armed", applied=True, trigger_kind=kind,
              auto_restore=timer, wrapped=wrapped, wrap_complete=wrap_complete)
    st.d["last_cutover"] = {"ts": st.d["cut_at"], "reason": reason, "trigger_kind": kind,
                            "heuristic": kind not in ("manual", "operator", "library"),
                            "trigger_evidence": evidence, "ruleset_sha256": sha,
                            "dns_changes": [{"what": w, "path": p} for w, p, c in plan],
                            "wrapped": [{k: x.get(k) for k in ("dek", "wrapped_file", "error", "skipped", "replaced_existing", "wrap_complete")} for x in wrapped],
                            "wrap_complete": wrap_complete,
                            "inside_cidrs": cfg["inside_cidrs"]}
    st.d["last_transition"] = {"to": "cut", "ts": st.d["cut_at"], "why": reason}
    st.save()
    print("CUTOVER APPLIED. Restore with: islandd restore")
    if not wrap_complete:
        print("WARNING: layer 2 did not complete for at least one DEK. The network cut stands, but a key "
              "listed for wrapping is not wrapped. See wrap.deks in status.json and the dek_wrap log entry.")
    return True


def wrap_plan(cfg):
    w = cfg["wrap"]
    if not w["enabled"]:
        return []
    if not w["pub_key"] or not os.path.exists(w["pub_key"]):
        raise ValueError("wrap.enabled but wrap.pub_key is missing")
    return [{"path": d["path"], "out": d["out"]} for d in w["deks"]]


def run_wrap(cfg, log):
    """Layer 2. Never raises: a wrap failure must not undo the network cut. Each DEK is logged."""
    res = []
    if not cfg["wrap"]["enabled"]:
        return res
    try:
        import islandwrap
    except Exception as e:
        log.write("wrap_unavailable", "deterministic", {"error": str(e)})
        return res
    for d in cfg["wrap"]["deks"]:
        try:
            if not os.path.exists(d["path"]):
                # Two different states used to collapse into one "skipped" line: a DEK that is
                # already wrapped (fine) and a DEK that is nowhere (a failure layer 2 must report).
                prev, unreadable = None, ""
                if os.path.exists(d["out"]):
                    try:
                        prev = json.load(open(d["out"]))
                    except BaseException as e:
                        unreadable = str(e)[:120]
                if isinstance(prev, dict) and prev.get("kem_ct"):
                    res.append({"dek": d["path"], "skipped": "plaintext not on host; an existing wrapped record is valid",
                                "wrapped_file": d["out"], "pub_sha256": prev.get("pub_sha256"),
                                "checked": "wrapped file parsed and carries a kem_ct", "wrap_complete": True})
                else:
                    res.append({"dek": d["path"], "error": "plaintext DEK absent and no valid wrapped record" +
                                (" (wrapped file unreadable: %s)" % unreadable if unreadable else ""),
                                "wrapped_file": d["out"], "wrap_complete": False})
                continue
            # The plaintext is on the host, so it gets wrapped now, every time. A wrapped file left
            # from an earlier cutover is replaced, so a key returned by an offline unwrap is never
            # left in the clear behind a stale record.
            existed = os.path.exists(d["out"])
            prev_ct = ""
            if existed:
                try:
                    prev_ct = (json.load(open(d["out"])) or {}).get("kem_ct", "") or ""
                except BaseException:
                    prev_ct = ""
            r = islandwrap.wrap_file(cfg["wrap"]["pub_key"], d["path"], d["out"])
            r["wrap_complete"] = True
            if existed:
                r["replaced_existing"] = True
                r["previous_kem_ct"] = prev_ct[:16]
            res.append(r)
        except BaseException as e:
            res.append({"dek": d["path"], "error": str(e)[:200], "wrap_complete": False})
    complete = (all(x.get("wrap_complete") for x in res) if res else True)
    log.write("dek_wrap", "deterministic", {"results": res, "complete": complete, "kem": "ML-KEM-768",
              "private_key_on_host": False,
              "limit": "protects wrapped DEKs only. The working set stays readable to the host."})
    return res


def return_ready(cfg, st):
    """All configured checks pass. No checks configured means no automatic return."""
    results = []
    if not cfg["return_checks"]:
        return False, [{"check": "none configured", "ok": False}]
    ok = True
    if cfg["return_builtin_integrity"]:
        bad = [p for p, want in st.d["baseline"].items()
               if not os.path.exists(p) or sha256_file(p) != want]
        results.append({"check": "baseline files match", "ok": not bad, "bad": bad})
        ok = ok and not bad
    for cmd in cfg["return_checks"]:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            good = r.returncode == 0
            results.append({"check": cmd, "ok": good, "rc": r.returncode, "out": (r.stdout + r.stderr)[-200:]})
        except Exception as e:
            good = False
            results.append({"check": cmd, "ok": False, "error": str(e)[:150]})
        ok = ok and good
    return ok, results


def strip_block(txt):
    if MARK_B not in txt:
        return txt
    out, skip = [], False
    for line in txt.splitlines(True):
        if line.startswith(MARK_B):
            skip = True
            continue
        if line.startswith(MARK_E):
            skip = False
            continue
        if not skip:
            out.append(line)
    return "".join(out)


def restore(cfg, st, log, who="operator"):
    rc, out = run_nft(cfg, ["delete", "table", "inet", TABLE])
    steps = {"nft_delete_table": {"rc": rc, "out": out}}
    for w, p in (("resolv", cfg["resolv_path"]), ("hosts", cfg["hosts_path"])):
        bk = os.path.join(st.dir, w + ".backup")
        if w == "hosts" and os.path.exists(p):
            txt = strip_block(open(p).read())
            with open(p, "w") as f:
                f.write(txt)
            steps["hosts"] = "island block removed"
        elif os.path.exists(bk):
            shutil.copy2(bk, p)
            os.remove(bk)
            steps[w] = "restored from backup"
        for b in (os.path.join(st.dir, w + ".backup"),):
            if w == "hosts" and os.path.exists(b):
                os.remove(b)
    st.d.update({"cut": False, "cut_at": ""})
    st.d["last_return"] = {"ts": now(), "by": who, "gated_by_checks": who == "auto-return-on-checks",
                           "nft_rc": rc}
    st.d["last_transition"] = {"to": "restored", "ts": now(), "why": who}
    st.save()
    log.write("restore", "operator", steps, by=who)
    print("RESTORED." + ("" if rc == 0 else " (nft said: %s; table may already be absent)" % out))
    return rc == 0


# ---------------------------------------------------------------- signals (all heuristic)
def hex_ip(h):
    if len(h) == 8:
        return str(ipaddress.IPv4Address(bytes.fromhex(h)[::-1]))
    b = bytes.fromhex(h)
    b = b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4))
    a = ipaddress.IPv6Address(b)
    return str(a.ipv4_mapped or a)


def read_conns(proc_root):
    out = []
    for fn in ("net/tcp", "net/tcp6"):
        p = os.path.join(proc_root, fn)
        if not os.path.exists(p):
            continue
        for line in open(p).read().splitlines()[1:]:
            f = line.split()
            if len(f) < 4 or f[3] != "01":
                continue
            ip, port = f[2].split(":")
            out.append((hex_ip(ip), int(port, 16)))
    return out


def nets(items):
    return [ipaddress.ip_network(i, strict=False) for i in items]


def in_nets(ip, ns):
    a = ipaddress.ip_address(ip)
    return any(a.version == n.version and a in n for n in ns)


def tx_bytes(proc_root):
    p = os.path.join(proc_root, "net/dev")
    tot = 0
    if not os.path.exists(p):
        return None
    for line in open(p).read().splitlines()[2:]:
        name, _, rest = line.partition(":")
        if name.strip() == "lo":
            continue
        tot += int(rest.split()[8])
    return tot


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class Watcher:
    def __init__(self, cfg, st):
        self.cfg, self.st = cfg, st
        self.inside = nets(cfg["inside_cidrs"])
        self.allow = nets(cfg["allow_egress"])
        self.seen_polls = collections.Counter()
        self.prev_conns = set()
        self.appear = collections.defaultdict(list)
        self.last_tx, self.last_t = None, None
        self.base, self.n_rate, self.over = None, 0, 0
        self.flagged = set()

    def poll(self, t=None):
        t = t if t is not None else time.time()
        c = self.cfg["triggers"]
        f = []
        conns = set(read_conns(self.cfg["proc_root"]))
        outside = {x for x in conns if not x[0].startswith("127.") and x[0] != "::1"
                   and not in_nets(x[0], self.inside)}
        unlisted = {x for x in outside if not in_nets(x[0], self.allow)}
        if c["egress_unlisted"]["enabled"]:
            for x in unlisted:
                self.seen_polls[x] += 1
                if self.seen_polls[x] >= c["egress_unlisted"]["min_polls"] and ("e", x) not in self.flagged:
                    self.flagged.add(("e", x))
                    f.append(("egress_unlisted", {"remote": "%s:%d" % x, "consecutive_polls": self.seen_polls[x],
                              "meaning": "established TCP connection to an address not on allow_egress or inside_cidrs"}))
            for x in list(self.seen_polls):
                if x not in unlisted:
                    del self.seen_polls[x]
        if c["beacon"]["enabled"]:
            for x in unlisted:
                if x not in self.prev_conns:
                    ev = self.appear[x]
                    ev.append(t)
                    del ev[:-12]
                    n = c["beacon"]["min_events"]
                    if len(ev) >= n:
                        iv = [b - a for a, b in zip(ev, ev[1:])]
                        m = sum(iv) / len(iv)
                        sd = (sum((v - m) ** 2 for v in iv) / len(iv)) ** 0.5
                        if m >= 2 * self.cfg["poll_seconds"] * 0.5 and m > 0 and sd / m <= c["beacon"]["max_cv"] \
                                and ("b", x) not in self.flagged:
                            self.flagged.add(("b", x))
                            f.append(("beacon", {"remote": "%s:%d" % x, "events": len(ev),
                                      "mean_interval_s": round(m, 2), "cv": round(sd / m, 3),
                                      "limit": "polling cannot see connections shorter than poll_seconds; "
                                               "regular legitimate jobs look the same"}))
        self.prev_conns = unlisted
        if c["volume"]["enabled"]:
            tx = tx_bytes(self.cfg["proc_root"])
            if tx is not None and self.last_tx is not None and t > self.last_t:
                rate = max(0, tx - self.last_tx) / (t - self.last_t)
                v = c["volume"]
                if self.n_rate < v["warmup_polls"]:
                    self.base = rate if self.base is None else self.base * 0.9 + rate * 0.1
                    self.n_rate += 1
                else:
                    if rate > v["min_bytes_per_sec"] and rate > v["factor"] * max(self.base, 1):
                        self.over += 1
                        if self.over >= v["sustain_polls"] and "v" not in self.flagged:
                            self.flagged.add("v")
                            f.append(("volume", {"bytes_per_sec": int(rate), "baseline_bytes_per_sec": int(self.base),
                                      "factor": v["factor"], "sustained_polls": self.over,
                                      "limit": "baseline is a moving average of this host's own past; a backup job trips it"}))
                    else:
                        self.over = 0
                        self.base = self.base * 0.95 + rate * 0.05
            self.last_tx, self.last_t = tx, t
        if c["integrity"]["enabled"]:
            for p, want in self.st.d["baseline"].items():
                got = sha256_file(p) if os.path.exists(p) else "MISSING"
                if got != want and ("i", p) not in self.flagged:
                    self.flagged.add(("i", p))
                    f.append(("integrity", {"file": p, "expected_sha256": want, "found": got,
                              "limit": "a legitimate update changes the hash too; re-run `baseline` after planned changes"}))
        if c["advisory"]["enabled"] and self.cfg["advisory_file"] and os.path.exists(self.cfg["advisory_file"]):
            m = os.stat(self.cfg["advisory_file"]).st_mtime
            if m > self.st.d["advisory_mtime"]:
                self.st.d["advisory_mtime"] = m
                self.st.save()
                for line in open(self.cfg["advisory_file"]).read().splitlines():
                    if line.startswith("ISLAND:"):
                        f.append(("advisory", {"file": self.cfg["advisory_file"], "line": line[:300],
                                  "limit": "content comes from whoever writes the file; the daemon never fetches it"}))
                        break
        return f


# ---------------------------------------------------------------- commands
ARGS_CONFIG = ""


def write_status(cfg, st, log=None, extra=None):
    """The one file the status page reads. Facts only. Anything the daemon cannot check says so."""
    nft_path = shutil.which(cfg["nft_bin"])
    root = os.geteuid() == 0
    table = None
    if nft_path and root:
        table = run_nft(cfg, ["list", "table", "inet", TABLE])[0] == 0
    wrap = {"enabled": cfg["wrap"]["enabled"], "kem": "ML-KEM-768", "deks": [],
            "last_wrap_complete": (st.d.get("last_cutover") or {}).get("wrap_complete"),
            "pub_sha256": None,
            "private_half_off_host": "not verifiable by the daemon: it never sees the private key and cannot prove where it is"}
    pk = cfg["wrap"]["pub_key"]
    if pk and os.path.exists(pk):
        wrap["pub_sha256"] = hashlib.sha256(open(pk, "rb").read()).hexdigest()
    for d in cfg["wrap"]["deks"]:
        wrap["deks"].append({"path": d["path"], "plaintext_present": os.path.exists(d["path"]),
                             "wrapped_present": os.path.exists(d["out"])})
    d = {"tahsin": SIG, "version": VERSION, "ts": now(), "ts_epoch": time.time(),
         "poll_seconds": cfg["poll_seconds"], "pid": os.getpid(),
         "mode": "cut" if st.d["cut"] else ("armed" if st.is_armed() else "dry-run"),
         "armed": st.is_armed(), "armed_until": st.d["armed_until"], "armed_by": st.d.get("armed_by", ""),
         "cut": st.d["cut"], "cut_at": st.d["cut_at"],
         "last_transition": st.d.get("last_transition"), "last_cutover": st.d.get("last_cutover"),
         "last_return": st.d.get("last_return"), "last_dry_run": st.d.get("last_dry_run"),
         "return_gate": {"kind": "checks" if cfg["return_checks"] else "manual-only",
                         "configured_checks": len(cfg["return_checks"]), "needed_consecutive": cfg["return_consecutive"],
                         "state": st.d.get("return"), "never_on_a_timer": True},
         "wrap": wrap,
         "host_facts": {"nft_found": nft_path, "root": root, "table_loaded_now": table,
                        "table_note": "null = not checked (needs root and a real nft)"},
         "log": {"entries": log.seq if log else None, "head_hash": log.prev if log else None},
         "triggers_enabled": [k for k, v in cfg["triggers"].items() if v["enabled"]],
         "notice": "Triggers are heuristics. The cutover is deterministic. Detection is not reliable."}
    d.update(extra or {})
    tmp = os.path.join(st.dir, "status.json.tmp")
    with open(tmp, "w") as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, os.path.join(st.dir, "status.json"))


def handle(cfg, st, log, trig, ev, last_dry):
    log.write("trigger_fired", "heuristic" if trig != "manual" else "operator", ev, trigger=trig)
    if st.d["cut"]:
        log.write("already_cut", "deterministic", {"trigger": trig})
        return last_dry
    if st.is_armed():
        cutover(cfg, st, log, "trigger:" + trig, ev, trig, True)
    elif time.time() - last_dry >= cfg["dry_run_cooldown_seconds"]:
        cutover(cfg, st, log, "trigger:" + trig, ev, trig, False)
        return time.time()
    return last_dry


def cmd_run(cfg, args):
    st, log = State(cfg), Log(cfg)
    w = Watcher(cfg, st)
    log.write("daemon_start", "operator", {"version": VERSION, "armed": st.is_armed(),
              "inside_cidrs": cfg["inside_cidrs"]}, mode="armed" if st.is_armed() else "dry-run")
    stop = []
    signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
    signal.signal(signal.SIGINT, lambda *a: stop.append(1))
    last_dry = 0
    last_ret = 0
    manual = os.path.join(st.dir, "manual.trigger")
    while not stop:
        st.d.update({k: v for k, v in State(cfg).d.items() if k in ("armed", "armed_until", "armed_by", "cut", "baseline", "last_transition", "last_cutover", "last_return", "return", "last_dry_run")})
        for trig, ev in w.poll():
            last_dry = handle(cfg, st, log, trig, ev, last_dry)
        if os.path.exists(manual):
            ev = {"reason": open(manual).read().strip()[:300]}
            os.remove(manual)
            last_dry = handle(cfg, st, log, "manual", ev, last_dry)
        if st.d["cut"] and time.time() - last_ret >= cfg["return_check_seconds"]:
            last_ret = time.time()
            ok, res = return_ready(cfg, st)
            st.d["return_ok"] = st.d.get("return_ok", 0) + 1 if ok else 0
            st.d["return"] = {"last_checked": now(), "last_ok": ok, "consecutive": st.d["return_ok"],
                              "needed": cfg["return_consecutive"],
                              "results": [{"check": r.get("check"), "ok": r.get("ok")} for r in res]}
            log.write("return_check", "deterministic", {"results": res, "consecutive_passes": st.d["return_ok"],
                      "needed": cfg["return_consecutive"]}, passed=ok)
            if ok and st.d["return_ok"] >= cfg["return_consecutive"]:
                log.write("return_decision", "deterministic",
                          {"basis": "configured checks passed consecutively", "not_basis": "elapsed time"})
                restore(cfg, st, log, who="auto-return-on-checks")
            st.save()
        write_status(cfg, st, log)
        if args.once:
            break
        time.sleep(cfg["poll_seconds"])
    log.write("daemon_stop", "operator", {"cut_state_left_as_is": st.d["cut"]})


def need_confirm(args, what):
    if not args.yes:
        sys.exit("%s needs --yes. Read what it does first (use dry-run)." % what)


def main():
    global ARGS_CONFIG
    ap = argparse.ArgumentParser(prog="islandd", description=__doc__.split("\n")[0])
    ap.add_argument("--config", default="/etc/tahsin-island/config.json")
    sp = ap.add_subparsers(dest="cmd", required=True)
    r = sp.add_parser("run", help="watch (default DISARMED)")
    r.add_argument("--once", action="store_true", help="one poll then exit (testing)")
    sp.add_parser("dry-run", help="print the rules a cutover would apply; apply nothing")
    sp.add_parser("status")
    a = sp.add_parser("arm", help="allow real cutovers for a limited time")
    a.add_argument("--hours", type=float)
    a.add_argument("--permanent", action="store_true", help="no expiry: automatic end to end until disarmed")
    a.add_argument("--yes", action="store_true")
    sp.add_parser("disarm")
    t = sp.add_parser("trigger", help="manual trigger; handled by the running daemon")
    t.add_argument("--reason", default="manual")
    c = sp.add_parser("cutover", help="run the cutover now; needs the host to be armed")
    c.add_argument("--yes", action="store_true")
    c.add_argument("--reason", default="manual cutover")
    sp.add_parser("restore", help="one command: remove rules, restore DNS files")
    sp.add_parser("baseline", help="record hashes of watched_files")
    sp.add_parser("check", help="validate config")
    sp.add_parser("verify-log", help="check the hash chain of the decision log")
    args = ap.parse_args()
    if args.cmd != "run":
        print("%s | islandd %s | %s" % (SIG, VERSION, args.cmd))
    ARGS_CONFIG = args.config
    cfg = load_cfg(args.config)
    if args.cmd == "run":
        return cmd_run(cfg, args)
    st, log = (None, None) if args.cmd == "check" else (State(cfg), Log(cfg))
    if args.cmd == "dry-run":
        cutover(cfg, st, log, "operator dry-run", {}, "operator", False)
    elif args.cmd == "status":
        print(json.dumps({"mode": "armed" if st.is_armed() else "dry-run", "cut": st.d["cut"],
                          "cut_at": st.d["cut_at"], "armed_until": st.d["armed_until"],
                          "watched": list(st.d["baseline"])}, indent=1))
    elif args.cmd == "arm":
        need_confirm(args, "arm")
        h = args.hours or cfg["arm_default_hours"]
        until = 4102444800 if args.permanent else time.time() + h * 3600
        st.d.update({"armed": True, "armed_until": until, "armed_by": os.environ.get("USER", "?")})
        st.save()
        st.d["last_transition"] = {"to": "armed", "ts": now(), "why": "operator armed"}
        st.save()
        log.write("armed", "operator", {"hours": "permanent" if args.permanent else h, "by": st.d["armed_by"]})
        print("ARMED %s. Triggers can now apply a real cutover with no further human step." %
              ("with no expiry" if args.permanent else "for %s hours" % h))
    elif args.cmd == "disarm":
        st.d.update({"armed": False, "armed_until": 0})
        st.save()
        st.d["last_transition"] = {"to": "dry-run", "ts": now(), "why": "operator disarmed"}
        st.save()
        log.write("disarmed", "operator", {})
        print("Disarmed. Back to dry-run.")
    elif args.cmd == "trigger":
        with open(os.path.join(st.dir, "manual.trigger"), "w") as f:
            f.write(args.reason)
        log.write("manual_trigger_requested", "operator", {"reason": args.reason})
        print("Manual trigger queued for the running daemon.")
    elif args.cmd == "cutover":
        need_confirm(args, "cutover")
        if not st.is_armed():
            log.write("cutover_refused", "deterministic", {"why": "not armed"})
            sys.exit("REFUSED: not armed. Default is dry-run. Run `islandd arm --yes` first, or use dry-run.")
        cutover(cfg, st, log, args.reason, {}, "manual", True)
    elif args.cmd == "restore":
        restore(cfg, st, log)
    elif args.cmd == "baseline":
        st.d["baseline"] = {p: sha256_file(p) for p in cfg["watched_files"] if os.path.exists(p)}
        st.save()
        log.write("baseline_recorded", "operator", {"files": list(st.d["baseline"])})
        print("Baseline recorded for %d file(s)." % len(st.d["baseline"]))
    elif args.cmd == "verify-log":
        prev, n = "0" * 64, 0
        for line in open(cfg["log_file"]):
            j = json.loads(line)
            h = j.pop("hash")
            if j["prev"] != prev or hashlib.sha256((prev + json.dumps(j, sort_keys=True)).encode()).hexdigest() != h:
                sys.exit("LOG CHAIN BROKEN at seq %s" % j["seq"])
            prev, n = h, n + 1
        print("log chain intact: %d entries (detects edits and deletions in the middle, not a root user rewriting everything)" % n)
    elif args.cmd == "check":
        probs = []
        if not cfg["inside_cidrs"]:
            probs.append("inside_cidrs is empty: a cutover will be refused.")
        for k in ("inside_cidrs", "allow_egress"):
            for x in cfg[k]:
                try:
                    ipaddress.ip_network(x, strict=False)
                except ValueError:
                    probs.append("%s: bad network %r" % (k, x))
        if cfg["local_resolver"]:
            try:
                ipaddress.ip_address(cfg["local_resolver"])
            except ValueError:
                probs.append("local_resolver is not an IP")
        if shutil.which(cfg["nft_bin"]) is None:
            probs.append("nft binary not found: a real cutover is impossible on this host")
        if os.geteuid() != 0:
            probs.append("not root: a real cutover needs root")
        print("\n".join(probs) if probs else "config OK")
        sys.exit(1 if probs else 0)
    if args.cmd not in ("verify-log", "status"):
        write_status(cfg, st, log)


# ---------------------------------------------------------------- library entry point
class Island:
    """Stable embedding API. Import islandd and use this; the CLI is a thin wrapper over the same functions.

        isl = Island({"inside_cidrs": ["10.0.0.0/24"], "state_dir": "/var/lib/x", "log_file": "/var/log/x/d.jsonl"})
        print(isl.rules())          # the exact nft ruleset, as text. Applies nothing.
        isl.dry_run()               # logs and prints the plan. Applies nothing.
        findings = isl.poll()       # [(trigger_name, evidence_dict), ...]  all heuristic
        isl.arm(hours=24)           # explicit opt-in; default state is disarmed
        isl.cutover("my reason")    # applies only if armed, else returns False and logs a refusal
        isl.restore()               # always allowed
        isl.status()                # dict

    Nothing here starts threads, opens sockets or calls services. You own the loop and the scheduling.
    """
    def __init__(self, config=None):
        self.cfg = merge(DEFAULTS, config or {})
        self.state, self.log = State(self.cfg), Log(self.cfg)
        self.watcher = Watcher(self.cfg, self.state)

    def rules(self):
        return gen_ruleset(self.cfg)

    def dry_run(self, reason="library dry-run"):
        return cutover(self.cfg, self.state, self.log, reason, {}, "library", False)

    def poll(self):
        return self.watcher.poll()

    def arm(self, hours=None, permanent=False):
        h = hours or self.cfg["arm_default_hours"]
        self.state.d.update({"armed": True, "armed_by": "library",
                             "armed_until": 4102444800 if permanent else time.time() + h * 3600})
        self.state.save()
        self.log.write("armed", "operator", {"hours": "permanent" if permanent else h, "by": "library"})

    def disarm(self):
        self.state.d.update({"armed": False, "armed_until": 0})
        self.state.save()
        self.log.write("disarmed", "operator", {})

    def cutover(self, reason="library cutover"):
        if not self.state.is_armed():
            self.log.write("cutover_refused", "deterministic", {"why": "not armed"})
            return False
        return cutover(self.cfg, self.state, self.log, reason, {}, "library", True)

    def restore(self):
        return restore(self.cfg, self.state, self.log, who="library")

    def status(self):
        return {"mode": "armed" if self.state.is_armed() else "dry-run", "cut": self.state.d["cut"],
                "cut_at": self.state.d["cut_at"]}


if __name__ == "__main__":
    main()
