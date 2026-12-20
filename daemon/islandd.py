#!/usr/bin/env python3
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
import errno, socket, struct, subprocess, sys, tempfile, time, traceback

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
        "pub_sha256": "",          # REQUIRED to wrap: expected sha256 of the public key file (from `islandwrap keygen`, recorded OFF this host). FILL_IN
        "deks": [],                # [{"path": "/var/lib/app/archive.dek", "out": "/var/lib/app/archive.dek.wrapped"}]
    },
    "probes_enabled": True,        # packet-level cut test. Off = "listing only" in the log and on the page
    "probe_resolvers": True,       # default probe target: the resolver(s) in resolv.conf, the host's own configured egress path. Nothing public is hardcoded
    "probe_gateway": False,        # also query the default gateway on UDP 53 (from the route table)
    "cut_probes": [],              # operator canaries, e.g. {"kind":"tcp","host":"10.9.9.9","port":443}. kinds: dns, tcp, cmd (argv list, exit 0 = answered). FILL_IN if you want one
    "probe_baseline_minutes": 30,  # how often the daemon re-checks that probes answer while NOT cut
    "probe_baseline_max_age_minutes": 120,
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
    cfg = dict(cfg, return_consecutive=max(1, int(cfg["return_consecutive"])))   # at least one pass is always required
    return cfg


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


# ---------------------------------------------------------------- log
class Log:
    """Append-only JSON lines, each carrying the hash of the previous one, fsynced. Exposes accidental edits;
    does not stop someone with root. A log error NEVER aborts the cut or the wrap: write() does not raise.
    seq and prev advance only after a durable write. Failed entries go to a spool (unchained) and are replayed
    as one chained entry when the log works again."""
    def __init__(self, cfg):
        self.path = cfg["log_file"]
        self.spool = os.path.join(cfg["state_dir"], "log-spool.jsonl")
        self.prev = "0" * 64
        self.seq = 0
        self.errors = 0
        self.spooled = 0
        self.last_error = ""
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            if os.path.exists(self.path):
                last = None
                with open(self.path) as f:
                    for last in f:
                        pass
                if last:
                    j = json.loads(last)
                    self.prev, self.seq = j["hash"], j["seq"]
        except Exception as e:
            self._fail(e)

    def _fail(self, e):
        self.errors += 1
        self.last_error = "%s: %s" % (type(e).__name__, str(e)[:120])

    def _chain_write(self, event, kind, evidence, extra):
        body = {"tahsin": SIG, "seq": self.seq + 1, "ts": now(), "event": event, "kind": kind,
                "evidence": evidence or {}, "prev": self.prev}
        if kind == "heuristic":
            body["note"] = HEUR_NOTE
        body.update(extra)
        h = hashlib.sha256((self.prev + json.dumps(body, sort_keys=True)).encode()).hexdigest()
        body["hash"] = h
        ordered = dict([("tahsin", SIG)] + [(k, body[k]) for k in sorted(body) if k != "tahsin"])
        line = (json.dumps(ordered) + "\n").encode()
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            size = os.fstat(fd).st_size
            try:
                os.write(fd, line)
                os.fsync(fd)
            except BaseException:
                try:
                    os.ftruncate(fd, size)      # no torn line left behind
                except OSError:
                    pass
                raise
        finally:
            os.close(fd)
        self.seq, self.prev = body["seq"], h     # advance only after a durable write
        return body

    def _replay_spool(self):
        if not os.path.exists(self.spool):
            return
        rows = []
        for line in open(self.spool):
            try:
                rows.append(json.loads(line))
            except Exception:
                pass
        self._chain_write("log_spool_replay", "deterministic", {"entries": rows[-200:], "total": len(rows),
                          "note": "These entries could not be written when they happened. They are not individually chained."}, {})
        os.remove(self.spool)

    def write(self, event, kind, evidence=None, **extra):
        try:
            self._replay_spool()
        except Exception as e:
            self._fail(e)
        try:
            return self._chain_write(event, kind, evidence, extra)
        except Exception as e:
            self._fail(e)
            try:
                with open(self.spool, "a") as f:
                    f.write(json.dumps({"ts": now(), "event": event, "kind": kind, "evidence": evidence or {},
                                        "extra": extra}, default=str) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
                self.spooled += 1
            except Exception as e2:
                self._fail(e2)
            return {"seq": None, "hash": None, "spooled": True, "event": event}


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
        """Never raises: the kernel is the truth for the cut (reconcile), so a failed state write must not stop the cut."""
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self.d, f, indent=1, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
            return True
        except Exception as e:
            self.save_errors = getattr(self, "save_errors", 0) + 1
            self.last_save_error = "%s: %s" % (type(e).__name__, str(e)[:120])
            return False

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


def apply_backups(st, plan):
    backups = {}
    for w, p, c in plan:
        bk = os.path.join(st.dir, w + ".backup")
        if os.path.exists(p) and not os.path.exists(bk):
            shutil.copy2(p, bk)
        backups[w] = bk if os.path.exists(bk) else ""
    return backups


def undo_backups(cfg, st, plan):
    """Put the DNS files back the way they were before a cutover that did not finish.

    apply_backups() copies the originals aside and write_dns_files() rewrites them, and that happens
    BEFORE nft loads the ruleset. When the load then fails, the host was left with island-shaped DNS
    and no rules: the resolver pointing at an address it cannot reach, while nothing was blocked.
    That is the worst of both, so the files are put back here (TAH-006)."""
    undone = {}
    for w, p, c in plan:
        bk = os.path.join(st.dir, w + ".backup")
        if w == "hosts":
            if os.path.exists(p):
                write_text(p, strip_block(read_text(p)))
                undone["hosts"] = "island block removed"
        elif os.path.exists(bk):
            shutil.copy2(bk, p)
            os.remove(bk)
            undone[w] = "restored from backup"
    return undone


def read_text(path):
    """Read a system file as text without ever failing on its bytes.

    /etc/hosts and /etc/resolv.conf are edited by hand and by other tools, so a single byte that is not
    UTF-8 (a name in a comment, a line from an editor in the machine's old locale) must not stop a cut or
    a restore. Bytes that do not decode are carried through as surrogates, so write_text() puts the same
    bytes back: the file comes out byte-identical apart from the island block."""
    with open(path, "rb") as f:
        return f.read().decode("utf-8", "surrogateescape")


def write_text(path, txt):
    with open(path, "wb") as f:
        f.write(txt.encode("utf-8", "surrogateescape"))


def write_dns_files(plan):
    for w, p, c in plan:
        if w == "resolv":
            write_text(p, c)
        else:
            txt = read_text(p) if os.path.exists(p) else ""
            txt = strip_block(txt)
            write_text(p, txt + ("" if txt.endswith("\n") or not txt else "\n") + c)


def kernel_cut(cfg):
    """Ask the kernel, not the state file. True / False / None (cannot tell: no nft or not root)."""
    if not shutil.which(cfg["nft_bin"]):
        return None
    rc, out = run_nft(cfg, ["list", "table", "inet", TABLE])
    if rc == 0 and TABLE in out:
        return True
    if "Operation not permitted" in out or "Permission denied" in out:
        return None
    return False


def reapply_cut(cfg, st, log, why):
    """Load the island ruleset and DNS files again from config. Used after a reboot or when the kernel lost the table."""
    try:
        rules = gen_ruleset(cfg)
        plan = dns_plan(cfg)
        sha = hashlib.sha256(rules.encode()).hexdigest()
        path = os.path.join(st.dir, "island.nft")
        with open(path, "w") as f:
            f.write(rules)
        rc, out = run_nft(cfg, ["-c", "-f", path])
        if rc == 0:
            apply_backups(st, plan)
            rc, out = run_nft(cfg, ["-f", path])
        if rc != 0:
            log.write("cut_reapply_failed", "deterministic", {"why": why, "nft_output": out})
            return False
        write_dns_files(plan)
        log.write("cut_reapplied", "deterministic", {"why": why, "ruleset_sha256": sha})
        return True
    except Exception as e:
        log.write("cut_reapply_failed", "deterministic", {"why": why, "error": repr(e)[:200]})
        return False


def reconcile(cfg, st, log):
    """The kernel decides whether the host is cut. A disagreement is its own logged state, never silently ignored."""
    k = kernel_cut(cfg)
    st.d["kernel_cut"] = k
    if k is None:
        return
    if st.d["cut"] and not k:
        if time.time() - st.d.get("_reapply_at", 0) < 30:
            return
        st.d["_reapply_at"] = time.time()
        log.write("state_kernel_mismatch", "deterministic", {"state": "cut", "kernel": "island table absent",
                  "likely": "reboot, or the table was deleted", "action": "re-apply the ruleset"})
        reapply_cut(cfg, st, log, "state said cut, kernel had no island table")
        st.d["phase"] = "cut_loaded"
        st.d["cut_verification"] = None
        st.d["retry"] = {"n": 0, "next": 0}
        st.d["last_transition"] = {"to": "cut", "ts": now(), "why": "kernel lost the table; re-applied"}
        st.save()
    elif not st.d["cut"] and k:
        log.write("state_kernel_mismatch", "deterministic", {"state": "not cut", "kernel": "island table present",
                  "likely": "crash between rules load and state save, or state.json deleted", "action": "adopt: state set to cut"})
        st.d.update({"cut": True, "cut_at": now(), "phase": "cut_loaded", "cut_verification": None, "wrap_state": None,
                     "retry": {"n": 0, "next": 0}})
        st.d["last_cutover"] = {"ts": st.d["cut_at"], "reason": "adopted from the kernel: state said not cut",
                                "trigger_kind": "adopted", "heuristic": False, "trigger_evidence": {},
                                "ruleset_sha256": None, "dns_changes": [], "inside_cidrs": cfg["inside_cidrs"]}
        st.d["last_transition"] = {"to": "cut", "ts": now(), "why": "adopted: kernel had the island table, state did not"}
        st.save()


def cutover(cfg, st, log, reason, evidence, kind, apply):
    """Deterministic. apply=False prints and logs the plan only. A log or state error never stops the cut."""
    rules = gen_ruleset(cfg)
    plan = dns_plan(cfg)
    sha = hashlib.sha256(rules.encode()).hexdigest()
    rule_path = os.path.join(st.dir, "island.nft" if apply else "last-dryrun.nft")
    with open(rule_path, "w") as f:
        f.write(rules)
    try:
        wplan, wplan_err = wrap_plan(cfg), None
    except Exception as e:
        wplan, wplan_err = [], str(e)[:200]      # a bad wrap config must not stop the network cut
    ev = {"wrap_plan": wplan, "wrap_plan_error": wplan_err, "reason": reason, "trigger_evidence": evidence,
          "ruleset_file": rule_path, "ruleset_sha256": sha,
          "dns_changes": [{"what": w, "path": p, "content": c} for w, p, c in plan]}
    if not apply:
        log.write("cutover_dry_run", "deterministic", ev, mode="dry-run", applied=False, trigger_kind=kind)
        st.d["last_dry_run"] = {"ts": now(), "reason": reason, "ruleset_sha256": sha, "trigger_kind": kind}
        st.save()
        print("DRY RUN: nothing was applied. Rules that would be loaded:\n")
        print(rules)
        for w, p, c in plan:
            print("Would change %s (%s) to:\n%s" % (w, p, c))
        if wplan:
            print("Order: load rules, verify the cut is in force, THEN wrap. If the cut cannot be verified nothing is wrapped.")
        for x in wplan:
            print("Would wrap DEK %s -> %s (ML-KEM-768), then overwrite and delete the plaintext DEK." % (x["path"], x["out"]))
        return False
    rc, out = run_nft(cfg, ["-c", "-f", rule_path])
    if rc != 0:
        log.write("cutover_aborted", "deterministic", dict(ev, nft_check_output=out), applied=False,
                  note="nft check failed, nothing was changed")
        print("ABORTED: nft rejected the ruleset, nothing changed:\n" + out)
        return False
    backups = apply_backups(st, plan)
    rc, out = run_nft(cfg, ["-f", rule_path])
    if rc != 0:
        undone = undo_backups(cfg, st, plan)
        st.d["phase"] = "returned"
        st.d["cut"] = False
        st.save()
        log.write("cutover_failed", "deterministic", dict(ev, nft_output=out, dns_undone=undone), applied=False,
                  note="nft refused to load the ruleset. The DNS files were put back, so the host is not left with island DNS and no rules.")
        print("FAILED: " + out)
        return False
    # The rules are now in the kernel. Nothing below may stop the daemon from finishing the job.
    try:
        write_dns_files(plan)
    except Exception as e:
        log.write("dns_files_failed", "deterministic", {"error": repr(e)[:200]})
    st.d.update({"cut": True, "cut_at": now(), "backups": backups, "return_ok": 0, "phase": "cut_loaded",
                 "cut_verification": None, "wrap_state": None, "retry": {"n": 0, "next": 0}})
    st.d["last_cutover"] = {"ts": st.d["cut_at"], "reason": reason, "trigger_kind": kind,
                            "heuristic": kind not in ("manual", "operator", "library"),
                            "trigger_evidence": evidence, "ruleset_sha256": sha,
                            "dns_changes": [{"what": w, "path": p} for w, p, c in plan],
                            "inside_cidrs": cfg["inside_cidrs"]}
    st.d["last_transition"] = {"to": "cut", "ts": st.d["cut_at"], "why": reason}
    st.save()
    timer = None
    if cfg["auto_restore_minutes"] > 0:
        try:
            me = os.path.abspath(sys.argv[0])
            rc2 = subprocess.run([cfg["systemd_run_bin"], "--on-active=%dm" % cfg["auto_restore_minutes"],
                                  "--unit=tahsin-island-restore", sys.executable, me, "--config",
                                  ARGS_CONFIG, "restore"], capture_output=True, text=True).returncode
            timer = {"minutes": cfg["auto_restore_minutes"], "rc": rc2,
                     "note": "A timed restore ignores the return checks."}
        except Exception as e:
            timer = {"error": repr(e)[:150]}
    log.write("cutover_applied", "deterministic", ev, mode="armed", applied=True, trigger_kind=kind,
              auto_restore=timer, note="Rules loaded. Not yet verified as in force. The wrap has not started.")
    proceed_after_cut(cfg, st, log, sha)
    print("CUTOVER APPLIED (phase: %s). Restore with: islandd restore" % st.d.get("phase"))
    return True


def probe_label(p):
    k = p.get("kind")
    if k == "dns":
        return "dns:%s" % p.get("server")
    if k == "tcp":
        return "tcp:%s:%s" % (p.get("host"), p.get("port"))
    return "cmd:" + " ".join(p.get("argv", []))


def run_probe(p):
    """One packet-level test. answered=True: a reply or a connect came back.
    broken=True: the probe could not even open a socket, so its result says nothing about the cut."""
    t0 = time.time()
    k, to = p.get("kind"), float(p.get("timeout", 3))
    def done(ok, err, broken=False):
        return {"answered": ok, "error": err, "broken": broken, "ms": int((time.time() - t0) * 1000)}
    try:
        if k == "cmd":
            r = subprocess.run(p["argv"], capture_output=True, text=True, timeout=to)
            return done(r.returncode == 0, "rc=%d" % r.returncode)
        if k not in ("dns", "tcp"):
            return done(False, "unknown probe kind", True)
        try:
            sk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if k == "dns" else socket.SOCK_STREAM)
        except OSError as e:     # e.g. EAFNOSUPPORT under a restrictive unit: the probe is broken, not blocked
            return done(False, "could not open an inet socket: %s" % e, True)
        try:
            sk.settimeout(to)
            if k == "dns":
                qid = os.urandom(2)
                labels = [x for x in p.get("name", ".").split(".") if x]
                q = qid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                for part in labels:
                    q += bytes([len(part)]) + part.encode()
                q += b"\x00" + (b"\x00\x01\x00\x01" if labels else b"\x00\x02\x00\x01")
                sk.sendto(q, (p["server"], int(p.get("port", 53))))
                r = sk.recv(512)
                return done(r[:2] == qid, "" if r[:2] == qid else "reply id mismatch")
            sk.connect((p["host"], int(p["port"])))
            return done(True, "")
        finally:
            sk.close()
    except Exception as e:
        return done(False, "%s: %s" % (type(e).__name__, str(e)[:80]))


def probe_targets(cfg):
    """Probe list, built from the host's own configuration plus operator canaries. Never a hardcoded public address.
    Called BEFORE the cut: the cut rewrites resolv.conf, so the targets are stored in the baseline."""
    out = []
    if cfg["probe_resolvers"]:
        for line in open(cfg["resolv_path"]).read().splitlines() if os.path.exists(cfg["resolv_path"]) else []:
            f = line.split()
            if f[:1] == ["nameserver"] and len(f) > 1 and ":" not in f[1]:
                out.append({"kind": "dns", "server": f[1], "name": ".", "timeout": 3, "source": "resolv.conf"})
    if cfg["probe_gateway"]:
        for line in open(os.path.join(cfg["proc_root"], "net/route")).read().splitlines()[1:] if os.path.exists(os.path.join(cfg["proc_root"], "net/route")) else []:
            f = line.split()
            if len(f) > 2 and f[1] == "00000000" and f[2] != "00000000":
                out.append({"kind": "dns", "server": hex_ip(f[2]), "name": ".", "timeout": 3, "source": "default gateway"})
    out += [dict(p, source=p.get("source", "operator canary")) for p in cfg["cut_probes"]]
    seen, uniq = set(), []
    for p in out:                     # a resolver that is also the gateway is one probe, not two
        k = probe_label(p)
        if k not in seen:
            seen.add(k)
            uniq.append(p)
    return uniq


def probe_ip(p):
    return p.get("server") or p.get("host")


def stays_reachable(cfg, p):
    """The ruleset keeps inside_cidrs and loopback reachable, so a probe to them proves nothing about the cut."""
    ip = probe_ip(p)
    if not ip:
        return None
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if a.is_loopback:
        return "loopback stays reachable"
    for c in cfg["inside_cidrs"]:
        try:
            if a in ipaddress.ip_network(c, strict=False):
                return "inside_cidrs (%s) stays reachable" % c
        except ValueError:
            pass
    return None


def probe_role(cfg, p):
    """control: a target the ruleset keeps reachable (must ANSWER after the cut, proves the probe works).
    test: an outside target (must NOT answer after the cut)."""
    return p.get("role") or ("control" if stays_reachable(cfg, p) else "test")


def refresh_baseline(cfg, st, force=False):
    """While NOT cut: which probes answer? A test probe that never answered proves nothing after the cut."""
    if not cfg["probes_enabled"] or st.d.get("cut"):
        return
    b = st.d.get("probe_baseline")
    if b and not force and time.time() - b["epoch"] < cfg["probe_baseline_minutes"] * 60:
        return
    targets = probe_targets(cfg)
    res = {}
    for p in targets:
        p["role"] = probe_role(cfg, p)
        res[probe_label(p)] = run_probe(p)["answered"]
    st.d["probe_baseline"] = {"ts": now(), "epoch": time.time(), "targets": targets, "results": res}
    st.save()


def verify_cut(cfg, st, expected_sha=None):
    """Returns (state, evidence).
    'packets'      rules listed, AND a test probe that answered before the cut did not answer after it, AND a control probe
                   (inside address, kept reachable) answered before and after, so a probe failure cannot be a broken probe.
    'listing_only' rules listed; packets NOT proven (probes off, no baseline, no control, a probe could not run).
    'failed'       rules not listed, or a test probe still got through."""
    rc, out = run_nft(cfg, ["list", "table", "inet", TABLE])
    drops = out.count("policy drop")
    listed = rc == 0 and TABLE in out and drops >= 3
    base = st.d.get("probe_baseline") or {}
    fresh = base and time.time() - base["epoch"] <= cfg["probe_baseline_max_age_minutes"] * 60
    probes, leaked, informative, controls_ok, control_bad, broken = [], [], [], [], [], []
    if cfg["probes_enabled"] and fresh:
        for p in base.get("targets", []):
            lab, role = probe_label(p), p.get("role", "test")
            after = run_probe(p)
            before = bool(base["results"].get(lab))
            probes.append({"probe": lab, "role": role, "source": p.get("source"), "answered_before_cut": before,
                           "answered_after_cut": after["answered"], "after_cut_detail": after["error"],
                           "broken": after["broken"], "ms": after["ms"]})
            if after["broken"]:
                broken.append(lab)
            elif role == "control":
                if before and after["answered"]:
                    controls_ok.append(lab)
                elif before:
                    control_bad.append(lab)
            else:
                if after["answered"]:
                    leaked.append(lab)
                if before:
                    informative.append(lab)
    reason = None
    if not listed or leaked:
        state, level = "failed", ("rules not listed by nft" if not listed else "a probe still got through: " + ", ".join(leaked))
    else:
        if not cfg["probes_enabled"]:
            reason = "probes are turned off by the operator"
        elif not base.get("targets"):
            reason = "no resolver is configured and no canary is set, so there is nothing to probe"
        elif broken:
            reason = "a probe could not open a socket (%s), so its result says nothing" % ", ".join(broken)
        elif control_bad:
            reason = "the control probe stopped answering after the cut (%s), so probe results cannot be read" % ", ".join(control_bad)
        elif not informative:
            reason = "no outside probe answered before the cut (resolvers inside inside_cidrs stay reachable by design), so a failing probe proves nothing"
        elif not controls_ok:
            reason = "no positive control: no inside address answered before and after the cut, so a failure cannot be told from a broken probe"
        if reason:
            state, level = "listing_only", "listing only: rules are loaded, packets were NOT tested (%s)" % reason
        else:
            state, level = "packets", ("packets dropped: %d outside probe(s) answered before the cut and not after; %d control probe(s) still answered"
                                       % (len(informative), len(controls_ok)))
    return state, {"nft_list_rc": rc, "table_listed": listed, "policy_drop_hooks": drops,
                   "listing_sha256": hashlib.sha256(out.encode()).hexdigest(), "ruleset_sha256": expected_sha,
                   "probes": probes, "probes_enabled": cfg["probes_enabled"],
                   "baseline_ts": base.get("ts") if base else None, "state": state, "level": level,
                   "limit": "Verified means packets were tested with a positive control. Listing only means the rules are loaded and nothing more."}


def wrapped_ok(path):
    """A wrapped file that exists and parses as a wrap record."""
    try:
        j = json.load(open(path))
        return bool(j.get("kem_ct")) and bool(j.get("wrapped")) and os.path.getsize(path) > 0
    except Exception:
        return False


def dek_states(cfg):
    """Per DEK, from two facts: is the plaintext name present, and does a parseable wrapped file exist."""
    out = []
    for d in cfg["wrap"]["deks"]:
        plain, ok = os.path.exists(d["path"]), wrapped_ok(d["out"])
        out.append({"dek": d["path"], "plaintext_present": plain, "wrapped_file_ok": ok,
                    "state": "wrapped" if (ok and not plain) else "both" if (ok and plain) else "unprotected" if plain else "lost"})
    return out


def verify_wrap(cfg):
    """Structural only: a parseable wrapped file exists and the plaintext NAME was removed (best effort: copies may
    survive in journals, snapshots, wear levelling). The daemon has no private key, so it cannot unwrap to prove it."""
    res = dek_states(cfg)
    return all(r["state"] == "wrapped" for r in res), res


def set_retry(st, ok):
    if ok:
        st.d.pop("retry", None)
        return
    n = (st.d.get("retry") or {}).get("n", 0) + 1
    st.d["retry"] = {"n": n, "next": time.time() + min(30 * 2 ** (n - 1), 3600)}


def proceed_after_cut(cfg, st, log, sha=None):
    """Resumable phase machine: cut_loaded -> (verify cut) -> (wrap) -> (verify wrap). Re-entered on start and every
    poll while the phase is not final; failures retry with backoff. If the cut cannot be verified nothing is wrapped:
    wrapping while still connected protects nothing."""
    sha = sha or (st.d.get("last_cutover") or {}).get("ruleset_sha256")
    state, cev = verify_cut(cfg, st, sha)
    if state == "failed" and st.d.get("phase") == "cut_unverified":
        set_retry(st, False)
        return False          # still failing on a retry: already logged, do not flood the log
    vent = log.write("cut_verification", "deterministic", cev, verified=(state == "packets"), state=state, proceed=(state != "failed"))
    st.d["cut_verification"] = {"ts": now(), "state": state, "verified": state == "packets", "log_seq": vent["seq"],
                                "log_hash": vent["hash"], "level": cev["level"], "probes": len(cev["probes"])}
    if state == "failed":
        st.d["phase"] = "cut_unverified"
        st.d["last_transition"] = {"to": "cut_unverified", "ts": now(), "why": "cut could not be verified, wrap not started"}
        log.write("cut_unverified_failure", "deterministic", cev, wrap_started=False,
                  note="FAILURE STATE. The cut could not be verified as in force, so nothing was wrapped. Retried with backoff. Restore is still available.")
        set_retry(st, False)
        st.save()
        return False
    if state == "listing_only":
        log.write("cut_listing_only", "deterministic", cev,
                  note="LISTING ONLY. Rules are loaded but packets were not proven blocked. Not reported as verified. The wrap proceeds because nothing contradicts the cut.")
    st.d["phase"] = "cut_verified" if state == "packets" else "cut_listing_only"
    st.d["last_transition"] = {"to": "cut", "ts": now(), "why": ("cut verified with packet probes; wrap next" if state == "packets" else "cut loaded, listing only; wrap next")}
    st.save()
    if not cfg["wrap"]["enabled"]:
        st.d["wrap_state"] = {"enabled": False, "verified": None, "ts": now()}
        st.d["phase"] = "cut_verified_no_wrap"
        set_retry(st, True)
        st.save()
        return True
    wrapped = run_wrap(cfg, log, cev, vent)
    wok, wres = verify_wrap(cfg)
    wok = wok and not any(x.get("error") for x in wrapped)
    log.write("wrap_verification", "deterministic", {"results": wres, "after_verified_cut_log_seq": vent["seq"],
              "private_half": "not verifiable by the daemon",
              "limit": "Plaintext name removed, best effort. Not proof the plaintext bytes are gone."}, verified=wok)
    st.d["wrap_state"] = {"enabled": True, "verified": wok, "ts": now(), "results": wres,
                          "after_verified_cut_log_seq": vent["seq"]}
    st.d["phase"] = "cut_and_wrapped" if wok else "cut_wrap_failed"
    if not wok:
        log.write("wrap_failed", "deterministic", {"results": wres, "wrapped": wrapped},
                  note="FAILURE STATE. The cut is in force but the wrap is not verified. Network return is blocked. Retried with backoff.")
    st.d["last_cutover"]["wrapped"] = [{k: x.get(k) for k in ("dek", "wrapped_file", "error", "skipped")} for x in wrapped]
    set_retry(st, wok)
    st.save()
    return wok


def wrap_plan(cfg):
    w = cfg["wrap"]
    if not w["enabled"]:
        return []
    if not w["pub_key"] or not os.path.exists(w["pub_key"]):
        raise ValueError("wrap.enabled but wrap.pub_key is missing")
    return [{"path": d["path"], "out": d["out"]} for d in w["deks"]]


def run_wrap(cfg, log, cut_evidence=None, cut_entry=None):
    """Layer 2. Never raises: a wrap failure must not undo the network cut. Each DEK is logged.
    The public key must match wrap.pub_sha256 (checked on the same bytes that are used), or nothing is wrapped.
    A DEK that is already wrapped and a DEK that is nowhere are two different states and are reported
    differently (the v1.29.25 fix, ported here when the payload and daemon/ were reconciled for TAH-002):
    the first is fine, the second is a failure layer 2 must name."""
    res = []
    if not cfg["wrap"]["enabled"]:
        return res
    try:
        import islandwrap
    except Exception as e:
        log.write("wrap_unavailable", "deterministic", {"error": str(e)})
        return [{"dek": d["path"], "error": "islandwrap not importable: %s" % str(e)[:100], "wrap_complete": False}
                for d in cfg["wrap"]["deks"]]
    pin = cfg["wrap"]["pub_sha256"]
    for d in cfg["wrap"]["deks"]:
        try:
            if not pin:
                res.append({"dek": d["path"], "error": "wrap.pub_sha256 is not set: refusing to wrap to an unpinned key",
                            "wrap_complete": False})
                continue
            if not os.path.exists(d["path"]):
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
            existed = os.path.exists(d["out"])
            prev_ct = ""
            if existed:
                try:
                    prev_ct = (json.load(open(d["out"])) or {}).get("kem_ct", "") or ""
                except BaseException:
                    prev_ct = ""
            r = islandwrap.wrap_file(cfg["wrap"]["pub_key"], d["path"], d["out"], expected_pub_sha256=pin)
            r["wrap_complete"] = True
            if existed:
                r["replaced_existing"] = True
                r["previous_kem_ct"] = prev_ct[:16]
            res.append(r)
        except BaseException as e:
            res.append({"dek": d["path"], "error": str(e)[:200], "wrap_complete": False})
    complete = (all(x.get("wrap_complete") for x in res) if res else True)
    log.write("dek_wrap", "deterministic", {"results": res, "complete": complete, "kem": "ML-KEM-768",
              "private_key_on_host": False, "pinned_pub_sha256": pin or None,
              "wrapped_after_verified_cut": bool(cut_entry),
              "cut_evidence": cut_evidence,
              "cut_verification_log_seq": (cut_entry or {}).get("seq"),
              "cut_verification_log_hash": (cut_entry or {}).get("hash"),
              "limit": "The wrap protects the wrapped keys at rest. The working set stays readable to a live attacker; the cut is what stops them taking it."})
    return res


def trivial_check(cmd):
    """Checks that cannot fail are refused: they would make the return a timer in disguise."""
    if not cmd or not isinstance(cmd, list):
        return True
    base = os.path.basename(str(cmd[0]))
    if base in ("true", ":", "yes"):
        return True
    if base in ("sh", "bash", "dash") and len(cmd) >= 3 and cmd[1] == "-c" and cmd[2].strip() in ("true", ":", "exit 0"):
        return True
    return False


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
        if trivial_check(cmd):
            results.append({"check": cmd, "ok": False, "error": "trivial check refused: it passes whatever the host state is"})
            ok = False
            continue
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
    """Take the cut off. Every DNS step is attempted even if an earlier one fails, the state is always
    updated and the attempt is always logged: a restore that half-fails must never leave the state saying
    "cut" after the table is gone, because the next poll would re-apply the cut on top of a restore the
    operator just ran (and would have nothing in the log to explain it)."""
    was_cut = bool(st.d.get("cut"))
    rc, out = run_nft(cfg, ["delete", "table", "inet", TABLE])
    steps = {"nft_delete_table": {"rc": rc, "out": out}}
    errors = {}
    for w, p in (("resolv", cfg["resolv_path"]), ("hosts", cfg["hosts_path"])):
        bk = os.path.join(st.dir, w + ".backup")
        try:
            if w == "hosts" and os.path.exists(p):
                write_text(p, strip_block(read_text(p)))
                steps["hosts"] = "island block removed"
            elif os.path.exists(bk):
                shutil.copy2(bk, p)
                os.remove(bk)
                steps[w] = "restored from backup"
            else:
                steps[w] = "nothing to put back (no backup and no island block)"
            for b in (os.path.join(st.dir, w + ".backup"),):
                if w == "hosts" and os.path.exists(b):
                    os.remove(b)
        except Exception as e:
            errors[w] = "%s: %s" % (type(e).__name__, str(e)[:150])
            steps[w] = "FAILED: " + errors[w]
    if errors:
        steps["dns_errors"] = errors
    st.d.update({"cut": False, "cut_at": "", "phase": "returned"})
    states = dek_states(cfg) if cfg["wrap"]["enabled"] else []
    kinds = {x["state"] for x in states}
    if not states:
        data_state, outcome = "not_wrapped", "returned, no wrap was configured"
    elif was_cut and "unprotected" in kinds:
        data_state, outcome = "unprotected", "returned UNPROTECTED: plaintext key on the host and no wrapped copy"
    elif was_cut and "lost" in kinds:
        data_state, outcome = "lost", "returned with key material MISSING: neither plaintext nor a wrapped copy found"
    elif kinds == {"wrapped"}:
        data_state, outcome = "wrapped_awaiting_operator_key", "returned, data awaiting operator key"
    else:
        data_state, outcome = "plaintext_present", "returned, plaintext key files are present on the host (the daemon did not restore them)"
    wrapped_left = [x["dek"] for x in states if x["state"] == "wrapped"]
    st.d["last_return"] = {"ts": now(), "by": who, "gated_by_checks": who == "auto-return-on-checks",
                           "nft_rc": rc, "network_state": "restored", "data_state": data_state, "outcome": outcome,
                           "failure": data_state in ("unprotected", "lost") or bool(errors),
                           "dns_errors": errors or None,
                           "deks_still_wrapped": wrapped_left, "dek_states": states}
    st.d["last_transition"] = {"to": "restored", "ts": now(), "why": who}
    st.save()
    log.write("restore", "operator", steps, by=who)
    if data_state == "wrapped_awaiting_operator_key":
        log.write("returned_network_data_still_wrapped", "deterministic", {"deks": states},
                  outcome=outcome, failure=False, expected=True,
                  note="Expected state, not a failure. The network is restored. The data stays wrapped until the operator unwraps it offline: the private half is off host and the daemon cannot unwrap, by design.")
    elif data_state in ("unprotected", "lost"):
        log.write("returned_unprotected" if data_state == "unprotected" else "returned_key_material_missing", "deterministic",
                  {"deks": states}, outcome=outcome, failure=True,
                  note="FAILURE. The network is back and the data keys were not in the wrapped state.")
    elif data_state == "plaintext_present":
        log.write("returned_plaintext_present", "deterministic", {"deks": states}, outcome=outcome, failure=False,
                  note="Plaintext key files are present. The daemon does not know who restored them or when.")
    print("RESTORED." if not (rc != 0 or errors) else "RESTORED, WITH ERRORS: " + " | ".join(
        ([("nft said: %s; the table may already have been absent" % out)] if rc != 0 else []) +
        (["DNS files not fully put back: " + "; ".join("%s (%s)" % (k, v) for k, v in errors.items())] if errors else [])))
    return rc == 0 and not errors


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
            "pub_sha256": None,
            "private_half_off_host": "not verifiable by the daemon: it never sees the private key and cannot prove where it is"}
    pk = cfg["wrap"]["pub_key"]
    if pk and os.path.exists(pk):
        wrap["pub_sha256"] = hashlib.sha256(open(pk, "rb").read()).hexdigest()
    wrap["pinned_pub_sha256"] = cfg["wrap"]["pub_sha256"] or None
    wrap["pin_matches"] = bool(wrap["pub_sha256"] and cfg["wrap"]["pub_sha256"] == wrap["pub_sha256"])
    for x in (dek_states(cfg) if cfg["wrap"]["enabled"] else []):
        wrap["deks"].append({"path": x["dek"], "plaintext_present": x["plaintext_present"],
                             "wrapped_present": x["wrapped_file_ok"], "state": x["state"]})
    d = {"tahsin": SIG, "version": VERSION, "ts": now(), "ts_epoch": time.time(),
         "poll_seconds": cfg["poll_seconds"], "pid": os.getpid(),
         "mode": ("cut-unverified" if st.d.get("phase") == "cut_unverified" else "cut-wrap-failed" if st.d.get("phase") == "cut_wrap_failed" else "cut") if st.d["cut"] else ("armed" if st.is_armed() else "dry-run"),
         "armed": st.is_armed(), "armed_until": st.d["armed_until"], "armed_by": st.d.get("armed_by", ""),
         "cut": st.d["cut"], "cut_at": st.d["cut_at"],
         "last_transition": st.d.get("last_transition"), "last_cutover": st.d.get("last_cutover"),
         "last_return": st.d.get("last_return"), "last_dry_run": st.d.get("last_dry_run"),
         "return_gate": {"kind": "checks" if cfg["return_checks"] else "manual-only",
                         "configured_checks": len(cfg["return_checks"]), "needed_consecutive": cfg["return_consecutive"],
                         "state": st.d.get("return"), "never_on_a_timer": cfg["auto_restore_minutes"] == 0,
                         "timer_restore_minutes": cfg["auto_restore_minutes"]},
         "wrap": wrap, "phase": st.d.get("phase"),
         "cut_verification": st.d.get("cut_verification"), "wrap_state": st.d.get("wrap_state"),
         "host_facts": {"nft_found": nft_path, "root": root, "table_loaded_now": table,
                        "table_note": "null = not checked (needs root and a real nft)"},
         "log": {"entries": log.seq if log else None, "head_hash": log.prev if log else None,
                 "write_errors": log.errors if log else None, "spooled": log.spooled if log else None,
                 "last_error": log.last_error if log else None},
         "kernel_cut": st.d.get("kernel_cut"), "state_write_errors": getattr(st, "save_errors", 0),
         "triggers_enabled": [k for k, v in cfg["triggers"].items() if v["enabled"]],
         "notice": "Triggers are heuristics. The cutover is deterministic. Detection is not reliable."}
    d.update(extra or {})
    tmp = os.path.join(st.dir, "status.json.tmp")
    with open(tmp, "w") as f:
        json.dump(d, f, indent=1)
    os.replace(tmp, os.path.join(st.dir, "status.json"))


RESUME_PHASES = ("cut_loaded", "cut_unverified", "cut_verified", "cut_listing_only", "cut_wrap_failed")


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
    try:
        refresh_baseline(cfg, st, force=True)
    except Exception as e:
        log.write("loop_error", "deterministic", {"where": "baseline", "error": repr(e)[:200]})
    manual = os.path.join(st.dir, "manual.trigger")
    while not stop:
        try:
            st.d.update({k: v for k, v in State(cfg).d.items() if k in ("armed", "armed_until", "armed_by", "cut", "baseline", "last_transition", "last_cutover", "last_return", "return", "last_dry_run", "phase", "cut_verification", "wrap_state")})
            reconcile(cfg, st, log)         # the kernel decides whether we are cut
            if st.d["cut"] and st.d.get("phase") in RESUME_PHASES and (st.d.get("retry") or {}).get("next", 0) <= time.time():
                proceed_after_cut(cfg, st, log)
            refresh_baseline(cfg, st)
            for trig, ev in w.poll():
                try:
                    last_dry = handle(cfg, st, log, trig, ev, last_dry)
                except Exception as e:
                    log.write("loop_error", "deterministic", {"where": "handle:" + trig, "error": repr(e)[:300],
                              "at": traceback.format_exc().strip().splitlines()[-3:]})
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
                ws = st.d.get("wrap_state") or {}
                wrap_gate = (not cfg["wrap"]["enabled"]) or ws.get("verified") is True
                cvs = (st.d.get("cut_verification") or {}).get("state")
                cut_gate = cvs in ("packets", "listing_only")
                st.d["return"]["gates"] = {"checks_passing": ok and st.d["return_ok"] >= cfg["return_consecutive"],
                                           "cut_verified": cvs or False,
                                           "wrap_verified": wrap_gate if cfg["wrap"]["enabled"] else "not configured"}
                if ok and st.d["return_ok"] >= cfg["return_consecutive"]:
                    if not (wrap_gate and cut_gate):
                        if not st.d.get("return_refused_logged"):
                            log.write("return_refused", "deterministic",
                                      {"why": "checks pass but the %s not verified" % ("cut is" if not cut_gate else "wrap is"), "phase": st.d.get("phase")},
                                      note="Network return needs the cut verified, the wrap verified (if configured) and the checks passing.")
                            st.d["return_refused_logged"] = True
                    else:
                        log.write("return_decision", "deterministic",
                                  {"basis": "cut verified, wrap verified (if configured) AND configured checks passed consecutively", "not_basis": "elapsed time",
                                   "wrap_verified_log_seq": ws.get("after_verified_cut_log_seq")})
                        st.d["return_refused_logged"] = False
                        restore(cfg, st, log, who="auto-return-on-checks")
                st.save()
        except Exception as e:
            log.write("loop_error", "deterministic", {"where": "poll loop", "error": repr(e)[:300],
                      "at": traceback.format_exc().strip().splitlines()[-3:]})
        try:
            write_status(cfg, st, log)
        except Exception:
            pass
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
    sp.add_parser("reapply", help="boot step: if state says cut, load the island rules again before the network comes up")
    sp.add_parser("baseline", help="record hashes of watched_files")
    sp.add_parser("check", help="validate config")
    sp.add_parser("verify-log", help="check the hash chain of the decision log")
    d = sp.add_parser("discover", help="read this host's own view of its network as a tahsin-topology/1 JSON envelope; sends no packets, needs no root")
    d.add_argument("--serve", action="store_true", help="answer the simulator over HTTP instead of printing once")
    d.add_argument("--bind", default="127.0.0.1", help="listen address for --serve. Default 127.0.0.1. Anything else publishes a map of this host's network to whoever can reach it")
    d.add_argument("--port", type=int, default=8770)
    d.add_argument("--page", metavar="FILE", help="serve a simulator page at / from the endpoint itself (only a same-origin page may read /topology)")
    args = ap.parse_args()
    if args.cmd == "discover":      # no config needed: discovery only reads /sys and /proc. Same code as islanddiscover.py, imported.
        import islanddiscover
        sys.stderr.write("%s | islandd %s | discover%s\n" % (SIG, VERSION, " --serve" if args.serve else ""))
        if args.serve and args.bind != "127.0.0.1":
            sys.stderr.write("%s | WARNING: bound to %s. This publishes a map of this host's network to whoever can reach that address.\n" % (SIG, args.bind))
        argv = (["--serve"] if args.serve else []) + ["--bind", args.bind, "--port", str(args.port)] + (["--page", args.page] if args.page else [])
        return islanddiscover.main(argv)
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
    elif args.cmd == "reapply":
        if st.d["cut"]:
            ok = reapply_cut(cfg, st, log, "boot or manual reapply: state says cut")
            st.d["phase"] = "cut_loaded"
            st.d["retry"] = {"n": 0, "next": 0}
            st.save()
            print("island rules re-applied" if ok else "RE-APPLY FAILED, see the log")
        else:
            print("state says not cut: nothing to re-apply")
    elif args.cmd == "check":
        probs = []
        notes = []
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
        for cmd in cfg["return_checks"]:
            if trivial_check(cmd):
                probs.append("return check %r cannot fail: refused (it would make the return a timer in disguise)" % (cmd,))
        if not cfg["return_checks"]:
            notes.append("no return_checks: the network will never return automatically")
        if cfg["auto_restore_minutes"] > 0:
            notes.append("auto_restore_minutes=%d: a timed restore IGNORES the return checks" % cfg["auto_restore_minutes"])
        if cfg["wrap"]["enabled"]:
            w = cfg["wrap"]
            try:
                import islandwrap
                if not islandwrap.selftest():
                    probs.append("wrap preflight: ML-KEM selftest FAILED")
            except BaseException as e:
                probs.append("wrap preflight: ML-KEM not usable here (%s)" % str(e)[:120])
            if not w["pub_key"] or not os.path.exists(w["pub_key"]):
                probs.append("wrap.pub_key missing")
            else:
                raw = open(w["pub_key"], "rb").read()
                if len(raw) != 1184:
                    probs.append("wrap.pub_key is %d bytes; an ML-KEM-768 public key is 1184" % len(raw))
                if not w["pub_sha256"]:
                    probs.append("wrap.pub_sha256 is not set (FILL_IN): the daemon refuses to wrap to an unpinned key")
                elif hashlib.sha256(raw).hexdigest() != w["pub_sha256"]:
                    probs.append("wrap.pub_key does not match wrap.pub_sha256")
            if not w["deks"]:
                probs.append("wrap.enabled but no deks listed")
            for d in w["deks"]:
                if not os.path.exists(d["path"]):
                    probs.append("DEK not found: %s" % d["path"])
                od = os.path.dirname(os.path.abspath(d["out"]))
                if not os.access(od, os.W_OK):
                    probs.append("wrapped output directory not writable: %s" % od)
                if os.path.exists(d["out"]):
                    probs.append("wrapped file already exists, the wrap would refuse to overwrite it: %s" % d["out"])
        if cfg["probes_enabled"]:
            tg = probe_targets(cfg)
            if not tg:
                notes.append("probes: no resolver in resolv.conf and no canary: the cut can only be 'listing only'")
            else:
                roles = [probe_role(cfg, p) for p in tg]
                if "test" not in roles:
                    notes.append("probes: every probe target stays reachable by design; add an OUTSIDE canary in cut_probes or the cut stays 'listing only'")
                if "control" not in roles:
                    notes.append("probes: no inside control target; add a probe with role 'control' or the cut stays 'listing only'")
        else:
            notes.append("probes are off: the cut can only be 'listing only'")
        if shutil.which(cfg["nft_bin"]) is None:
            probs.append("nft binary not found: a real cutover is impossible on this host")
        if os.geteuid() != 0:
            probs.append("not root: a real cutover needs root")
        print("\n".join(["note: " + n for n in notes] + probs) if (probs or notes) else "config OK")
        if not probs:
            print("config OK (notes above are not errors)" if notes else "")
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
