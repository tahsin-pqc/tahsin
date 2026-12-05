#!/usr/bin/env python3
# Tahsin · تحصين | helper for verify-on-host.sh. Reads the daemon's own state; invents nothing.
import hashlib, json, os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import islandd  # noqa: E402


def cfgpath(W):
    return os.path.join(W, "config.json")


def mkconfig(W):
    e = os.environ
    inside = [x for x in e.get("V_INSIDE", "").split(",") if x] or ["127.0.0.0/8"]
    probes = [{"kind": "tcp", "host": "127.0.0.1", "port": int(e["V_CONTROL_PORT"]), "timeout": 3, "role": "control",
               "source": "control listener started by this script on loopback"}]
    if e.get("V_EXTRA_CONTROL"):
        eh, _, ep = e["V_EXTRA_CONTROL"].rpartition(":")
        probes.append({"kind": "tcp", "host": eh, "port": int(ep), "timeout": 3, "role": "control",
                       "source": "control peer on the veth (inside the kept-reachable subnet)"})
    for c in [x for x in e.get("V_CANARIES", "").split(",") if x]:
        h, _, p = c.rpartition(":")
        probes.append({"kind": "tcp", "host": h, "port": int(p), "timeout": 3, "source": "operator canary"})
    cfg = {"state_dir": W + "/state", "log_file": W + "/state/log/decisions.jsonl", "proc_root": "/proc",
           "nft_bin": e["V_NFT"], "systemd_run_bin": "/bin/false", "resolv_path": W + "/etc/resolv.conf",
           "hosts_path": W + "/etc/hosts", "inside_cidrs": inside, "auto_restore_minutes": 0,
           "probes_enabled": True, "probe_resolvers": e.get("V_NORES") != "1", "probe_gateway": e.get("V_NORES") != "1", "cut_probes": probes,
           "return_checks": [], "return_builtin_integrity": False,
           "triggers": {k: {"enabled": False} for k in ("egress_unlisted", "beacon", "volume", "integrity", "advisory")},
           "wrap": {"enabled": False, "pub_key": "", "pub_sha256": "", "deks": []}}
    if e.get("V_WRAP") == "1":
        pub = W + "/keys/island.pub"
        cfg["wrap"] = {"enabled": True, "pub_key": pub, "pub_sha256": hashlib.sha256(open(pub, "rb").read()).hexdigest(),
                       "deks": [{"path": W + "/app/test.dek", "out": W + "/app/test.dek.wrapped"}]}
    json.dump(cfg, open(cfgpath(W), "w"), indent=1)


def load(W):
    cfg = islandd.load_cfg(cfgpath(W))
    return cfg, json.load(open(W + "/state/state.json"))


def where(cfg, p):
    ip = islandd.probe_ip(p)
    try:
        import ipaddress
        a = ipaddress.ip_address(ip)
        if a.is_loopback:
            return "loopback"
    except Exception:
        pass
    return "inside_cidrs" if islandd.stays_reachable(cfg, p) else "outside"


def sample(W, label):
    cfg, st = load(W)
    out = []
    for p in (st.get("probe_baseline") or {}).get("targets", []):
        r = islandd.run_probe(p)
        out.append({"label": islandd.probe_label(p), "answered": r["answered"], "broken": r["broken"], "error": r["error"]})
    with open(W + "/samples.jsonl", "a") as f:
        f.write(json.dumps({"at": label, "ts": islandd.now(), "probes": out}) + "\n")
    print("sampled %d probe(s) at %s" % (len(out), label))


def baseline(W):
    """Print what answered while NOT cut. Exit 0 only if there is an informative outside probe and a working control."""
    cfg, st = load(W)
    b = st.get("probe_baseline") or {}
    tg, res = b.get("targets", []), b.get("results", {})
    inf = ctl = 0
    for i, p in enumerate(tg):
        ans = bool(res.get(islandd.probe_label(p)))
        role = p.get("role", "test")
        print("  probe %d: role=%s where=%s kind=%s source=%s answered_before=%s" % (i + 1, role, where(cfg, p), p["kind"], p.get("source"), "yes" if ans else "NO"))
        if role == "control" and ans:
            ctl += 1
        if role != "control" and ans:
            inf += 1
    print("  informative outside probes: %d | working controls: %d" % (inf, ctl))
    sys.exit(0 if inf and ctl else 3)


def yn(x):
    return "yes" if x else "NO"


def report(W, env):
    cfg, st = load(W)
    lines, problems = [], []
    mode = env["V_MODE"]
    cv = st.get("cut_verification") or {}
    b = st.get("probe_baseline") or {}
    samples = [json.loads(x) for x in open(W + "/samples.jsonl")] if os.path.exists(W + "/samples.jsonl") else []
    log_head, n = "none", 0
    if os.path.exists(cfg["log_file"]):
        for line in open(cfg["log_file"]):
            j = json.loads(line)
            log_head, n = j["hash"], j["seq"]
    chain = subprocess.run([sys.executable, HERE + "/islandd.py", "--config", cfgpath(W), "verify-log"], capture_output=True, text=True)
    chain_ok = chain.returncode == 0
    L = lines.append
    L("%s | island verify-on-host result" % islandd.SIG)
    L("date_utc: %s" % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    ns = env.get("V_SCOPE") == "namespace"
    L("mode: %s" % ((("REAL CUT in a NETWORK NAMESPACE joined by a veth pair: real kernel, real nft, real drop." if env["V_NFT_ELF"] == "yes" else "CUT in a NETWORK NAMESPACE with a SHIM nft: not a real nft.") + " The host's own network stack was NOT cut." if ns else "REAL CUTOVER of this host (bounded window)") if mode == "real" else "DRY-RUN: nothing was cut"))
    L("kernel: %s" % env["V_KERNEL"])
    L("nft: %s | compiled binary: %s | real: %s" % (env["V_NFTVER"], env["V_NFT_ELF"], "YES" if env["V_NFT_ELF"] == "yes" else "NO (shim or script)"))
    L("daemon: islandd %s | islandd.py sha256 %s | islandwrap.py sha256 %s | python %s" % (islandd.VERSION, env["V_SHA_D"], env["V_SHA_W"], env["V_PY"]))
    L("inside_cidrs kept reachable: %s (control listener on loopback)" % ", ".join(cfg["inside_cidrs"]) if env.get("V_SHOW") == "1" else "inside_cidrs kept reachable: %d entr%s (addresses hidden, --show-targets to print)" % (len(cfg["inside_cidrs"]), "y" if len(cfg["inside_cidrs"]) == 1 else "ies"))
    tg = b.get("targets", [])
    L("probes (role, where, then answered at each stage):")
    stages = [(s["at"], s["probes"]) for s in samples]
    control_all = True
    have_control = False
    for i, p in enumerate(tg):
        lab = islandd.probe_label(p)
        role = p.get("role", "test")
        row = ["before the cut=%s" % ("yes" if (b.get("results") or {}).get(lab) else "NO")]
        for at, pl in stages:
            m = next((x for x in pl if x["label"] == lab), None)
            if m is not None:
                row.append("%s=%s" % (at, yn(m["answered"])))
        if role == "control":
            have_control = True
            ans = [(b.get("results") or {}).get(lab)] + [next((x["answered"] for x in pl if x["label"] == lab), None) for at, pl in stages if at in ("during-cut", "after-restore")]
            if not all(a for a in ans if a is not None) or not (b.get("results") or {}).get(lab):
                control_all = False
        name = lab if env.get("V_SHOW") == "1" else "%s (%s)" % (p["kind"], p.get("source"))
        L("  %d. %s | %s | %s | %s" % (i + 1, role, where(cfg, p), name, "; ".join(row)))
    cvs = cv.get("state")
    L("cut verification (daemon): state=%s verified=%s | %s" % (cvs, cv.get("verified"), cv.get("level")))
    if mode == "real":
        L("control answered throughout (before, during the cut, after restore): %s" % ("yes" if have_control and control_all else "NO"))
    wrap = st.get("wrap_state") or {}
    wr = env.get("V_WRAPRESULT", "")
    L("wrap: %s" % wr if wr else "wrap: %s" % ("not run (dry-run)" if mode != "real" else json.dumps({k: wrap.get(k) for k in ("enabled", "verified")})))
    L("restore: %s" % env.get("V_RESTORE", "not applicable (dry-run)"))
    L("log: head hash %s | %d entries | hash chain %s" % (log_head, n, "intact" if chain_ok else "BROKEN"))
    if mode == "real":
        if env["V_NFT_ELF"] != "yes":
            verdict = "NOT EVIDENCE: nft here is a shim or script, not a compiled binary"
        else:
            if cvs != "packets":
                problems.append("cut verification is %s, not packets" % cvs)
            if not (have_control and control_all):
                problems.append("control did not answer throughout")
            if env.get("V_RESTORE_OK") != "1":
                problems.append("restore not confirmed")
            if env.get("V_WRAP_OK") == "0":
                problems.append("wrap round trip failed")
            verdict = ("PASS" + (" (namespace scope, not the host stack)" if ns else "")) if not problems else "FAIL: " + "; ".join(problems)
        L("result: %s" % verdict)
    else:
        L("result: DRY-RUN ONLY, no claim about packets")
    L("does not prove: one run on one host and one kernel on this date says nothing about other kernels, other firewalls (docker, iptables-nft, cloud security groups), IPv6, connections already open, or the unwrap beyond a throwaway key made by this script.")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    c, W = sys.argv[1], sys.argv[2]
    if c == "mkconfig":
        mkconfig(W)
    elif c == "sample":
        sample(W, sys.argv[3])
    elif c == "baseline":
        baseline(W)
    elif c == "report":
        sys.exit(report(W, os.environ))
