# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
from __future__ import annotations
import argparse
import json
import sys
import urllib.request
from pathlib import Path

from . import discovery, history, parsers, report as rpt
from .analysis import analyze


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tahsin")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="analyse CBOM/openssl/testssl/nmap/list files")
    a.add_argument("files", nargs="+")
    a.add_argument("--org", default="")
    a.add_argument("--settings", help="JSON file with settings overrides")
    a.add_argument("--format", choices=["html", "json", "csv"], default="html")
    a.add_argument("--lang", choices=["ar", "en", "both"], default="both")
    a.add_argument("--out", default="-")

    d = sub.add_parser("discover", help="agent: scan targets you are authorised to scan, write a CBOM")
    d.add_argument("--tls", action="append", default=[], metavar="HOST[:PORT]")
    d.add_argument("--probe-kex", action="store_true", help="experimental OpenSSL CLI probe")
    d.add_argument("--certs", metavar="DIR")
    d.add_argument("--code", metavar="DIR")
    d.add_argument("--i-have-authorization", action="store_true", required=True)
    d.add_argument("--out", default="cbom.json")

    p = sub.add_parser("push", help="upload a CBOM to the API")
    p.add_argument("file")
    p.add_argument("--url", required=True)
    p.add_argument("--api-key", required=True)

    k = sub.add_parser("keys", help="API key admin (local DB)")
    k.add_argument("action", choices=["create"])
    k.add_argument("--org", required=True)
    k.add_argument("--plan", default="free", choices=["free", "pro", "enterprise"])
    k.add_argument("--db", default="tahsin.db")

    args = ap.parse_args(argv)
    if args.cmd == "analyze":
        assets = []
        for f in args.files:
            assets += parsers.parse_source(Path(f).name, Path(f).read_bytes())
        cfg = json.loads(Path(args.settings).read_text()) if args.settings else {}
        cfg.setdefault("org", args.org)
        rep = analyze(assets, cfg)
        text = {"html": lambda: rpt.to_html(rep, args.lang), "json": lambda: rpt.to_json(rep), "csv": lambda: rpt.to_csv(rep)}[args.format]()
        (sys.stdout.write(text) if args.out == "-" else Path(args.out).write_text(text, encoding="utf-8"))
    elif args.cmd == "discover":
        assets, warns = [], []
        for t in args.tls:
            host, _, port = t.partition(":")
            for fn in (discovery.scan_tls,) + ((discovery.probe_kex,) if args.probe_kex else ()):
                try:
                    r = fn(host, int(port or 443))
                    assets += r[0]; warns += r[1]
                except Exception as e:  # report and continue
                    warns.append(f"{t}: {e}")
        for fn, path in ((discovery.scan_files, args.certs), (discovery.scan_code, args.code)):
            if path:
                r = fn(path); assets += r[0]; warns += r[1]
        Path(args.out).write_text(json.dumps(discovery.to_cbom(assets), indent=2), encoding="utf-8")
        print(f"{len(assets)} assets -> {args.out}")
        for w in warns:
            print("warning:", w, file=sys.stderr)
    elif args.cmd == "push":
        body = json.dumps({"sources": [{"name": Path(args.file).name, "content": Path(args.file).read_text(), "format": "cbom"}]}).encode()
        req = urllib.request.Request(args.url.rstrip("/") + "/v1/analyze", body, {"Content-Type": "application/json", "X-API-Key": args.api_key})
        print(urllib.request.urlopen(req, timeout=60).read().decode()[:2000])
    elif args.cmd == "keys":
        print(history.create_key(history.connect(args.db), args.org, args.plan))
