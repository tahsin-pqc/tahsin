#!/usr/bin/env python3
# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Compare the daemon the verifier carries with the daemon this repository publishes.

TAH-002: verify-on-host.sh embeds a base64 tar of the island daemon. Until that payload is generated
from daemon/**, the two can drift silently: the file that runs on a kernel is not the file anyone
reads. This script names the drift instead of assuming it is absent.

Exit 0 only when every component in the payload matches the file of the same name in daemon/.
Exit 1 when a component differs, is missing on either side, or the payload will not unpack.
Exit 2 when the inputs themselves are missing (so a broken checkout is not read as a clean result).

Usage: python3 scripts/check-island-bundle.py [--repo DIR] [--json]
"""
import argparse
import base64
import hashlib
import io
import json
import os
import sys
import tarfile

COMPONENTS = ("islandd.py", "islandwrap.py", "islanddiscover.py", "vhelper.py")
MARKER = "__PAYLOAD__"


def payload_bytes(verifier_path):
    with open(verifier_path, "rb") as f:
        data = f.read()
    marker = b"\n" + MARKER.encode() + b"\n"
    at = data.find(marker)
    if at < 0:
        raise SystemExit("no %s marker in %s" % (MARKER, verifier_path))
    return base64.b64decode(data[at + len(marker):])


def payload_files(raw):
    out = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            name = os.path.basename(m.name)
            out[name] = tf.extractfile(m).read()
    return out


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()

    verifier = os.path.join(a.repo, "verify-on-host.sh")
    daemon = os.path.join(a.repo, "daemon")
    for p in (verifier, daemon):
        if not os.path.exists(p):
            print("missing input: %s" % p, file=sys.stderr)
            return 2

    inside = payload_files(payload_bytes(verifier))
    rows, drift = [], 0
    for name in COMPONENTS:
        got = inside.get(name)
        src_path = os.path.join(daemon, name)
        src = None
        if os.path.exists(src_path):
            with open(src_path, "rb") as f:
                src = f.read()
        if got is None:
            state = "missing in payload"
        elif src is None:
            state = "missing in daemon/"
        elif sha(got) == sha(src):
            state = "match"
        else:
            state = "DIFFERS"
        if state != "match":
            drift += 1
        rows.append({
            "component": name,
            "payload_sha256": sha(got) if got is not None else None,
            "daemon_sha256": sha(src) if src is not None else None,
            "payload_bytes": len(got) if got is not None else 0,
            "daemon_bytes": len(src) if src is not None else 0,
            "state": state,
        })
    extra = sorted(set(inside) - set(COMPONENTS))

    if a.json:
        print(json.dumps({"drift": drift, "components": rows, "payload_only": extra}, indent=1))
    else:
        print("payload in verify-on-host.sh vs daemon/ (sha256)")
        for r in rows:
            print("  %-20s %-16s payload %s  daemon %s" % (
                r["component"], r["state"],
                (r["payload_sha256"] or "-")[:16], (r["daemon_sha256"] or "-")[:16]))
        if extra:
            print("  payload carries files with no counterpart in daemon/: %s" % ", ".join(extra))
        print("result: %s" % ("MATCH" if drift == 0 else "DRIFT (%d component(s))" % drift))
    return 0 if drift == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
