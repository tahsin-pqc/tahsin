#!/usr/bin/env python3
# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Regenerate the payload that verify-on-host.sh carries, from daemon/.

TAH-002: the verifier must run the daemon this repository publishes. Before this script the payload
was built by hand, so the file that ran on a kernel could be a different file from the one anyone
reads (it was: islandd.py in the payload was 1382 lines and daemon/islandd.py was 835, and the
payload still carried a run_wrap bug that daemon/ had already fixed).

This script is the only supported way to change the payload. It is deterministic: same daemon/
bytes in, byte-identical payload out, so `git diff` after a rebuild shows nothing unless a component
actually changed. Pair it with scripts/check-island-bundle.py, which reads the payload back and
compares it against daemon/; that check runs in the island-verify workflow.

Usage:
  python3 scripts/build-island-verifier.py            # rewrite verify-on-host.sh in place
  python3 scripts/build-island-verifier.py --check     # exit 1 if the payload is not current
  python3 scripts/build-island-verifier.py --repo DIR
"""
import argparse
import base64
import gzip
import hashlib
import io
import os
import sys
import tarfile
import textwrap

COMPONENTS = ("islandd.py", "islandwrap.py", "islanddiscover.py", "vhelper.py")
MARKER = b"\n__PAYLOAD__\n"


def read_components(daemon_dir):
    out = []
    for name in COMPONENTS:
        path = os.path.join(daemon_dir, name)
        if not os.path.isfile(path):
            raise SystemExit("missing component: %s" % path)
        with open(path, "rb") as f:
            out.append((name, f.read()))
    return out


def build_payload(daemon_dir):
    """A gzip tar of the four components, byte-identical for identical inputs.

    Fixed mtime, uid/gid, uname/gname and mode keep the archive stable across machines and checkouts;
    the gzip header time is pinned to 0 for the same reason.
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for name, data in read_components(daemon_dir):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            ti.mtime = 0
            ti.mode = 0o644
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ""
            ti.type = tarfile.REGTYPE
            tf.addfile(ti, io.BytesIO(data))
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode="wb", compresslevel=9, mtime=0) as g:
        g.write(buf.getvalue())
    return gz.getvalue()


def encode(payload):
    b64 = base64.b64encode(payload).decode("ascii")
    return "\n".join(textwrap.wrap(b64, 76)) + "\n"


def split_verifier(text):
    at = text.find(MARKER.decode("ascii"))
    if at < 0:
        raise SystemExit("no __PAYLOAD__ marker in verify-on-host.sh")
    head = text[: at + len(MARKER)]
    return head


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--check", action="store_true", help="do not write; exit 1 when the payload is stale")
    a = ap.parse_args()

    verifier = os.path.join(a.repo, "verify-on-host.sh")
    daemon_dir = os.path.join(a.repo, "daemon")
    with open(verifier, "r", encoding="utf-8") as f:
        current = f.read()

    payload = build_payload(daemon_dir)
    wanted = split_verifier(current) + encode(payload)

    for name, data in read_components(daemon_dir):
        print("  %s  %s" % (hashlib.sha256(data).hexdigest()[:16], name))
    print("payload: %d bytes, sha256 %s" % (len(payload), hashlib.sha256(payload).hexdigest()))

    if current == wanted:
        print("result: UP TO DATE")
        return 0
    if a.check:
        print("result: STALE (run without --check to regenerate)", file=sys.stderr)
        return 1
    with open(verifier, "w", encoding="utf-8") as f:
        f.write(wanted)
    print("result: REGENERATED verify-on-host.sh")
    return 0


if __name__ == "__main__":
    sys.exit(main())
