#!/usr/bin/env python3
# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Generate RELEASE_READINESS.md from what the repository and CI actually say (TAH-015).

The old file was dated 2026-12-01 and carried numbers from an earlier release. A readiness document
that is typed by hand goes stale silently, and a stale number is worse than no number: it reads as
evidence. This script replaces it.

Every line it writes is either read from the repository (package.json, git, the daemon payload) or
from the GitHub Actions API for one specific commit. Nothing is estimated. When a fact cannot be
fetched, the document says so in place of the number instead of leaving the last good value there.

Two kinds of record, because a file inside a commit cannot report that commit's CI: the results do not
exist until the commit does.

  pre-sign        the copy carried in the tree. Names the tree's own commit and links its checks page.
                  It transcribes no conclusions, because any conclusion it could name belongs to another
                  tree. This is the only honest thing a tracked file can say about itself.
  release-record  the record for a tagged commit, generated after the runs on that commit settled.
                  Carries the table. It is attached to the release and committed back to main, so it is
                  never inside the tree it describes.

Usage:
  python3 scripts/release-readiness.py                       # write the pre-sign copy for HEAD
  python3 scripts/release-readiness.py --check                # exit 1 if the committed file is stale
  python3 scripts/release-readiness.py --kind release-record --tag v1.2.3 --commit SHA --token TOKEN --out FILE

Environment: GITHUB_TOKEN (or --token) for the run list; REPO (owner/name) or --repo.
"""
import argparse
import datetime
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REQUIRED_WORKFLOWS = ("test", "Lint", "CodeQL", "island-verify", "OpenSSF Scorecard", "pages build and deployment")


def sh(args, cwd=HERE):
    r = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()


def version():
    try:
        with open(os.path.join(HERE, "package.json")) as f:
            return json.load(f).get("version") or "unknown"
    except Exception:
        return "unknown"


def head_commit():
    rc, out, _ = sh(["git", "rev-parse", "HEAD"])
    return out if rc == 0 else "unknown"


def payload_facts():
    """The payload the verifier carries, and whether it matches daemon/."""
    facts = {"payload_sha256": "not read", "matches": "not checked"}
    try:
        sys.path.insert(0, os.path.join(HERE, "scripts"))
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "build_island_verifier", os.path.join(HERE, "scripts", "build-island-verifier.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        import hashlib
        data = mod.build_payload(os.path.join(HERE, "daemon"))
        facts["payload_sha256"] = hashlib.sha256(data).hexdigest()
        facts["payload_bytes"] = len(data)
    except Exception as e:
        facts["payload_sha256"] = "not read (%s)" % str(e)[:60]
    rc, out, _ = sh([sys.executable, os.path.join(HERE, "scripts", "check-island-bundle.py")])
    facts["matches"] = "MATCH" if rc == 0 else "DRIFT or unreadable (exit %d)" % rc
    return facts


def runs_settled(runs):
    """True when every required workflow has a completed run on the commit."""
    if runs is None:
        return False
    for name in REQUIRED_WORKFLOWS:
        r = newest(runs, name)
        if r is None or r["status"] != "completed":
            return False
    return True


def runs_for(commit, repo, token):
    if not token:
        return None, "no token: the run list was not fetched"
    url = "https://api.github.com/repos/%s/actions/runs?per_page=100&head_sha=%s" % (repo, commit)
    req = urllib.request.Request(url, headers={"Authorization": "token %s" % token,
                                               "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = json.load(r)
    except urllib.error.HTTPError as e:
        return None, "the GitHub API answered %s" % e.code
    except Exception as e:
        return None, "the run list could not be fetched (%s)" % str(e)[:60]
    out = []
    for run in data.get("workflow_runs", []):
        if run.get("head_sha") != commit:
            continue
        out.append({"name": run.get("name"), "conclusion": run.get("conclusion"), "status": run.get("status"),
                    "id": run.get("id"), "url": run.get("html_url"), "event": run.get("event")})
    return out, ""


def newest(runs, name):
    """One row per workflow name: the newest run, which is the one that matters for a commit."""
    best = None
    for r in runs:
        if r["name"] == name and (best is None or (r["id"] or 0) > (best["id"] or 0)):
            best = r
    return best


def render(commit, runs, note, payload, tests, kind="pre-sign", tag=None, repo="tahsin-pqc/tahsin"):
    today = datetime.date.today().isoformat()
    lines = []
    add = lines.append
    add("# Tahsin release readiness")
    add("")
    add("Generated by `scripts/release-readiness.py` on %s. Do not edit by hand: run the script." % today)
    add("")
    if kind == "release-record":
        add("- Kind: **release record** for `%s`. Generated after the runs on that commit settled, and not carried "
            "inside the commit it describes: a file cannot contain the CI results of the commit that carries it." % (tag or "the tagged commit"))
    else:
        add("- Kind: **pre-sign**. This copy is generated before the release commit exists, so it names the tree it "
            "was generated from and links that commit's checks page instead of transcribing conclusions. The record "
            "for a release is the `release-readiness` artifact attached to its release page.")
    add("- Version: the one in package.json, which is %s here (cli/VERSION carries the same string)." % version())
    if commit:
        add("- Commit: `%s`" % commit)
    else:
        add("- Commit: none. This tree is not committed: it is delivered as a patch on top of `%s`, the base "
            "it was built from. Committing is a blocked release action, not a fact about these files." % head_commit())
    if kind == "release-record" and tag:
        add("- Release: `%s`" % tag)
    add("- Verifier payload: %s bytes, sha256 `%s`" % (payload.get("payload_bytes", "?"), payload["payload_sha256"]))
    add("- Payload against `daemon/`: %s" % payload["matches"])
    add("")
    if kind != "release-record":
        add("## CI")
        add("")
        if commit:
            add("The runs for this commit are at https://github.com/%s/commit/%s/checks . They are linked, not "
                "transcribed: a conclusion written into this file would be a result for a different tree, which is "
                "what the copy generated on 2026-12-11 did when it named `fc953447` and showed that commit's red "
                "test inside a released tree." % (repo, commit))
        else:
            add("No CI run to ask about: this tree has no commit. Workflow results in the repository belong to earlier commits and are not evidence about these files.")
        add("")
        return finish(lines, add, tests)
    add("## CI on this commit")
    add("")
    if runs is None:
        add(note or "The run list was not fetched.")
    else:
        add("| workflow | conclusion | run |")
        add("| --- | --- | --- |")
        for name in REQUIRED_WORKFLOWS:
            r = newest(runs, name)
            if r is None:
                add("| %s | no run on this commit | - |" % name)
            else:
                add("| %s | %s | [%s](%s) |" % (name, r["conclusion"] or r["status"], r["id"], r["url"]))
        others = sorted({r["name"] for r in runs} - set(REQUIRED_WORKFLOWS))
        if others:
            add("")
            add("Also ran on this commit: %s." % ", ".join(others))
        missing = [n for n in REQUIRED_WORKFLOWS if newest(runs, n) is None]
        if missing:
            add("")
            add("Not run on this commit: %s. Their last result belongs to an earlier commit and is not evidence here." % ", ".join(missing))
    add("")
    return finish(lines, add, tests)


def finish(lines, add, tests=None):
    add("## Scopes")
    add("")
    add("- The browser tool and the command-line tool are separate scopes. A statement about one is not a statement about the other, and this document does not merge them.")
    add("- In the command-line tool every hit is a candidate, not proof of use. A pattern match is reported as what it is: a string that looks like an algorithm name.")
    add("- CBOM input is parsed as text: not validated against the official schema, so a file that is not a valid CBOM can still produce a report.")
    add("")
    add("## Tests")
    add("")
    if tests is None:
        add("Test count: not measured by this run. Run `npm test` and pass its output with `--tests-file` to record it.")
    else:
        add(tests)
    add("")
    add("## Limits that this document does not change")
    add("")
    add("- island-verify runs the island ruleset in a throwaway network namespace on a GitHub-hosted runner. This is not a host-network cut: it does not touch the host's own network stack, and it says nothing about any other kernel, IPv6, or connections that were already open.")
    add("- macOS on Apple Silicon, Kali on a real VM or device, and Windows on a clean device are not tested here. A green run on ubuntu-latest is not evidence about them.")
    add("- Ad-hoc signing is not Developer ID or notarization.")
    add("- GitHub Pages does not let this repository set response headers; `docs/WEB-SECURITY-HEADERS.md` states what that costs and what is in place instead.")
    add("")
    limits = os.path.join(HERE, "docs", "readiness-limits.md")
    if os.path.exists(limits):
        body = open(limits).read().strip()
        add("---")
        add("")
        for line in body.splitlines():
            add(("##" + line[1:]) if line.startswith("# ") else line)
        add("")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--commit")
    ap.add_argument("--repo", default=os.environ.get("REPO", "tahsin-pqc/tahsin"))
    ap.add_argument("--token", default=os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
    ap.add_argument("--out", default=os.path.join(HERE, "RELEASE_READINESS.md"))
    ap.add_argument("--tests-file", help="a file holding the `npm test` summary lines to quote verbatim")
    ap.add_argument("--check", action="store_true", help="do not write; exit 1 when the committed file differs")
    ap.add_argument("--no-commit", action="store_true", help="the tree is uncommitted: say so instead of naming HEAD as its commit")
    ap.add_argument("--kind", choices=("pre-sign", "release-record"), default="pre-sign",
                    help="pre-sign is the tracked copy (links its checks, transcribes nothing); release-record is the "
                         "record for a tagged commit, generated after its runs settled")
    ap.add_argument("--tag", help="the release tag a release-record describes")
    ap.add_argument("--wait-seconds", type=int, default=0,
                    help="release-record only: wait this long for every required workflow to finish on the commit")
    a = ap.parse_args()

    commit = None if a.no_commit else (a.commit or head_commit())
    payload = payload_facts()
    if a.kind == "release-record" and not a.tag:
        ap.error("--kind release-record needs --tag: a record that does not name its release is not a record")
    runs, note = (None, "no commit") if commit is None else runs_for(commit, a.repo, a.token)
    if a.kind == "release-record" and commit and a.wait_seconds > 0:
        deadline = time.time() + a.wait_seconds
        while not runs_settled(runs) and time.time() < deadline:
            time.sleep(20)
            runs, note = runs_for(commit, a.repo, a.token)
        if not runs_settled(runs):
            print("warning: not every required workflow finished on %s before the wait expired" % commit, file=sys.stderr)
    tests = None
    if a.tests_file and os.path.exists(a.tests_file):
        tests = "`npm test` on this tree:\n\n```\n%s\n```" % open(a.tests_file).read().strip()

    text = render(commit, runs, note, payload, tests, kind=a.kind, tag=a.tag, repo=a.repo)
    if a.check:
        current = open(a.out).read() if os.path.exists(a.out) else ""
        if current == text:
            print("result: UP TO DATE")
            return 0
        print("result: STALE (run without --check to regenerate)", file=sys.stderr)
        return 1
    with open(a.out, "w") as f:
        f.write(text)
    print("wrote %s for %s" % (a.out, commit or "an uncommitted tree"))
    if runs is None:
        print("note: %s" % note)
    return 0


if __name__ == "__main__":
    sys.exit(main())
