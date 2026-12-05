#!/usr/bin/env python3
# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Write the `npm test` summary block from the test workflow's own log for one commit.

The release job runs after the test job, on the same commit. Rather than re-running the suite to get
counts, this reads the log of the test workflow run on that commit and pulls out its summary lines, so
RELEASE_READINESS.md quotes the run that actually tested the commit. If no completed run exists, it
says so and exits 0: the readiness file then says the count was not measured, which is true.

Usage: python3 scripts/test-summary.py --commit SHA [--repo owner/name] [--token TOKEN] > tests.txt
"""
import argparse, io, json, os, sys, time, urllib.request, zipfile

API = "https://api.github.com"


def get(url, token, raw=False):
    req = urllib.request.Request(url, headers={
        "Authorization": "token %s" % token,
        "Accept": "application/vnd.github+json",
        "User-Agent": "tahsin-readiness",
    })
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read()
    return data if raw else json.loads(data)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--commit", required=True)
    ap.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "tahsin-pqc/tahsin"))
    ap.add_argument("--token", default=os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
    ap.add_argument("--wait-seconds", type=int, default=0,
                    help="wait this long for the test workflow run on the commit to finish")
    a = ap.parse_args()
    if not a.token:
        print("test count: not measured (no token to read the run list)")
        return 0
    deadline = time.time() + a.wait_seconds
    done = []
    while True:
        try:
            runs = get("%s/repos/%s/actions/workflows/test.yml/runs?head_sha=%s&per_page=5"
                       % (API, a.repo, a.commit), a.token).get("workflow_runs", [])
        except Exception as e:
            print("test count: not measured (%s)" % e)
            return 0
        done = [r for r in runs if r.get("status") == "completed"]
        if done or time.time() >= deadline:
            break
        time.sleep(20)
    if not done:
        print("test count: not measured (the test workflow has no completed run on this commit)")
        return 0
    run = done[0]
    try:
        blob = get("%s/repos/%s/actions/runs/%s/logs" % (API, a.repo, run["id"]), a.token, raw=True)
        z = zipfile.ZipFile(io.BytesIO(blob))
    except Exception as e:
        print("test count: not measured (log unavailable: %s)" % e)
        return 0
    lines = []
    for name in z.namelist():
        for line in z.read(name).decode("utf-8", "replace").splitlines():
            s = line.strip()
            # GitHub prefixes each log line with a timestamp; keep only the summary itself.
            for key in ("# tests ", "# pass ", "# fail ", "# skipped "):
                i = s.find(key)
                if i >= 0:
                    lines.append(s[i:])
                    break
    if not lines:
        print("test count: not measured (no summary block in the log)")
        return 0
    # The log carries one block per attempt; the last four lines are the final summary.
    tail = lines[-4:]
    order = ["# tests ", "# pass ", "# fail ", "# skipped "]
    picked = {}
    for s in tail:
        for k in order:
            if s.startswith(k):
                picked[k] = s
    for k in order:
        print(picked.get(k, "%snot reported" % k))
    print("run: https://github.com/%s/actions/runs/%s" % (a.repo, run["id"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
