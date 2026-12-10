#!/usr/bin/env bash
# Tahsin · تحصين | Island mode: the page reading the daemon's own status, on this host, now.
#
# What this does, in order, all on the machine it runs on and all under one temporary directory:
#   1. starts daemon/islandd.py against a fresh state directory of its own (never /var/lib/tahsin-island),
#      disarmed, probes off, so it can inspect this host's own stack and log what it sees;
#   2. publishes the two files the page reads next to a copy of the page: the daemon's status file as
#      island/status.json, and its decision log as island/decisions.jsonl. They are copied, not linked:
#      the daemon also keeps its own internal state.json in its state directory, and that is a different
#      file with a different shape, so the published copy must live outside that directory;
#   3. serves that copy on 127.0.0.1 and opens island.html in headless Chrome, in Arabic and in English;
#   4. asserts what the page says, and writes the page's own view, both files it read, and screenshots
#      into the output directory.
#
# A PASS means: on this host, at this time, the daemon process ran and wrote its status and decision log,
# it computed a dry-run ruleset and applied nothing, and the page read that status file, said so, and
# verified the log's hash chain in the browser.
# A PASS does NOT mean: that the ruleset loaded in a kernel, that the network was cut, that a return ran,
# that detection works, or anything about any other host. The page keeps saying what it does not prove.
# It also does not mean the daemon is a service: this starts it by hand for the length of the run.
#
# Needs no secret, no root and no paid feature: python3, Chrome, and the repository as checked out.
# The only network use is 127.0.0.1. Nothing is installed and nothing outside the temporary directory is
# written, except the output directory you name.
#
# usage: scripts/island-live-read.sh [--out DIR] [--port N] [--budget-ms N] [--keep]
set -u
set -o pipefail

OUT=""
PORT=8137
BUDGET=15000
KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="${2:-}"; shift 2 ;;
    --port) PORT="${2:-}"; shift 2 ;;
    --budget-ms) BUDGET="${2:-}"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

say() { printf '%s\n' "$*"; }
fail() {
  printf '::error::%s\n' "$*" >&2
  printf 'FAILED: %s\n' "$*" >&2
  exit 1
}

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$ROOT/daemon/islandd.py" ] || fail "daemon/islandd.py not found under $ROOT"
[ -f "$ROOT/island.html" ] || fail "island.html not found under $ROOT"

CHROME=""
for c in google-chrome google-chrome-stable chromium chromium-browser; do
  if command -v "$c" >/dev/null 2>&1; then CHROME="$(command -v "$c")"; break; fi
done
[ -n "$CHROME" ] || fail "no Chrome or Chromium on PATH: this check drives the real page in a real browser"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/island-live-XXXXXX")" || fail "mktemp failed"
STATE="$WORK/state"
WEB="$WORK/web"
mkdir -p "$STATE" "$WEB/island" || fail "cannot create $WORK"

DPID=""; PPID_PUB=""; SPID=""
cleanup() {
  [ -n "$PPID_PUB" ] && kill "$PPID_PUB" 2>/dev/null
  [ -n "$SPID" ] && kill "$SPID" 2>/dev/null
  [ -n "$DPID" ] && kill "$DPID" 2>/dev/null
  [ -n "$DPID" ] && wait "$DPID" 2>/dev/null
  if [ "$KEEP" = "1" ]; then say "kept the working directory: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

# ---- the page and what it loads, copied so the daemon's state directory is never inside the web root
ASSETS="island.html design.css components.css fonts i18n favicon.svg favicon-32.png og.png"
for a in $ASSETS; do
  [ -e "$ROOT/$a" ] || fail "the page needs $a and it is not in the tree; if it was renamed, update this list"
  cp -a "$ROOT/$a" "$WEB/" || fail "cannot copy $a"
done
# A test harness, in the temporary web root only: the site keeps the reader's language in localStorage,
# so this sets the same key on the same origin and then loads the page. It is not part of the site.
cat > "$WEB/_lang-en.html" <<'HTML'
<!doctype html><meta charset="utf-8"><title>language harness</title>
<script>try{localStorage.setItem('tahsin.lang','en')}catch(e){};location.replace('island.html')</script>
HTML

cat > "$WORK/config.json" <<JSON
{"state_dir":"$STATE","log_file":"$STATE/decisions.jsonl","poll_seconds":3,
 "probes_enabled":false,"inside_cidrs":["10.20.0.0/24"],"dry_run_cooldown_seconds":5}
JSON

# ---- 1. the daemon, on this host, against its own fresh state directory
say "host: $(uname -srm)"
say "chrome: $("$CHROME" --version 2>/dev/null | head -1)"
say "starting the daemon"
( cd "$ROOT" && exec python3 daemon/islandd.py --config "$WORK/config.json" run ) >"$WORK/daemon.log" 2>&1 &
DPID=$!
for _ in $(seq 1 60); do
  [ -f "$STATE/status.json" ] && break
  kill -0 "$DPID" 2>/dev/null || fail "the daemon exited before writing a status file; see daemon.log"
  sleep 1
done
[ -f "$STATE/status.json" ] || fail "no status.json after 60 s"

# ---- 2. publish the two files the page reads, log first so it is never behind the status file
(
  while kill -0 "$DPID" 2>/dev/null; do
    cp "$STATE/decisions.jsonl" "$WEB/island/decisions.jsonl.tmp" 2>/dev/null &&
      mv "$WEB/island/decisions.jsonl.tmp" "$WEB/island/decisions.jsonl"
    cp "$STATE/status.json" "$WEB/island/status.json.tmp" 2>/dev/null &&
      mv "$WEB/island/status.json.tmp" "$WEB/island/status.json"
    sleep 1
  done
) &
PPID_PUB=$!

# ---- wait for a dry run in the log: that is the daemon doing work on this host, not just starting
DRY=0
for _ in $(seq 1 90); do
  if grep -q '"event": "cutover_dry_run"' "$STATE/decisions.jsonl" 2>/dev/null; then DRY=1; break; fi
  kill -0 "$DPID" 2>/dev/null || break
  sleep 1
done
[ "$DRY" = "1" ] || { tail -20 "$WORK/daemon.log" >&2; fail "no cutover_dry_run in the decision log after 90 s"; }
[ -f "$WEB/island/status.json" ] || fail "the published copy island/status.json never appeared"

# ---- 3. serve the copy and open the page in a browser
( cd "$WEB" && exec python3 -m http.server "$PORT" --bind 127.0.0.1 ) >"$WORK/http.log" 2>&1 &
SPID=$!
python3 - "$PORT" <<'PY' || fail "the page was not served on 127.0.0.1"
import sys, time, urllib.request
port = sys.argv[1]
for _ in range(50):
    try:
        with urllib.request.urlopen("http://127.0.0.1:%s/island.html" % port, timeout=2) as r:
            if r.status == 200:
                print("served: http 200")
                raise SystemExit(0)
    except SystemExit:
        raise
    except Exception:
        time.sleep(0.2)
raise SystemExit("no http 200 from the local server")
PY

CHROME_FLAGS=(
  --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --hide-scrollbars
  --disable-background-networking --disable-component-update --disable-default-apps
  --disable-extensions --disable-sync --no-first-run --metrics-recording-only
)

shoot() { # $1 = url, $2 = dom file, $3 = png, $4 = profile
  "$CHROME" "${CHROME_FLAGS[@]}" --user-data-dir="$4" --virtual-time-budget="$BUDGET" \
    --window-size=360,4200 --dump-dom "$1" >"$2" 2>"$4.log"
  "$CHROME" "${CHROME_FLAGS[@]}" --user-data-dir="$4" --virtual-time-budget="$BUDGET" \
    --window-size=360,4200 --screenshot="$3" "$1" >>"$4.log" 2>&1
}

say "opening the page: Arabic"
shoot "http://127.0.0.1:$PORT/island.html" "$WORK/dom-ar.html" "$WORK/island-live-ar-360.png" "$WORK/profile-ar"
say "opening the page: English"
shoot "http://127.0.0.1:$PORT/_lang-en.html" "$WORK/dom-en.html" "$WORK/island-live-en-360.png" "$WORK/profile-en"

# ---- 4. assert what the page says. Language-specific text, and the same structure in both.
python3 - "$WORK/dom-ar.html" ar <<'PY' || fail "the Arabic page did not show the live reading"
import sys, re
raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
# the page carries its whole string table in an inline script, so assert on what was rendered, not on the source
dom = re.sub(r"(?is)<script.*?</script>", "", raw)
must = [
    ('the live panel', 'class="src live" id="src"'),
    ('the source path', 'island/status.json'),
    ('the live label', 'حيّ، مقروء من ملف حالة الخدمة'),
    ('the chain verdict', 'سلسلة التجزئة مفحوصة في هذا المتصفح: سليمة'),
    ('the head verdict', 'ملف الحالة يشير إلى أحدث سجل'),
    ('the mode', 'تجربة جافة: لن تقطع'),
    ('the recorded-run label, kept while live', 'تشغيل مسجَّل، وليس حيًّا'),
]
bad = [
    ('the absent panel', 'الخدمة لا تعمل، أو ملف حالتها لا يمكن الوصول إليه'),
    ('the invalid-file reason', 'ليس حالة خدمة صالحة'),
    ('the recorded-run reason', 'لم تحصل عليه على هذا العنوان'),
]
missing = [n for n, s in must if s not in dom]
present = [n for n, s in bad if s in dom]
if missing or present:
    print("missing: %s" % missing, file=sys.stderr)
    print("should be absent but present: %s" % present, file=sys.stderr)
    raise SystemExit(1)
print("ar: all %d strings present, %d failure strings absent" % (len(must), len(bad)))
PY

python3 - "$WORK/dom-en.html" en <<'PY' || fail "the English page did not show the live reading"
import sys, re
raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
dom = re.sub(r"(?is)<script.*?</script>", "", raw)
must = [
    ('the live panel', 'class="src live" id="src"'),
    ('the source path', 'island/status.json'),
    ('the live label', "Live, read from the daemon's state file"),
    ('the chain verdict', 'Hash chain verified in this browser: intact'),
    ('the head verdict', 'The state file points at the newest log entry'),
    ('the mode', 'DRY-RUN: will not cut'),
    ('the recorded-run label, kept while live', 'Recorded run, not live'),
]
bad = [
    ('the invalid-file reason', 'is not valid daemon state'),
    ('the recorded-run reason', 'did not get it at this address'),
]
missing = [n for n, s in must if s not in dom]
present = [n for n, s in bad if s in dom]
if missing or present:
    print("missing: %s" % missing, file=sys.stderr)
    print("should be absent but present: %s" % present, file=sys.stderr)
    raise SystemExit(1)
print("en: all %d strings present, %d failure strings absent" % (len(must), len(bad)))
PY

# ---- 5. the copy the page read is the daemon's own write, it is dry-run, and nothing was cut
cp "$WEB/island/status.json" "$WORK/page-read-state.json"
cp "$WEB/island/decisions.jsonl" "$WORK/page-read-decisions.jsonl"
cp "$STATE/status.json" "$WORK/daemon-status.json"
cp "$STATE/decisions.jsonl" "$WORK/daemon-decisions.jsonl"
cp "$STATE/last-dryrun.nft" "$WORK/last-dryrun.nft" 2>/dev/null

python3 - "$WORK" <<'PY' || fail "the published status file does not match what the daemon wrote, or the run was not a dry run"
import json, sys, os, re, time
w = sys.argv[1]
served = json.load(open(os.path.join(w, "page-read-state.json")))
daemon = json.load(open(os.path.join(w, "daemon-status.json")))
# bind the record to what the page actually showed: the timestamp in the live panel must be this write
# (within one poll interval, since the daemon writes again while the browser is open)
dom = open(os.path.join(w, "dom-ar.html"), encoding="utf-8", errors="replace").read()
i = dom.find('id="src"')
panel = dom[i:i + 1200]
m = re.search(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", panel)
if not m:
    raise SystemExit("the live panel does not show the timestamp it read")
shown = time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S"))
off = served["ts_epoch"] - shown
print("the page showed %s, the recorded write is %+.0f s from it" % (m.group(1), off))
if abs(off) > int(served.get("poll_seconds") or 10) + 5:
    raise SystemExit("the recorded status file is not the write the page displayed")
poll = int(daemon.get("poll_seconds") or 10)
lag = daemon["ts_epoch"] - served["ts_epoch"]
print("page read ts_epoch %s, daemon wrote %s, lag %.1f s (poll %s s)" % (served["ts_epoch"], daemon["ts_epoch"], lag, poll))
if lag < -1 or lag > poll + 5:
    raise SystemExit("the copy the page read is %.1f s behind the daemon's own file" % lag)
if served["mode"] != "dry-run" or served["armed"] or served["cut"]:
    raise SystemExit("mode=%r armed=%r cut=%r: this run must stay a disarmed dry run" % (served["mode"], served["armed"], served["cut"]))
ev = [json.loads(l) for l in open(os.path.join(w, "page-read-decisions.jsonl"), encoding="utf-8") if l.strip()]
applied = [e for e in ev if e.get("applied") is True]
if applied:
    raise SystemExit("the log records an applied change: %r" % applied[0])
dry = [e for e in ev if e.get("event") == "cutover_dry_run"]
if not dry:
    raise SystemExit("no cutover_dry_run in the log the page read")
print("entries %d, dry runs %d, applied %d, ruleset sha256 %s" % (
    len(ev), len(dry), len(applied), dry[-1].get("evidence", {}).get("ruleset_sha256")))
PY

# ---- 6. the run record
python3 - "$WORK" "$PORT" "$DPID" "$CHROME" "${GITHUB_RUN_ID:-}" "${GITHUB_SHA:-}" <<'PY' || fail "cannot write the run record"
import json, sys, os, platform, subprocess, time, hashlib
w, port, dpid, chrome, run_id, sha = sys.argv[1:7]
def sha256(p):
    try:
        return hashlib.sha256(open(p, "rb").read()).hexdigest()
    except OSError:
        return None
served = json.load(open(os.path.join(w, "page-read-state.json")))
daemon = json.load(open(os.path.join(w, "daemon-status.json")))
ev = [json.loads(l) for l in open(os.path.join(w, "page-read-decisions.jsonl"), encoding="utf-8") if l.strip()]
dry = [e for e in ev if e.get("event") == "cutover_dry_run"]
rec = {
    "what_this_is": "the island daemon running on this host, and island.html reading its own status file in a browser",
    "what_it_does_not_show": [
        "the ruleset loaded in a kernel", "the network was cut", "a return ran",
        "detection quality", "anything about another host", "the daemon installed as a service",
    ],
    "github_run_id": run_id or None,
    "github_sha": sha or None,
    "host": {
        "hostname": platform.node(),
        "kernel": platform.release(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "chrome": subprocess.run([chrome, "--version"], capture_output=True, text=True).stdout.strip(),
        "daemon_pid": int(dpid),
        "nft_found": served.get("host_facts", {}).get("nft_found"),
        "root": served.get("host_facts", {}).get("root"),
        "table_loaded_now": served.get("host_facts", {}).get("table_loaded_now"),
    },
    "daemon": {
        "version": served.get("version"),
        "mode": served.get("mode"),
        "armed": served.get("armed"),
        "cut": served.get("cut"),
        "status_ts": served.get("ts"),
        "status_ts_epoch": served.get("ts_epoch"),
        "poll_seconds": served.get("poll_seconds"),
        "log_entries": served.get("log", {}).get("entries"),
        "log_head_hash": served.get("log", {}).get("head_hash"),
        "triggers_enabled": served.get("triggers_enabled"),
    },
    "dry_run": {
        "count": len(dry),
        "ruleset_sha256": dry[-1].get("evidence", {}).get("ruleset_sha256") if dry else None,
        "ts": dry[-1].get("ts") if dry else None,
        "applied": False,
    },
    "page": {
        "url": "http://127.0.0.1:%s/island.html" % port,
        "state_file_read": "island/status.json (a copy of the daemon's own status.json, published next to the page)",
        "log_file_read": "island/decisions.jsonl (a copy of the daemon's decision log)",
        "assertions": "dom-ar.html and dom-en.html were checked for the live panel, the chain verdict, the mode, and the kept recorded-run label; the timestamp in the live panel matches this status write within one poll",
        "status_ts_shown_by_the_page": served.get("ts"),
        "screenshots": ["island-live-ar-360.png", "island-live-en-360.png"],
    },
    "files": {
        "page-read-state.json": sha256(os.path.join(w, "page-read-state.json")),
        "daemon-status.json": sha256(os.path.join(w, "daemon-status.json")),
        "page-read-decisions.jsonl": sha256(os.path.join(w, "page-read-decisions.jsonl")),
        "daemon-decisions.jsonl": sha256(os.path.join(w, "daemon-decisions.jsonl")),
        "last-dryrun.nft": sha256(os.path.join(w, "last-dryrun.nft")),
    },
    "written_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
}
if rec["files"]["page-read-state.json"] != rec["files"]["daemon-status.json"]:
    rec["note"] = "the published copy and the daemon's own file differ in bytes because the daemon wrote again between the two copies; the log's head hash and the timestamps above are the check that they are the same stream"
json.dump(rec, open(os.path.join(w, "summary.json"), "w"), indent=1, ensure_ascii=False)
print("summary.json written")
PY

# ---- 7. collect
DEST="${OUT:-$WORK/out}"
mkdir -p "$DEST" || fail "cannot create $DEST"
for f in summary.json page-read-state.json daemon-status.json page-read-decisions.jsonl daemon-decisions.jsonl \
         last-dryrun.nft dom-ar.html dom-en.html island-live-ar-360.png island-live-en-360.png daemon.log; do
  [ -f "$WORK/$f" ] && cp "$WORK/$f" "$DEST/$f"
done

say ""
say "PASS: the daemon ran on this host and the page read its live status"
python3 - "$DEST" <<'PY'
import json, sys, os
r = json.load(open(os.path.join(sys.argv[1], "summary.json")))
h, d = r["host"], r["daemon"]
print("host      %s, %s" % (h["hostname"], h["kernel"]))
print("daemon    v%s pid %s mode %s armed %s cut %s, %s log entries" % (
    d["version"], h["daemon_pid"], d["mode"], d["armed"], d["cut"], d["log_entries"]))
print("dry run   %s, ruleset sha256 %s, applied false" % (r["dry_run"]["ts"], r["dry_run"]["ruleset_sha256"]))
print("page      %s" % r["page"]["url"])
print("record    %s" % os.path.abspath(sys.argv[1]))
PY
exit 0
