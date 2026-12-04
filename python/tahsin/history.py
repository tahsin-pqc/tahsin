# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""SQLite storage: API keys (hashed), runs, diffs. NOTE: runs store asset names/locations server-side: treat as sensitive."""
from __future__ import annotations
import hashlib
import json
import secrets
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
create table if not exists api_keys(key_hash text primary key, org text not null, plan text not null default 'free', created text);
create table if not exists runs(id integer primary key autoincrement, org text not null, created text, summary text, items text);
create index if not exists runs_org on runs(org, id);
"""


def connect(path="tahsin.db"):
    db = sqlite3.connect(path, check_same_thread=False)
    db.executescript(SCHEMA)
    return db


def _h(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def create_key(db, org: str, plan: str = "free") -> str:
    key = "tsn_" + secrets.token_urlsafe(32)
    db.execute("insert into api_keys values(?,?,?,?)", (_h(key), org, plan, datetime.now(timezone.utc).isoformat()))
    db.commit()
    return key   # shown once; only the hash is stored


def lookup_key(db, key: str):
    r = db.execute("select org, plan from api_keys where key_hash=?", (_h(key),)).fetchone()
    return {"org": r[0], "plan": r[1]} if r else None


def save_run(db, org: str, report: dict) -> int:
    cur = db.execute("insert into runs(org, created, summary, items) values(?,?,?,?)",
                     (org, report["generated_at"], json.dumps(report["summary"]), json.dumps(report["items"])))
    db.commit()
    return cur.lastrowid


def list_runs(db, org: str, limit: int = 50):
    return [{"id": i, "created": c, "summary": json.loads(s)} for i, c, s in
            db.execute("select id, created, summary from runs where org=? order by id desc limit ?", (org, limit))]


def get_run(db, org: str, run_id: int):
    r = db.execute("select id, created, summary, items from runs where org=? and id=?", (org, run_id)).fetchone()
    return {"id": r[0], "created": r[1], "summary": json.loads(r[2]), "items": json.loads(r[3])} if r else None


def _key(i):
    return "|".join(str(i.get(k, "")) for k in ("canonical", "role", "category", "location", "name"))


def diff_runs(old: dict, new: dict) -> dict:
    o, n = {_key(i): i for i in old["items"]}, {_key(i): i for i in new["items"]}
    added = [n[k] for k in n.keys() - o.keys()]
    resolved = [o[k] for k in o.keys() - n.keys()]
    changed = [{"before": o[k], "after": n[k]} for k in n.keys() & o.keys() if o[k]["priority"] != n[k]["priority"]]
    alerts = [i for i in added if i["priority"] in ("P0", "P1")]
    return {"added": added, "resolved": resolved, "priority_changed": changed, "alerts_new_p0_p1": alerts}
