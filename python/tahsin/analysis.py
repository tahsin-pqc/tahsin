# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Mosca inequality, prioritisation, effort estimate, report assembly."""
from __future__ import annotations
import copy
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from .algorithms import classify
from .models import Asset

# ALL numbers below are editable planning assumptions, NOT forecasts and NOT from an official source.
DEFAULTS = {
    "org": "",
    "scenarios": {"optimistic": 25.0, "central": 15.0, "conservative": 10.0},  # Z: years until a CRQC
    "primary_scenario": "central",
    "migration_years": 3.0,                                                     # Y
    "default_data_lifetime_years": {"kex": 10, "encryption": 10, "signature": 5, "hash": 5, "protocol": 10, "unknown": 5},  # X
    "effort_days": {"tls": 4, "certificate": 2, "code": 6, "key": 3, "other": 3, "broken": 1.5},
    "team_size": 3,
    "day_rate": None,
    "jurisdictions": [],
}
LIMITS = [
    "Planning aid, not an audit or compliance advice. It does not discover assets by itself.",
    "Z values are editable assumptions, not predictions.",
    "AES-256, SHA-256 and TLS 1.3 are not auto-counted as quantum-ready; readiness measures progress toward PQC over assets that need migration only.",
    "Roles guessed from names are labelled role_source=guess.",
]
_REG_PATH = Path(__file__).parent / "data" / "regulations.json"


def merge_config(user: dict | None) -> dict:
    cfg = copy.deepcopy(DEFAULTS)
    for k, v in (user or {}).items():
        if k not in DEFAULTS:
            raise ValueError(f"unknown setting: {k}")
        if k in ("scenarios", "default_data_lifetime_years", "effort_days"):
            if not isinstance(v, dict) or not all(isinstance(x, (int, float)) and 0 <= x <= 1000 for x in v.values()):
                raise ValueError(f"{k} must map names to numbers 0..1000")
            cfg[k].update({str(a): float(b) for a, b in v.items()})
        elif k in ("migration_years", "team_size", "day_rate"):
            if v is not None and not (isinstance(v, (int, float)) and 0 <= v <= 100000):
                raise ValueError(f"{k} must be a non-negative number")
            cfg[k] = v
        elif k == "jurisdictions":
            if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
                raise ValueError("jurisdictions must be a list of strings")
            cfg[k] = v
        else:
            cfg[k] = str(v)[:120]
    if cfg["primary_scenario"] not in cfg["scenarios"]:
        raise ValueError("primary_scenario must be one of the scenarios")
    if not cfg["team_size"] or cfg["team_size"] < 1:
        cfg["team_size"] = 1
    return cfg


def mosca(x: float, y: float, z: float) -> dict:
    """X data shelf life + Y migration time vs Z years to a cryptographically relevant quantum computer."""
    return {"x": x, "y": y, "z": z, "at_risk": x + y > z, "margin_years": z - (x + y)}


def _priority(a: Asset, risk: dict, primary: str) -> str:
    if a.klass in ("broken", "deprecated"):
        return "P0"
    if a.klass == "vulnerable":
        if risk[primary]:
            return "P1" if a.role in ("kex", "encryption") else "P2"
        if any(risk.values()):
            return "P2"
        return "P3" if a.role == "signature" else "P2"
    if a.klass in ("pqc", "hybrid"):
        return "READY"
    if a.klass == "unknown":
        return "REVIEW"
    return "NONE"


def load_regulations(jurisdictions: list[str]):
    data = json.loads(_REG_PATH.read_text(encoding="utf-8"))
    return [r for r in data["items"] if not jurisdictions or r["jurisdiction"] in jurisdictions]


def analyze(assets: list[Asset], config: dict | None = None) -> dict:
    cfg = merge_config(config)
    prim, y = cfg["primary_scenario"], cfg["migration_years"]
    items, by_pri, by_cls = [], Counter(), Counter()
    days = 0.0
    for a in assets:
        classify(a)
        x = a.data_lifetime_years if a.data_lifetime_years is not None else cfg["default_data_lifetime_years"].get(a.role, 5)
        risk = {s: mosca(x, y, z)["at_risk"] for s, z in cfg["scenarios"].items()}
        p = _priority(a, risk, prim)
        eff = 0.0
        if p in ("P0", "P1", "P2", "P3"):
            eff = cfg["effort_days"]["broken"] if p == "P0" else cfg["effort_days"].get(a.category, cfg["effort_days"]["other"])
        days += eff
        d = a.to_dict()
        d.update(x_years=x, y_years=y, at_risk=risk, priority=p, effort_days=eff)
        items.append(d)
        by_pri[p] += 1
        by_cls[a.klass] += 1
    need = sum(by_pri[p] for p in ("P0", "P1", "P2", "P3"))
    ready = by_pri["READY"]
    pct = round(100 * ready / (ready + need)) if (ready + need) else None
    risk_label = "critical" if by_pri["P0"] or by_pri["P1"] else "high" if by_pri["P2"] else "low" if need else "none"
    return {
        "org": cfg["org"],
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "assumptions": cfg,
        "summary": {
            "total_assets": len(items), "by_class": dict(by_cls), "by_priority": dict(by_pri),
            "readiness_pct": pct, "risk_label": risk_label,
            "effort_person_days": round(days, 1),
            "calendar_months_est": round(days / cfg["team_size"] / 21, 1),
            "cost_est": round(days * cfg["day_rate"], 2) if cfg["day_rate"] else None,
        },
        "items": items,
        "regulations": load_regulations(cfg["jurisdictions"]),
        "limits": LIMITS,
    }
