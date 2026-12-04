# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
from __future__ import annotations
from dataclasses import dataclass, asdict


@dataclass
class Asset:
    name: str
    category: str = "other"      # tls | certificate | code | key | other
    role: str = "unknown"        # signature | kex | encryption | hash | protocol | unknown
    role_source: str = "guess"   # cbom | scanner | guess
    key_bits: int | None = None
    source: str = ""
    location: str = ""
    data_lifetime_years: float | None = None
    evidence: str = ""
    # filled by algorithms.classify()
    canonical: str = ""
    klass: str = "unknown"       # pqc | hybrid | vulnerable | deprecated | broken | classical | unknown
    note: str = ""

    def to_dict(self):
        return asdict(self)
