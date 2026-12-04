# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""FastAPI service. Run: uvicorn tahsin.api:app. Auth: X-API-Key header (create with `python -m tahsin keys create`)."""
from __future__ import annotations
import os
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel, Field

from . import history, parsers, report as rpt
from .analysis import analyze

PLANS = {  # placeholder limits: product/pricing decision pending
    "free": {"max_assets": 200, "history": False},
    "pro": {"max_assets": 5000, "history": True},
    "enterprise": {"max_assets": 100000, "history": True},
}
DB_PATH = os.environ.get("TAHSIN_DB", "tahsin.db")
ORIGINS = [o for o in os.environ.get("TAHSIN_CORS_ORIGINS", "https://tahsin-pqc.github.io").split(",") if o]

app = FastAPI(title="Tahsin Pro API", version="0.1.0")
app.add_middleware(CORSMiddleware, allow_origins=ORIGINS, allow_methods=["GET", "POST"], allow_headers=["X-API-Key", "Content-Type"])
_db = history.connect(DB_PATH)


def auth(x_api_key: str = Header(default="")):
    acct = history.lookup_key(_db, x_api_key) if x_api_key else None
    if not acct:
        raise HTTPException(401, "invalid or missing X-API-Key")
    return acct


class Source(BaseModel):
    name: str = Field(max_length=200)
    content: str
    format: str | None = Field(default=None, pattern="^(cbom|nmap|text)$")


class AnalyzeBody(BaseModel):
    sources: list[Source] = Field(min_length=1, max_length=20)
    settings: dict = {}
    save: bool = True


def _run(acct, sources, settings, save):
    try:
        assets = [a for s in sources for a in parsers.parse_source(s[0], s[1], s[2])]
        plan = PLANS.get(acct["plan"], PLANS["free"])
        if len(assets) > plan["max_assets"]:
            raise HTTPException(402, f"plan '{acct['plan']}' allows {plan['max_assets']} assets per run")
        report = analyze(assets, settings)
    except parsers.SourceRejected as e:
        raise HTTPException(422, str(e))
    except (ValueError, KeyError) as e:
        raise HTTPException(422, f"could not parse input: {e}")
    if save and plan["history"]:
        report["run_id"] = history.save_run(_db, acct["org"], report)
    return report


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.post("/v1/analyze")
def analyze_json(body: AnalyzeBody, acct=Depends(auth)):
    return _run(acct, [(s.name, s.content, s.format) for s in body.sources], body.settings, body.save)


@app.post("/v1/analyze/upload")
async def analyze_upload(files: list[UploadFile] = File(...), org: str = Form(""), acct=Depends(auth)):
    srcs = []
    for f in files[:20]:
        srcs.append((f.filename or "upload", await f.read(parsers.MAX_BYTES + 1), None))
    return _run(acct, srcs, {"org": org or acct["org"]}, True)


@app.get("/v1/runs")
def runs(acct=Depends(auth)):
    if not PLANS.get(acct["plan"], PLANS["free"])["history"]:
        raise HTTPException(402, "history requires a paid plan")
    return history.list_runs(_db, acct["org"])


@app.get("/v1/runs/{run_id}")
def run(run_id: int, acct=Depends(auth)):
    r = history.get_run(_db, acct["org"], run_id)
    if not r:
        raise HTTPException(404, "not found")
    return r


@app.get("/v1/runs/{a}/diff/{b}")
def diff(a: int, b: int, acct=Depends(auth)):
    ra, rb = history.get_run(_db, acct["org"], a), history.get_run(_db, acct["org"], b)
    if not ra or not rb:
        raise HTTPException(404, "not found")
    return history.diff_runs(ra, rb)


@app.get("/v1/runs/{run_id}/report", response_class=HTMLResponse)
def run_report(run_id: int, lang: str = "both", acct=Depends(auth)):
    r = history.get_run(_db, acct["org"], run_id)
    if not r:
        raise HTTPException(404, "not found")
    full = {"org": acct["org"], "generated_at": r["created"], "summary": r["summary"], "items": r["items"],
            "regulations": [], "limits": [], "assumptions": {}}
    return rpt.to_html(full, lang)


@app.get("/v1/runs/{run_id}/csv", response_class=PlainTextResponse)
def run_csv(run_id: int, acct=Depends(auth)):
    r = history.get_run(_db, acct["org"], run_id)
    if not r:
        raise HTTPException(404, "not found")
    return rpt.to_csv({"items": r["items"]})
