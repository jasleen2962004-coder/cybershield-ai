import json
import logging
from typing import List, Optional

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from pydantic import BaseModel, Field

import config
from database import modules_db as mdb
from services import login_monitor as svc
from services.inbound_limit import check

router = APIRouter(prefix="/api/login-monitor", tags=["login-monitor"])
log = logging.getLogger("cybershield.login")


class ManualEvent(BaseModel):
    timestamp: str = Field(..., max_length=40)
    status: str = Field(..., max_length=30)
    ip: Optional[str] = Field(None, max_length=64)
    country: Optional[str] = Field(None, max_length=60)
    device: Optional[str] = Field(None, max_length=120)
    browser: Optional[str] = Field(None, max_length=160)
    account: Optional[str] = Field(None, max_length=80)


class ManualIn(BaseModel):
    events: List[ManualEvent] = Field(..., min_length=1, max_length=200)
    use_geo: bool = False
    scope: str = Field("upload", pattern="^(upload|all)$")


async def _read(file: UploadFile):
    data = await file.read(svc.MAX_BYTES + 1)
    try:
        return svc.read_table(file.filename, data)
    except svc.LogError as exc:
        raise HTTPException(status_code=413 if "larger" in str(exc) else 422, detail=str(exc))


def _run(events, stats, source, use_geo, scope):
    geo = {"status": "not_requested", "message": "IP lookup was not requested."}
    if use_geo:
        geo = svc.enrich_geo(events)
    new, dup = mdb.store_login_events(events, source)
    pool = events
    if scope == "all":
        merged = {e["hash"]: e for e in mdb.load_login_events()}
        merged.update({e["hash"]: e for e in events})
        pool = list(merged.values())
        for e in pool:
            e.setdefault("tz", False)
    result = svc.analyze(pool)
    result["ingest"] = {**stats, "parsed_events": len(events), "newly_stored": new, "already_stored": dup, "scope": scope}
    result["geolocation"] = geo
    aid = mdb.save_audit("login_audits", result["risk_score"], result["risk_level"], result, source_name=source[:120], event_count=len(pool))
    log.info("login audit %s events=%s level=%s alerts=%s", aid, len(pool), result["risk_level"], result["alert_total"])
    return {"id": aid, **result}


@router.post("/preview")
async def preview(request: Request, file: UploadFile = File(...)):
    check(request, "login_monitor", 20)
    cols, rows = await _read(file)
    return {"filename": file.filename, "columns": cols, "row_count": len(rows), "sample": rows[:5], "suggested_mapping": svc.suggest_mapping(cols), "fields": list(svc.FIELDS)}


@router.post("/analyze-file")
async def analyze_file(request: Request, file: UploadFile = File(...), mapping: str = Form(...), use_geo: bool = Form(False), scope: str = Form("upload")):
    check(request, "login_monitor", 20)
    if scope not in ("upload", "all"):
        raise HTTPException(status_code=422, detail="scope must be 'upload' or 'all'.")
    try:
        mp = json.loads(mapping)
        assert isinstance(mp, dict)
    except (ValueError, AssertionError):
        raise HTTPException(status_code=422, detail="'mapping' must be a JSON object of field -> column name.")
    cols, rows = await _read(file)
    try:
        events, stats = svc.normalise_rows(rows, {k: v for k, v in mp.items() if k in svc.FIELDS})
    except svc.LogError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if not events:
        raise HTTPException(status_code=422, detail="No usable events were found with this mapping.")
    return _run(events, stats, file.filename or "upload", use_geo, scope)


@router.post("/analyze-manual")
def analyze_manual(body: ManualIn, request: Request):
    check(request, "login_monitor", 30)
    rows = [e.model_dump() for e in body.events]
    mapping = {f: f for f in svc.FIELDS}
    try:
        events, stats = svc.normalise_rows([{k: ("" if v is None else v) for k, v in r.items()} for r in rows], mapping)
    except svc.LogError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return _run(events, stats, "manual entry", body.use_geo, body.scope)


@router.get("/status")
def status():
    return {"geolocation_available": config.get_bool("ENABLE_GEOLOCATION", True), "min_events_for_ml": config.get_int("LOGIN_MIN_EVENTS_FOR_ML", 30),
            "max_rows": svc.MAX_ROWS, "max_bytes": svc.MAX_BYTES, "stored_events": len(mdb.load_login_events())}


@router.get("/audits")
def audits():
    return {"items": mdb.list_audits("login_audits", extra_cols=", source_name, event_count")}


@router.get("/audits/{aid}")
def audit(aid: int):
    row = mdb.get_audit("login_audits", aid)
    if not row:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    return {"id": row["id"], "created_at": row["created_at"], **row["result"]}


@router.delete("/events")
def clear_events(request: Request):
    check(request, "login_monitor", 10)
    mdb.clear_login_events()
    return {"status": "cleared"}
