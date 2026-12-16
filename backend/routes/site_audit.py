import logging

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

import config
from database import modules_db as mdb
from services import ratelimit, site_audit as svc
from services.inbound_limit import check

router = APIRouter(prefix="/api/site-audit", tags=["site-audit"])
log = logging.getLogger("cybershield.site_audit")


class SiteIn(BaseModel):
    domain: str = Field(..., min_length=3, max_length=253)
    authorized: bool = False


@router.post("")
def run(body: SiteIn, request: Request):
    if body.authorized is not True:
        raise HTTPException(status_code=400, detail="Confirm that you own this domain or are authorised to test it before running the audit.")
    if not config.get_bool("ALLOW_ACTIVE_URL_PROBING", True):
        raise HTTPException(status_code=403, detail="The server operator has disabled all outbound site contact (ALLOW_ACTIVE_URL_PROBING=false), so this audit is unavailable.")
    check(request, "site_audit", config.get_int("SITE_AUDIT_RATE_PER_MIN", 6))
    try:
        domain = svc.normalize_domain(body.domain)
    except svc.AuditError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if not ratelimit.allow(f"site_domain:{domain}", 3, 600):
        raise HTTPException(status_code=429, detail="This domain was audited several times in the last 10 minutes. Please wait before re-running.")
    try:
        result = svc.run_audit(domain)
    except svc.AuditError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception:
        log.exception("site audit failed for %s", domain)
        raise HTTPException(status_code=500, detail="The audit could not be completed. Please try again later.")
    aid = mdb.save_audit("site_audits", result["risk_score"], result["risk_level"], result, domain=domain)
    log.info("site audit %s domain=%s level=%s", aid, domain, result["risk_level"])
    return {"id": aid, **result}


@router.get("")
def list_audits():
    return {"items": mdb.list_audits("site_audits", extra_cols=", domain")}


@router.get("/{aid}")
def get_audit(aid: int):
    row = mdb.get_audit("site_audits", aid)
    if not row:
        raise HTTPException(status_code=404, detail="Audit not found.")
    return {"id": row["id"], **row["result"]}
