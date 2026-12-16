import logging

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

import config
from services import extension_service as svc
from services.inbound_limit import check

router = APIRouter(prefix="/api/extension", tags=["extension"])
log = logging.getLogger("cybershield.extension")


class CheckIn(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)


@router.get("/ping")
def ping():
    return {"status": "ok", "service": "cybershield-extension-api", "version": 1}


@router.post("/check")
def check_url(body: CheckIn, request: Request):
    check(request, "extension", config.get_int("EXTENSION_RATE_PER_MIN", 60))
    try:
        return svc.check_url(body.url)
    except svc.RejectedUrl as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception:
        log.exception("extension check failed")
        raise HTTPException(status_code=500, detail="The check could not be completed.")
