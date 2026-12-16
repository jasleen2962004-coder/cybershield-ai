import logging
from typing import Literal, Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from database import modules_db as mdb
from services import network_audit as svc
from services.inbound_limit import check

router = APIRouter(prefix="/api/network-audit", tags=["network-audit"])
log = logging.getLogger("cybershield.network")
Tri = Optional[Literal["yes", "no", "unknown"]]


class NetworkIn(BaseModel):
    ssid: Optional[str] = Field(None, max_length=64)
    encryption: Optional[Literal["open", "wep", "wpa", "wpa2", "wpa3", "wpa2_wpa3", "unknown"]] = None
    cipher: Optional[Literal["aes", "tkip", "tkip_aes", "unknown"]] = None
    wps_enabled: Tri = None
    default_admin_changed: Tri = None
    remote_admin: Tri = None
    upnp: Tri = None
    guest_network: Optional[Literal["none", "isolated", "not_isolated", "unknown"]] = None
    firmware_installed: Optional[str] = Field(None, max_length=40)
    firmware_latest_known: Optional[str] = Field(None, max_length=40)
    auto_update: Tri = None
    devices_text: Optional[str] = Field(None, max_length=30000)
    known_devices_text: Optional[str] = Field(None, max_length=30000)
    config_text: Optional[str] = Field(None, max_length=200000)


@router.post("")
def run_audit(body: NetworkIn, request: Request):
    check(request, "network_audit", 20)
    result = svc.audit(body.model_dump())
    aid = mdb.save_audit("network_audits", result["risk_score"], result["risk_level"], result)
    log.info("network audit %s level=%s checks=%s/%s", aid, result["risk_level"], result["checks_run"], result["checks_total"])
    return {"id": aid, **result}


@router.get("")
def list_audits():
    return {"items": mdb.list_audits("network_audits")}


@router.get("/{aid}")
def get_audit(aid: int):
    row = mdb.get_audit("network_audits", aid)
    if not row:
        raise HTTPException(status_code=404, detail="Audit not found.")
    return {"id": row["id"], "created_at": row["created_at"], **row["result"]}
