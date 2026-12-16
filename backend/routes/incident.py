import logging

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

import config
from database import modules_db as mdb
from services import incident_service as svc
from services.incident_playbooks import INCIDENT_TYPES, WARNING, questions_for
from services.inbound_limit import check

router = APIRouter(prefix="/api/incident", tags=["incident"])
log = logging.getLogger("cybershield.incident")


class IncidentIn(BaseModel):
    incident_type: str = Field(..., max_length=40)
    answers: dict = Field(default_factory=dict)


class StepIn(BaseModel):
    completed: bool


class SummaryIn(BaseModel):
    close: bool = False


def _get(iid: int):
    inc = svc.detail(iid)
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found.")
    return inc


@router.get("/types")
def types():
    return {"warning": WARNING,
            "ai_available": bool(config.get("GEMINI_API_KEY")) and config.get_bool("INCIDENT_AI_ENABLED", True),
            "types": [{"key": k, "label": v["label"], "description": v["description"], "icon": v["icon"], "questions": questions_for(k)}
                      for k, v in INCIDENT_TYPES.items()]}


@router.post("")
def create(body: IncidentIn, request: Request):
    check(request, "incident", 20)
    if len(str(body.answers)) > 6000:
        raise HTTPException(status_code=413, detail="Answers are too long.")
    try:
        return svc.create(body.incident_type, body.answers)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.get("")
def list_incidents():
    return {"items": [dict(i, type_label=INCIDENT_TYPES.get(i["incident_type"], {}).get("label", i["incident_type"])) for i in mdb.list_incidents()]}


@router.get("/{iid}")
def get_incident(iid: int):
    return _get(iid)


@router.patch("/{iid}/steps/{step_key}")
def set_step(iid: int, step_key: str, body: StepIn, request: Request):
    check(request, "incident_write", 120)
    _get(iid)
    if not mdb.set_step(iid, step_key[:60], body.completed):
        raise HTTPException(status_code=404, detail="Step not found.")
    return _get(iid)


@router.post("/{iid}/summary")
def summary(iid: int, body: SummaryIn, request: Request):
    check(request, "incident_write", 120)
    inc = _get(iid)
    text = svc.build_summary(inc)
    mdb.save_incident_summary(iid, text, "closed" if body.close else inc["status"])
    return _get(iid)


@router.delete("/{iid}")
def delete(iid: int, request: Request):
    check(request, "incident_write", 120)
    if not mdb.delete_incident(iid):
        raise HTTPException(status_code=404, detail="Incident not found.")
    return {"status": "deleted"}
