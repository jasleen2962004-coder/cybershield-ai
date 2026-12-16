import logging
from typing import Optional

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

import config
from database import modules_db as mdb
from services import chatbot_service as svc
from services.inbound_limit import check

router = APIRouter(prefix="/api/chatbot", tags=["chatbot"])
log = logging.getLogger("cybershield.chatbot")


class MessageIn(BaseModel):
    content: str = Field(..., min_length=1, max_length=svc.MAX_MESSAGE)
    report_id: Optional[int] = Field(None, ge=1)


def _session(sid: str):
    s = mdb.get_session(sid[:64])
    if not s:
        raise HTTPException(status_code=404, detail="Conversation not found.")
    return s


@router.get("/status")
def status():
    return svc.status()


@router.get("/sessions")
def sessions():
    return {"items": mdb.list_sessions()}


@router.post("/sessions")
def new_session(request: Request):
    check(request, "chat_session", 30)
    sid = mdb.create_session()
    return mdb.get_session(sid)


@router.get("/sessions/{sid}")
def get_session(sid: str):
    s = _session(sid)
    return {**s, "messages": mdb.get_messages(s["id"])}


@router.post("/sessions/{sid}/messages")
def send(sid: str, body: MessageIn, request: Request):
    check(request, "chat", config.get_int("CHATBOT_RATE_PER_MIN", 12))
    s = _session(sid)
    out = svc.reply(s["id"], body.content.strip(), body.report_id)
    if out["status"] == "bad_report":
        raise HTTPException(status_code=404, detail=out["message"])
    if out["status"] != "ok":
        # user message is not stored when no answer could be produced, so the history never has unanswered turns
        return {"status": out["status"], "message": out["message"], "disclaimer": svc.DISCLAIMER}
    mdb.add_message(s["id"], "user", body.content.strip(), body.report_id)
    mid = mdb.add_message(s["id"], "assistant", out["text"])
    if s["title"] == "New conversation":
        mdb.rename_session(s["id"], body.content.strip().split("\n")[0][:60])
    return {"status": "ok", "message": {"id": mid, "role": "assistant", "content": out["text"]}, "resources": svc.pick_resources(body.content + " " + out["text"]),
            "disclaimer": svc.DISCLAIMER}


@router.post("/sessions/{sid}/clear")
def clear(sid: str):
    _session(sid)
    mdb.clear_session(sid)
    return {"status": "cleared"}


@router.delete("/sessions/{sid}")
def delete(sid: str):
    _session(sid)
    mdb.delete_session(sid)
    return {"status": "deleted"}
