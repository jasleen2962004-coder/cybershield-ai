import json
from typing import List, Optional

from fastapi import APIRouter, File, Form, HTTPException, UploadFile

from services import pipeline
from services.investigation import MAX_ITEMS, run_investigation

router = APIRouter(prefix="/api/investigations", tags=["investigation"])
MAX_FILE = 8 * 1024 * 1024


@router.post("")
async def create_investigation(
    items: str = Form("[]", description='JSON list: [{"type": "message|url|phone|email|upi|social", "value": "..."}]'),
    active: bool = Form(False),
    use_ai: bool = Form(True),
    files: Optional[List[UploadFile]] = File(None),
):
    try:
        parsed = json.loads(items)
        assert isinstance(parsed, list)
    except (ValueError, AssertionError):
        raise HTTPException(status_code=400, detail="'items' must be a JSON list of {type, value} objects.")
    parsed = [i for i in parsed if isinstance(i, dict) and str(i.get("value", "")).strip()]
    images = []
    for f in files or []:
        if not f.filename:
            continue
        if not (f.content_type or "").startswith("image/"):
            raise HTTPException(status_code=400, detail=f"“{f.filename}” is not an image. Only screenshots/images can be attached.")
        data = await f.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            raise HTTPException(status_code=413, detail=f"“{f.filename}” is larger than 8 MB.")
        images.append((f.filename, data))
    if len(parsed) + len(images) < 1:
        raise HTTPException(status_code=400, detail="Add at least one piece of evidence (message, screenshot, URL, phone number, e-mail or UPI ID).")
    if len(parsed) > MAX_ITEMS or len(images) > 6:
        raise HTTPException(status_code=400, detail=f"Too many items: up to {MAX_ITEMS} text items and 6 screenshots per investigation.")
    result = run_investigation(parsed, images, active=active, use_ai=use_ai)
    summary = "; ".join(f"{e['type']}:{e['value'][:30]}" for e in result["evidence"])
    return pipeline.finalize("investigation", summary, result)
