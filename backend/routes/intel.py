from typing import Optional

from fastapi import APIRouter

from services import intel_feeds

router = APIRouter(prefix="/api/intel", tags=["threat-intelligence"])


@router.get("/summary")
def summary(days: int = 7, category: Optional[str] = None, severity: Optional[str] = None,
            source: Optional[str] = None, limit: int = 25, offset: int = 0):
    """Reads only the local store (cheap), so the UI can poll it freely."""
    return intel_feeds.get_summary(days, category, severity, source, limit, offset)


@router.post("/refresh")
def refresh():
    """Manual refresh. Server-side per-source minimum gap applies, so spamming this is harmless."""
    res = intel_feeds.refresh_feeds()
    srcs = res.get("sources", {})
    res["refreshed"] = any(v.get("status") == "ok" for v in srcs.values())
    return res
