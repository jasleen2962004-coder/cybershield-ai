from fastapi import APIRouter

import config
from ml.inference import model_info

router = APIRouter(prefix="/api/system", tags=["system"])


@router.get("/status")
def status():
    """Which integrations are configured (booleans only - never any key material)."""
    return {"integrations": config.integrations_status(), "model": model_info()}
