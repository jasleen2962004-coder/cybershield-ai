"""
CyberShield AI - Configuration
--------------------------------
All secrets come from environment variables (or backend/.env, which is
git-ignored). Nothing here is ever sent to the frontend except simple
"configured / not configured" booleans.
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _load_dotenv() -> None:
    env_file = BASE_DIR / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()


def get(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def get_bool(name: str, default: bool = True) -> bool:
    raw = get(name, "")
    if raw == "":
        return default
    return raw.lower() in ("1", "true", "yes", "on")


def get_int(name: str, default: int) -> int:
    try:
        return int(get(name, str(default)))
    except ValueError:
        return default


def integrations_status() -> dict:
    """Which integrations are configured. Booleans only - never the keys."""
    return {
        "virustotal": bool(get("VIRUSTOTAL_API_KEY")),
        "google_safe_browsing": bool(get("GOOGLE_SAFE_BROWSING_API_KEY")),
        "gemini": bool(get("GEMINI_API_KEY")),
        "urlhaus": bool(get("URLHAUS_AUTH_KEY")),
        "openphish": True,   # public community feed, no key needed
        "rdap": True,        # public protocol, no key needed
        "geolocation": get_bool("ENABLE_GEOLOCATION", True),
        "active_url_probing": get_bool("ALLOW_ACTIVE_URL_PROBING", True),
        "ocr": _ocr_available(),
    }


def _ocr_available() -> bool:
    try:
        import pytesseract
        pytesseract.get_tesseract_version()
        return True
    except Exception:
        return False
