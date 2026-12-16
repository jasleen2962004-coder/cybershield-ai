"""Browser-extension URL check. PASSIVE only: analyze_url_full(active=False) never contacts the site.
No history row and no PDF (pipeline.finalize is never called here)."""
import hashlib
import logging
from urllib.parse import urlsplit, urlunsplit

import config
from database import db
from services.safe_http import is_public_host
from services.url_intel import analyze_url_full

log = logging.getLogger("cybershield.extension")
LIMITATIONS = ["Checked passively: the website itself was never contacted by CyberShield.",
               "'Not listed' only means no configured threat-intelligence source lists it. It is not a guarantee of safety."]


class RejectedUrl(ValueError):
    pass


def normalise(raw: str) -> str:
    try:
        p = urlsplit((raw or "").strip())
    except ValueError:
        raise RejectedUrl("Not a valid URL.")
    if p.scheme not in ("http", "https") or not p.hostname:
        raise RejectedUrl("Only http(s) URLs can be checked.")
    if p.username or p.password:
        raise RejectedUrl("URLs with embedded credentials are not checked.")
    host = p.hostname.lower()
    if host == "localhost" or host.endswith((".local", ".internal", ".localhost")):
        raise RejectedUrl("Local addresses are not checked.")
    ok, _ips, reason = is_public_host(host)
    if not ok:
        raise RejectedUrl(reason or "Not a public address.")
    port = f":{p.port}" if p.port and p.port not in (80, 443) else ""
    return urlunsplit((p.scheme, host + port, p.path or "/", p.query, ""))  # fragment dropped


def classify(report: dict) -> dict:
    ur = report.get("url_report", {})
    confirmed = [{"source": t["source"], "detail": t["detail"]} for t in ur.get("threats", [])]
    reasons = [r for r in ur.get("score_reasons", []) if r.get("kind") != "threat_intel"]
    suspicious = [{"label": r["label"], "explanation": r["explanation"], "points": r["points"]} for r in reasons if r.get("points", 0) > 0]
    unchecked = [{"name": n["name"], "reason": n["reason"]} for n in ur.get("coverage", {}).get("not_checked", [])]
    intel_ok = any(r.get("status") == "ok" for r in ur.get("reputation", []))
    score, level = report["risk_score"], report["risk_level"]
    if confirmed:
        verdict = "confirmed"
    elif score >= 61:
        verdict = "suspicious"
    elif score >= 31:
        verdict = "caution"
    elif not intel_ok:
        verdict = "unknown"   # no reputation source answered: cannot say it is low-risk
    else:
        verdict = "low"
    return {"verdict": verdict, "risk_score": score, "risk_level": level, "confirmed": confirmed, "suspicious": suspicious,
            "unchecked": unchecked, "threat_intel_available": intel_ok}


def check_url(raw: str) -> dict:
    url = normalise(raw)
    key = "ext:" + hashlib.sha256(url.encode()).hexdigest()
    cached = db.cache_get(key)
    if cached:
        return {**cached, "cached": True}
    try:
        report = analyze_url_full(url, active=False)
    except ValueError as exc:
        raise RejectedUrl(str(exc))
    out = classify(report)
    out.update({"url": url, "checked_at": db.now_iso(), "limitations": LIMITATIONS + list(report.get("limitations") or [])[:3], "cached": False})
    db.cache_set(key, out, max(1, config.get_int("EXTENSION_CACHE_MINUTES", 30)) * 60)
    log.info("extension check verdict=%s host=%s", out["verdict"], urlsplit(url).hostname)  # host only, never the full URL
    return out
