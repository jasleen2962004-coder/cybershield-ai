"""
External threat-intelligence lookups for ONE url/domain.
Each function returns a uniform dict:

    {source, name, status, verdict, detail, ...}

status  : ok | not_configured | rate_limited | error | skipped
verdict : malicious | suspicious | clean | not_listed | None
          ("not_listed" means *not found in that database* - never "safe")

Nothing here visits the submitted website. These are passive database lookups.
"""
import base64
import re
from datetime import datetime, timezone

import requests

import config
from database import db
from services import ratelimit
from services.safe_http import redact

UA = {"User-Agent": "CyberShieldAI/2.0 (+scam-analysis; passive lookup)"}
TIMEOUT = (4, 10)


def _res(source, name, status, verdict=None, detail="", **extra):
    return {"source": source, "name": name, "status": status, "verdict": verdict, "detail": detail, **extra}


# ----------------------------------------------------------------- VirusTotal
def virustotal_url(url: str) -> dict:
    name = "VirusTotal"
    key = config.get("VIRUSTOTAL_API_KEY")
    if not key:
        return _res("virustotal", name, "not_configured", detail="Set VIRUSTOTAL_API_KEY on the server to enable VirusTotal checks.")
    cache_key = "vt:" + url
    cached = db.cache_get(cache_key)
    if cached:
        return {**cached, "cached": True}
    if not ratelimit.allow("virustotal", config.get_int("VT_RATE_PER_MIN", 4)):
        return _res("virustotal", name, "rate_limited", detail="VirusTotal request limit reached for this minute. Try again shortly.")
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers={**UA, "x-apikey": key}, timeout=TIMEOUT)
    except requests.RequestException as exc:
        return _res("virustotal", name, "error", detail=f"Could not reach VirusTotal: {redact(exc)}")
    if r.status_code == 404:
        out = _res("virustotal", name, "ok", "not_listed", "This exact URL has not been scanned by VirusTotal yet. That is not a safety signal.")
    elif r.status_code == 429:
        return _res("virustotal", name, "rate_limited", detail="VirusTotal rate limit hit (HTTP 429).")
    elif r.status_code in (401, 403):
        return _res("virustotal", name, "error", detail="VirusTotal rejected the API key (check VIRUSTOTAL_API_KEY).")
    elif r.status_code != 200:
        return _res("virustotal", name, "error", detail=f"VirusTotal returned HTTP {r.status_code}.")
    else:
        attrs = (r.json().get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        mal, sus = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values()) or 0
        last = attrs.get("last_analysis_date")
        verdict = "malicious" if mal >= 3 else "suspicious" if (mal or sus) else "clean"
        out = _res(
            "virustotal", name, "ok", verdict,
            f"{mal} malicious and {sus} suspicious verdicts out of {total} security engines." + (" Low engine count - treat as weak evidence." if 0 < mal < 3 else ""),
            stats=stats, reputation=attrs.get("reputation"),
            last_analysis=datetime.fromtimestamp(last, timezone.utc).isoformat() if last else None,
            link="https://www.virustotal.com/gui/url/" + url_id,
        )
    db.cache_set(cache_key, out, 6 * 3600)
    return out


# ------------------------------------------------------- Google Safe Browsing
def google_safe_browsing(url: str) -> dict:
    name = "Google Safe Browsing"
    key = config.get("GOOGLE_SAFE_BROWSING_API_KEY")
    if not key:
        return _res("google_safe_browsing", name, "not_configured", detail="Set GOOGLE_SAFE_BROWSING_API_KEY on the server to enable Safe Browsing checks.")
    cache_key = "gsb:" + url
    cached = db.cache_get(cache_key)
    if cached:
        return {**cached, "cached": True}
    body = {
        "client": {"clientId": "cybershield-ai", "clientVersion": "2.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        r = requests.post("https://safebrowsing.googleapis.com/v4/threatMatches:find", json=body,
                          headers={**UA, "x-goog-api-key": key}, timeout=TIMEOUT)
    except requests.RequestException as exc:
        return _res("google_safe_browsing", name, "error", detail=f"Could not reach Google Safe Browsing: {redact(exc)}")
    if r.status_code == 429:
        return _res("google_safe_browsing", name, "rate_limited", detail="Safe Browsing quota exceeded (HTTP 429).")
    if r.status_code in (400, 401, 403):
        return _res("google_safe_browsing", name, "error", detail="Safe Browsing rejected the request - check GOOGLE_SAFE_BROWSING_API_KEY and that the API is enabled.")
    if r.status_code != 200:
        return _res("google_safe_browsing", name, "error", detail=f"Safe Browsing returned HTTP {r.status_code}.")
    matches = r.json().get("matches") or []
    labels = {"MALWARE": "malware", "SOCIAL_ENGINEERING": "phishing / social engineering",
              "UNWANTED_SOFTWARE": "unwanted software", "POTENTIALLY_HARMFUL_APPLICATION": "potentially harmful application"}
    if matches:
        types = sorted({labels.get(m.get("threatType"), m.get("threatType", "unknown")) for m in matches})
        out = _res("google_safe_browsing", name, "ok", "malicious", "Google lists this URL as: " + ", ".join(types) + ".", threat_types=types)
    else:
        out = _res("google_safe_browsing", name, "ok", "not_listed", "Not on Google's Safe Browsing lists. That does not guarantee the site is safe.")
    db.cache_set(cache_key, out, 1800)
    return out


# ------------------------------------------------------------------- URLhaus
def urlhaus_url(url: str) -> dict:
    name = "abuse.ch URLhaus"
    key = config.get("URLHAUS_AUTH_KEY")
    if not key:
        return _res("urlhaus", name, "not_configured", detail="Set URLHAUS_AUTH_KEY (free from auth.abuse.ch) to enable URLhaus lookups.")
    cache_key = "uh:" + url
    cached = db.cache_get(cache_key)
    if cached:
        return {**cached, "cached": True}
    try:
        r = requests.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url}, headers={**UA, "Auth-Key": key}, timeout=TIMEOUT)
    except requests.RequestException as exc:
        return _res("urlhaus", name, "error", detail=f"Could not reach URLhaus: {redact(exc)}")
    if r.status_code in (401, 403):
        return _res("urlhaus", name, "error", detail="URLhaus rejected the Auth-Key.")
    if r.status_code != 200:
        return _res("urlhaus", name, "error", detail=f"URLhaus returned HTTP {r.status_code}.")
    data = r.json()
    qs = data.get("query_status")
    if qs == "ok":
        status = data.get("url_status")
        out = _res("urlhaus", name, "ok", "malicious" if status == "online" else "suspicious",
                   f"Listed in URLhaus as {data.get('threat') or 'a malware URL'} (status: {status}).",
                   threat=data.get("threat"), url_status=status, tags=data.get("tags") or [], link=data.get("urlhaus_reference"))
    elif qs == "no_results":
        out = _res("urlhaus", name, "ok", "not_listed", "Not listed in URLhaus. That is not proof the URL is safe.")
    else:
        return _res("urlhaus", name, "error", detail=f"URLhaus query status: {qs}.")
    db.cache_set(cache_key, out, 1800)
    return out


# ------------------------------------------------------------------ OpenPhish
def openphish_url(url: str, host: str) -> dict:
    """Matches against the locally cached OpenPhish community feed (see services/intel_feeds.py)."""
    name = "OpenPhish community feed"
    conn = db.get_connection()
    try:
        have = conn.execute("SELECT last_success FROM feed_status WHERE source='openphish'").fetchone()
        if not have or not have["last_success"]:
            return _res("openphish", name, "error", detail="The OpenPhish feed has not been downloaded yet (open the Threat Trends page or wait for the background refresh).")
        exact = conn.execute("SELECT first_seen FROM threat_feed_items WHERE source='openphish' AND url = ?", (url,)).fetchone()
        host_hit = conn.execute("SELECT COUNT(*) c FROM threat_feed_items WHERE source='openphish' AND host = ?", (host,)).fetchone()["c"]
    finally:
        conn.close()
    if exact:
        return _res("openphish", name, "ok", "malicious", "This exact URL appears in the OpenPhish phishing feed.", first_seen=exact["first_seen"])
    if host_hit:
        return _res("openphish", name, "ok", "suspicious", f"This host appears in {host_hit} OpenPhish feed entr{'y' if host_hit == 1 else 'ies'} (different path).")
    return _res("openphish", name, "ok", "not_listed", "Not in the current OpenPhish feed. That is not proof the URL is safe.")


# ----------------------------------------------------------------------- RDAP
def rdap_domain(registered_domain: str) -> dict:
    """Domain registration data via RDAP (public, no key). Used for domain age."""
    cache_key = "rdap:" + registered_domain
    cached = db.cache_get(cache_key)
    if cached:
        return {**cached, "cached": True}
    try:
        r = requests.get(f"https://rdap.org/domain/{registered_domain}", headers={**UA, "Accept": "application/rdap+json"}, timeout=TIMEOUT, allow_redirects=True)
    except requests.RequestException as exc:
        return {"status": "error", "detail": f"Registration lookup failed: {redact(exc)}"}
    if r.status_code == 404:
        return {"status": "unavailable", "detail": "No RDAP registration record was found for this domain (the registry for this extension may not publish RDAP data)."}
    if r.status_code != 200:
        return {"status": "error", "detail": f"RDAP service returned HTTP {r.status_code}."}
    try:
        data = r.json()
    except ValueError:
        return {"status": "error", "detail": "RDAP returned an unreadable response."}
    created = expires = updated = None
    for ev in data.get("events", []):
        action, date = ev.get("eventAction"), ev.get("eventDate")
        if action == "registration":
            created = date
        elif action == "expiration":
            expires = date
        elif action in ("last changed", "last update of RDAP database") and not updated:
            updated = date
    registrar = None
    for ent in data.get("entities", []):
        if "registrar" in (ent.get("roles") or []):
            vcard = (ent.get("vcardArray") or [None, []])[1]
            for item in vcard:
                if item and item[0] == "fn":
                    registrar = item[3]
    age_days = None
    if created:
        try:
            dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            age_days = (datetime.now(timezone.utc) - dt).days
        except ValueError:
            pass
    out = {"status": "ok", "created": created, "expires": expires, "registrar": registrar, "age_days": age_days,
           "domain_status": data.get("status") or [], "detail": ""}
    db.cache_set(cache_key, out, 24 * 3600)
    return out


def brand_from_url(url: str):
    """Best-effort brand guess from a URL string (used for dashboard stats; labelled 'estimated')."""
    from services.url_service import BRANDS
    low = url.lower()
    for brand in BRANDS:
        if re.search(r"(?<![a-z])" + re.escape(brand) + r"(?![a-z])", low):
            return brand
    return None
