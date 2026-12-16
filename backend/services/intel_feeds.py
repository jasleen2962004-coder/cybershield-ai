"""
Threat-intelligence feeds for the dashboard
--------------------------------------------
LIVE sources (pulled from the provider, stored locally):
  * OpenPhish community feed  - phishing URLs (no key, no timestamps: we record when WE first saw each URL)
  * abuse.ch URLhaus          - malware-distribution URLs with provider timestamps (free Auth-Key required)

DERIVED / ESTIMATED fields (always labelled as such in the UI):
  * severity    - CyberShield rule of thumb from threat type + status
  * techniques  - structural features found by our own URL heuristics on the URL string
  * brand       - best-effort brand keyword match on the URL
LOCATION: hosting country of the URL's host, found by resolving DNS and looking the IP up in ip-api.com.
  It is where the server is, NOT where the attacker or victims are. Hosts that cannot be resolved get no location.

Nothing is invented: if a feed is not configured or unreachable the dashboard says so and shows nothing for it.
"""
import datetime
import logging
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutTimeout

import requests

import config
from database import db
from services import ratelimit
from services.safe_http import _ip_is_public, redact
from services.url_service import analyze_parsed, parse_url
from services.threat_sources import brand_from_url

log = logging.getLogger(__name__)
UA = {"User-Agent": "CyberShieldAI/2.0 (threat dashboard)"}
MAX_STORE_PER_SOURCE = 2000
SOURCES = {
    "openphish": {"name": "OpenPhish community feed", "kind": "live", "url": "https://openphish.com/feed.txt", "needs_key": None},
    "urlhaus": {"name": "abuse.ch URLhaus (recent URLs)", "kind": "live", "url": "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/200/", "needs_key": "URLHAUS_AUTH_KEY"},
}
TECHNIQUE_NAMES = {
    "brand_impersonation": "Brand impersonation", "typosquatting": "Typosquatted domain", "brand_in_path": "Brand name in URL path",
    "ip_host": "Raw IP address as host", "shortener": "URL shortener", "suspicious_tld": "Low-cost / abused domain extension",
    "suspicious_keywords": "Login / verify wording in domain", "punycode": "Look-alike (punycode) characters",
    "userinfo_trick": "user@host address trick", "no_https": "No HTTPS", "odd_port": "Non-standard port",
    "many_subdomains": "Many subdomains", "many_hyphens": "Hyphen-heavy domain", "long_url": "Very long URL",
}
_refresh_lock = threading.Lock()


def min_gap_seconds() -> int:
    return max(1, config.get_int("INTEL_MIN_REFRESH_MINUTES", 15)) * 60


def _iso_now():
    return db.now_iso()


def _status(source):
    conn = db.get_connection()
    row = conn.execute("SELECT * FROM feed_status WHERE source = ?", (source,)).fetchone()
    conn.close()
    return dict(row) if row else {"source": source, "last_attempt": None, "last_success": None, "last_error": None, "last_count": 0}


def _set_status(source, **kw):
    cur = _status(source)
    cur.update(kw)
    conn = db.get_connection()
    conn.execute("INSERT OR REPLACE INTO feed_status (source,last_attempt,last_success,last_error,last_count) VALUES (?,?,?,?,?)",
                 (source, cur["last_attempt"], cur["last_success"], cur["last_error"], cur["last_count"]))
    conn.commit()
    conn.close()


def _parse_iso(s):
    try:
        return datetime.datetime.fromisoformat(s.replace("Z", ""))
    except (ValueError, AttributeError):
        return None


def _seconds_until_allowed(source):
    last = _parse_iso(_status(source)["last_attempt"])
    if not last:
        return 0
    elapsed = (datetime.datetime.utcnow() - last).total_seconds()
    return max(0, int(min_gap_seconds() - elapsed))


def source_configured(source) -> bool:
    key = SOURCES[source]["needs_key"]
    return True if not key else bool(config.get(key))


# ------------------------------------------------------------------ enrichment
def _classify(url: str):
    """-> (techniques list, brand) using local heuristics only."""
    p = parse_url(url)
    techniques = []
    if "error" not in p:
        techniques = [TECHNIQUE_NAMES[f["key"]] for f in analyze_parsed(p)["findings"] if f["key"] in TECHNIQUE_NAMES]
    return techniques, brand_from_url(url)


def _host_of(url: str):
    p = parse_url(url)
    return p.get("host") if "error" not in p else None


def _upsert(source, rows):
    conn = db.get_connection()
    new = 0
    for r in rows:
        cur = conn.execute(
            "INSERT OR IGNORE INTO threat_feed_items (source,url,host,category,severity,threat_type,tags,techniques,brand,status,first_seen,first_seen_basis,fetched_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (source, r["url"], r["host"], r["category"], r["severity"], r.get("threat_type"), "|".join(r.get("tags", [])),
             "|".join(r.get("techniques", [])), r.get("brand"), r.get("status"), r["first_seen"], r["basis"], r["fetched_at"]))
        new += cur.rowcount
        if not cur.rowcount and r.get("status"):  # keep URLhaus online/offline status current
            conn.execute("UPDATE threat_feed_items SET status=?, severity=?, fetched_at=? WHERE source=? AND url=?",
                         (r["status"], r["severity"], r["fetched_at"], source, r["url"]))
    conn.commit()
    conn.close()
    return new


# ------------------------------------------------------------------ fetchers
def _fetch_openphish():
    r = requests.get(SOURCES["openphish"]["url"], headers=UA, timeout=(5, 20))
    if r.status_code != 200:
        raise RuntimeError(f"OpenPhish returned HTTP {r.status_code}")
    now = _iso_now()
    rows = []
    for line in r.text.splitlines()[:MAX_STORE_PER_SOURCE]:
        url = line.strip()
        if not url.lower().startswith(("http://", "https://")) or len(url) > 2048:
            continue
        host = _host_of(url)
        if not host:
            continue
        tech, brand = _classify(url)
        rows.append({"url": url, "host": host, "category": "Phishing", "severity": "high", "threat_type": "phishing", "tags": [],
                     "techniques": tech, "brand": brand, "status": None, "first_seen": now, "basis": "first_observed_by_cybershield", "fetched_at": now})
    return rows


def _fetch_urlhaus():
    key = config.get("URLHAUS_AUTH_KEY")
    r = requests.get(SOURCES["urlhaus"]["url"], headers={**UA, "Auth-Key": key}, timeout=(5, 25))
    if r.status_code in (401, 403):
        raise RuntimeError("URLhaus rejected the Auth-Key")
    if r.status_code != 200:
        raise RuntimeError(f"URLhaus returned HTTP {r.status_code}")
    data = r.json()
    if data.get("query_status") != "ok":
        raise RuntimeError(f"URLhaus query status: {data.get('query_status')}")
    now = _iso_now()
    rows = []
    for u in data.get("urls", [])[:MAX_STORE_PER_SOURCE]:
        url = u.get("url") or ""
        host = u.get("host") or _host_of(url)
        if not url or not host:
            continue
        try:
            dt = datetime.datetime.strptime(u["date_added"].replace(" UTC", ""), "%Y-%m-%d %H:%M:%S").isoformat() + "Z"
        except (KeyError, ValueError):
            dt = now
        online = u.get("url_status") == "online"
        tech, brand = _classify(url)
        rows.append({"url": url, "host": host, "category": "Malware distribution", "severity": "critical" if online else "medium",
                     "threat_type": u.get("threat") or "malware_download", "tags": u.get("tags") or [], "techniques": tech, "brand": brand,
                     "status": u.get("url_status"), "first_seen": dt, "basis": "source_reported", "fetched_at": now})
    return rows


FETCHERS = {"openphish": _fetch_openphish, "urlhaus": _fetch_urlhaus}


# ------------------------------------------------------------------ geolocation
def _resolve_one(host):
    try:
        return host, socket.gethostbyname(host)
    except OSError:
        return host, None


def enrich_geo(max_hosts: int = 100) -> dict:
    if not config.get_bool("ENABLE_GEOLOCATION", True):
        return {"status": "disabled"}
    conn = db.get_connection()
    hosts = [r["host"] for r in conn.execute(
        "SELECT DISTINCT host FROM threat_feed_items WHERE ip IS NULL AND host IS NOT NULL ORDER BY first_seen DESC LIMIT ?", (max_hosts,))]
    conn.close()
    if not hosts:
        return {"status": "ok", "resolved": 0}
    resolved = {}
    with ThreadPoolExecutor(max_workers=16) as pool:
        futs = [pool.submit(_resolve_one, h) for h in hosts]
        for f in futs:
            try:
                h, ip = f.result(timeout=6)
                resolved[h] = ip
            except FutTimeout:
                pass
    ips = sorted({ip for ip in resolved.values() if ip and _ip_is_public(ip)})
    geo = {}
    if ips and ratelimit.allow("ipapi", 10):
        try:
            r = requests.post("http://ip-api.com/batch?fields=status,country,countryCode,query", json=ips[:100], headers=UA, timeout=(5, 15))
            if r.status_code == 200:
                for g in r.json():
                    if g.get("status") == "success":
                        geo[g["query"]] = (g.get("countryCode"), g.get("country"))
        except (requests.RequestException, ValueError) as exc:
            log.warning("Geolocation lookup failed: %s", redact(exc))
            return {"status": "error", "detail": redact(exc)}
    conn = db.get_connection()
    for h, ip in resolved.items():
        cc, cn = geo.get(ip, (None, None)) if ip else (None, None)
        # '-' marks "tried, no usable address" so we do not retry forever
        conn.execute("UPDATE threat_feed_items SET ip=?, country_code=?, country=? WHERE host=? AND ip IS NULL",
                     (ip if (ip and _ip_is_public(ip)) else "-", cc, cn, h))
    conn.commit()
    conn.close()
    return {"status": "ok", "resolved": len(resolved), "located": len(geo)}


# ------------------------------------------------------------------ refresh
def refresh_feeds(force_first: bool = True) -> dict:
    """Pull every configured feed, honouring the minimum gap between pulls. Safe to call often."""
    if not _refresh_lock.acquire(blocking=False):
        return {"status": "busy", "message": "A refresh is already running.", "sources": {}}
    try:
        out = {}
        for sid, meta in SOURCES.items():
            if not source_configured(sid):
                out[sid] = {"status": "not_configured", "message": f"Set {meta['needs_key']} to enable this feed."}
                continue
            wait = _seconds_until_allowed(sid)
            if wait > 0:
                out[sid] = {"status": "rate_limited", "retry_after_seconds": wait, "message": f"Pulled recently; next pull allowed in {wait // 60 + 1} min."}
                continue
            _set_status(sid, last_attempt=_iso_now())
            try:
                rows = FETCHERS[sid]()
                new = _upsert(sid, rows)
                _set_status(sid, last_success=_iso_now(), last_error=None, last_count=len(rows))
                out[sid] = {"status": "ok", "fetched": len(rows), "new": new}
            except (requests.RequestException, RuntimeError, ValueError) as exc:
                _set_status(sid, last_error=redact(exc))
                out[sid] = {"status": "error", "message": redact(exc)}
        geo = enrich_geo() if any(v.get("status") == "ok" for v in out.values()) or _needs_geo() else {"status": "skipped"}
        return {"status": "done", "sources": out, "geo": geo}
    finally:
        _refresh_lock.release()


def _needs_geo():
    conn = db.get_connection()
    n = conn.execute("SELECT COUNT(*) c FROM threat_feed_items WHERE ip IS NULL").fetchone()["c"]
    conn.close()
    return n > 0


_bg_started = False


def start_background_refresh():
    """Auto-refresh loop. The per-source minimum gap is enforced inside refresh_feeds()."""
    global _bg_started
    if _bg_started or not config.get_bool("INTEL_AUTO_REFRESH", True):
        return
    _bg_started = True
    interval = max(15, config.get_int("INTEL_REFRESH_MINUTES", 30)) * 60

    def loop():
        time.sleep(3)
        while True:
            try:
                refresh_feeds()
            except Exception:
                log.exception("Background intel refresh failed")
            time.sleep(interval)

    threading.Thread(target=loop, name="intel-refresh", daemon=True).start()


# ------------------------------------------------------------------ summary for the UI
def _defang(url: str) -> str:
    return url.replace("https://", "hxxps://").replace("http://", "hxxp://").replace(".", "[.]", 3) if len(url) < 4096 else url[:200]


def get_summary(days: int = 7, category: str = None, severity: str = None, source: str = None, limit: int = 25, offset: int = 0) -> dict:
    days = days if days in (1, 7, 30, 90) else 7
    cutoff = (datetime.datetime.utcnow() - datetime.timedelta(days=days)).isoformat()
    where, args = ["first_seen >= ?"], [cutoff]
    for col, val in (("category", category), ("severity", severity), ("source", source)):
        if val and val != "all":
            where.append(f"{col} = ?")
            args.append(val)
    w = " AND ".join(where)
    conn = db.get_connection()
    q = lambda sql, a=args: conn.execute(sql, a).fetchall()
    total = q(f"SELECT COUNT(*) c FROM threat_feed_items WHERE {w}")[0]["c"]
    by_cat = {r["category"]: r["n"] for r in q(f"SELECT category, COUNT(*) n FROM threat_feed_items WHERE {w} GROUP BY category")}
    by_sev = {r["severity"]: r["n"] for r in q(f"SELECT severity, COUNT(*) n FROM threat_feed_items WHERE {w} GROUP BY severity")}
    by_src = {r["source"]: r["n"] for r in q(f"SELECT source, COUNT(*) n FROM threat_feed_items WHERE {w} GROUP BY source")}
    tl_rows = q(f"SELECT substr(first_seen,1,10) d, category, COUNT(*) n FROM threat_feed_items WHERE {w} GROUP BY d, category ORDER BY d")
    countries = q(f"SELECT country_code cc, country c, COUNT(*) n FROM threat_feed_items WHERE {w} AND country_code IS NOT NULL GROUP BY cc ORDER BY n DESC LIMIT 15")
    located = q(f"SELECT COUNT(*) c FROM threat_feed_items WHERE {w} AND country_code IS NOT NULL")[0]["c"]
    brands = q(f"SELECT brand, COUNT(*) n FROM threat_feed_items WHERE {w} AND brand IS NOT NULL GROUP BY brand ORDER BY n DESC LIMIT 8")
    tech_counts, tag_counts = {}, {}
    for r in q(f"SELECT techniques, tags FROM threat_feed_items WHERE {w}"):
        for t in filter(None, (r["techniques"] or "").split("|")):
            tech_counts[t] = tech_counts.get(t, 0) + 1
        for t in filter(None, (r["tags"] or "").split("|")):
            tag_counts[t] = tag_counts.get(t, 0) + 1
    recent = q(f"SELECT source,url,host,category,severity,threat_type,tags,techniques,brand,status,first_seen,first_seen_basis,country_code,country "
               f"FROM threat_feed_items WHERE {w} ORDER BY first_seen DESC LIMIT ? OFFSET ?", args + [max(1, min(limit, 100)), max(0, offset)])
    conn.close()

    dates = [(datetime.datetime.utcnow().date() - datetime.timedelta(days=i)).isoformat() for i in range(days - 1, -1, -1)] if days <= 30 else \
            sorted({r["d"] for r in tl_rows})
    cats = sorted(by_cat)
    idx = {d: {c: 0 for c in cats} for d in dates}
    for r in tl_rows:
        idx.setdefault(r["d"], {c: 0 for c in cats})[r["category"]] = r["n"]
    timeline = [{"date": d, **idx[d]} for d in sorted(idx)]

    sources = []
    for sid, meta in SOURCES.items():
        st = _status(sid)
        cfg = source_configured(sid)
        sources.append({"id": sid, "name": meta["name"], "configured": cfg, "last_attempt": st["last_attempt"], "last_success": st["last_success"],
                        "last_error": st["last_error"], "last_count": st["last_count"], "items_in_range": by_src.get(sid, 0),
                        "next_pull_allowed_in_seconds": _seconds_until_allowed(sid) if cfg else None,
                        "note": None if cfg else f"Not configured - set {meta['needs_key']} on the server."})
    successes = [s["last_success"] for s in sources if s["last_success"]]
    return {
        "generated_at": _iso_now(), "last_successful_update": max(successes) if successes else None,
        "auto_refresh": {"enabled": config.get_bool("INTEL_AUTO_REFRESH", True), "interval_minutes": max(15, config.get_int("INTEL_REFRESH_MINUTES", 30)),
                         "min_gap_minutes": min_gap_seconds() // 60},
        "filters": {"days": days, "category": category or "all", "severity": severity or "all", "source": source or "all"},
        "sources": sources,
        "totals": {"threats": total, "by_category": by_cat, "by_severity": by_sev, "by_source": by_src},
        "timeline": timeline, "categories": cats,
        "countries": [{"country_code": r["cc"], "country": r["c"], "count": r["n"]} for r in countries],
        "geo_coverage": {"located": located, "total": total},
        "techniques": sorted(({"name": k, "count": v} for k, v in tech_counts.items()), key=lambda x: -x["count"])[:10],
        "tags": sorted(({"name": k, "count": v} for k, v in tag_counts.items()), key=lambda x: -x["count"])[:10],
        "brands": [{"brand": r["brand"], "count": r["n"]} for r in brands],
        "recent": [{"source": r["source"], "url_defanged": _defang(r["url"]), "host": r["host"], "category": r["category"], "severity": r["severity"],
                    "threat_type": r["threat_type"], "tags": [t for t in (r["tags"] or "").split("|") if t], "status": r["status"], "first_seen": r["first_seen"],
                    "first_seen_basis": r["first_seen_basis"], "country_code": r["country_code"], "country": r["country"]} for r in recent],
        "data_labels": {
            "live": "Threat URLs, categories, tags and timestamps come directly from the feed providers.",
            "estimated": "Severity, attack techniques and targeted brand are CyberShield estimates derived from the URL and threat type.",
            "location": "Country = where the malicious host's server is currently hosted (DNS + IP geolocation), not where attackers or victims are.",
            "timeline_basis": "OpenPhish provides no timestamps, so its dates are when CyberShield first saw each URL; URLhaus dates are provider-reported.",
        },
        "local": {"label": "Your own analyses on this installation (not global data)", **db.get_local_activity(days)},
    }
