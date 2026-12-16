"""Security Overview: READ-ONLY aggregation of existing + new tables. Every number is a real query result."""
import datetime
import json
from collections import Counter

from fastapi import APIRouter, Query

from database import db, modules_db as mdb
from services import intel_feeds
from services.incident_playbooks import INCIDENT_TYPES

router = APIRouter(prefix="/api/overview", tags=["overview"])
LEVELS = ("low", "medium", "high", "critical")


def _today():
    return datetime.datetime.utcnow().date()


@router.get("")
def overview(incident_id: int = Query(None)):
    conn = db.get_connection()
    q = lambda sql, a=(): conn.execute(sql, a).fetchall()
    d7 = (_today() - datetime.timedelta(days=6)).isoformat()
    total = q("SELECT COUNT(*) c FROM analysis_history")[0]["c"]
    hc = q("SELECT COUNT(*) c FROM analysis_history WHERE risk_level IN ('high','critical')")[0]["c"]
    scams = q("SELECT COUNT(*) c FROM analysis_history WHERE is_scam = 1")[0]["c"]
    avg7 = q("SELECT AVG(risk_score) a, COUNT(*) n FROM analysis_history WHERE substr(created_at,1,10) >= ?", (d7,))[0]
    since = (datetime.datetime.utcnow() - datetime.timedelta(days=7)).replace(microsecond=0).isoformat() + "Z"
    feed7 = q("SELECT COUNT(*) c FROM threat_feed_items WHERE first_seen >= ?", (since,))[0]["c"]
    feed_total = q("SELECT COUNT(*) c FROM threat_feed_items")[0]["c"]

    # analyses per ISO week (last 8 weeks) stacked by level
    start = _today() - datetime.timedelta(weeks=8)
    wk = {}
    for r in q("SELECT substr(created_at,1,10) d, risk_level l FROM analysis_history WHERE substr(created_at,1,10) >= ?", (start.isoformat(),)):
        monday = datetime.date.fromisoformat(r["d"]) - datetime.timedelta(days=datetime.date.fromisoformat(r["d"]).weekday())
        wk.setdefault(monday.isoformat(), Counter())[r["l"]] += 1
    weekly = [{"week": k, **{l: v.get(l, 0) for l in LEVELS}} for k, v in sorted(wk.items())]

    # input type x risk level
    cells = {(r["t"], r["l"]): r["n"] for r in q("SELECT input_type t, risk_level l, COUNT(*) n FROM analysis_history GROUP BY t, l")}
    types = sorted({t for t, _ in cells}, key=lambda t: -sum(cells.get((t, l), 0) for l in LEVELS))
    heat = {"rows": types, "cols": list(LEVELS), "values": [[cells.get((t, l), 0) for l in LEVELS] for t in types]}

    # tactics from stored detected_tactics ([{label, explanation}])
    tac = Counter()
    for r in q("SELECT result_json FROM analysis_history ORDER BY id DESC LIMIT 500"):
        try:
            for t in json.loads(r["result_json"]).get("detected_tactics") or []:
                if isinstance(t, dict) and t.get("label"):
                    tac[t["label"]] += 1
        except ValueError:
            continue

    feed_rows = [dict(r) for r in q("SELECT source, url, host, category, severity, threat_type, brand, status, first_seen, country FROM threat_feed_items ORDER BY first_seen DESC LIMIT 15")]
    fs = q("SELECT MAX(last_success) m FROM feed_status")[0]["m"]
    net = q("SELECT risk_score, risk_level, created_at FROM network_audits ORDER BY id DESC LIMIT 1")
    site = q("SELECT risk_score, risk_level, created_at, domain FROM site_audits ORDER BY id DESC LIMIT 1")
    login = q("SELECT risk_score, risk_level, created_at FROM login_audits ORDER BY id DESC LIMIT 1")
    conn.close()

    incidents = mdb.list_incidents(5)
    for i in incidents:
        i["type_label"] = INCIDENT_TYPES.get(i["incident_type"], {}).get("label", i["incident_type"])
    open_inc = sum(1 for i in mdb.list_incidents(500) if i["status"] == "open")
    sel = incident_id if incident_id is not None else (incidents[0]["id"] if incidents else None)
    timeline = None
    if sel is not None:
        inc = mdb.get_incident(sel)
        if inc:
            timeline = {"id": sel, "type_label": INCIDENT_TYPES.get(inc["incident_type"], {}).get("label"), "created_at": inc["created_at"], "progress": inc["progress"],
                        "steps": [{"title": s["title"], "phase": s["phase"], "completed": s["completed"], "completed_at": s["completed_at"]} for s in inc["steps"]]}
    last = lambda r: dict(r[0]) if r else None
    return {
        "kpis": {"analyses_total": total, "high_or_critical": hc, "scams_found": scams, "feed_items_7d": feed7, "open_incidents": open_inc,
                 "network_audit": last(net), "site_audit": last(site), "login_audit": last(login)},
        "posture": {"average_risk_7d": round(avg7["a"], 1) if avg7["n"] else None, "analyses_7d": avg7["n"], "label": "Average risk, last 7 days"},
        "risk_over_time": db.get_risk_series("7D"),
        "weekly": weekly, "heatmap": heat,
        "tactics": [{"label": k, "count": v} for k, v in tac.most_common(8)],
        "incidents": incidents, "incident_timeline": timeline,
        "top_threats": feed_rows[:10],
        "feed": {"items": feed_rows, "total_items": feed_total, "last_refreshed": fs, "auto_refresh_running": bool(getattr(intel_feeds, "_bg_started", False))},
    }
