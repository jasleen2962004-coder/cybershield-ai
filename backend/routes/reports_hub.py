"""Thin, read-only listings that link to EXISTING PDF downloads / result views. Nothing is regenerated here."""
from fastapi import APIRouter

from database import db, modules_db as mdb
from services.incident_playbooks import INCIDENT_TYPES

router = APIRouter(prefix="/api/reports-hub", tags=["reports-hub"])


def _analysis_rows(where="", args=(), limit=100):
    conn = db.get_connection()
    rows = [dict(r) for r in conn.execute(
        "SELECT a.id, a.created_at, a.input_type, a.input_summary, a.risk_score, a.risk_level, a.scam_type, "
        "(SELECT COUNT(*) FROM security_reports s WHERE s.analysis_id = a.id) AS has_pdf "
        f"FROM analysis_history a {where} ORDER BY a.id DESC LIMIT ?", (*args, limit)).fetchall()]
    total = conn.execute(f"SELECT COUNT(*) c FROM analysis_history a {where}", args).fetchone()["c"]
    conn.close()
    for r in rows:
        r["pdf_generated"] = bool(r.pop("has_pdf"))
        r["pdf_url"] = f"/api/reports/{r['id']}/pdf"   # existing endpoint; builds the PDF on demand if needed
    return rows, total


def _kpis(rows, total):
    return {"total": total, "high_or_critical": sum(1 for r in rows if r["risk_level"] in ("high", "critical")),
            "pdfs_generated": sum(1 for r in rows if r["pdf_generated"])}


@router.get("/security")
def security_reports():
    rows, total = _analysis_rows()
    return {"kpis": _kpis(rows, total), "items": rows, "note": "Counts for kpis.high_or_critical / pdfs_generated cover the listed (latest 100) rows."}


@router.get("/investigations")
def investigation_reports():
    rows, total = _analysis_rows("WHERE a.input_type = 'investigation'")
    return {"kpis": _kpis(rows, total), "items": rows}


@router.get("/incidents")
def incident_reports():
    items = mdb.list_incidents(100)
    for i in items:
        i["type_label"] = INCIDENT_TYPES.get(i["incident_type"], {}).get("label", i["incident_type"])
    done = sum(1 for i in items if i["status"] == "closed")
    return {"kpis": {"total": len(items), "open": len(items) - done, "closed": done,
                     "high_or_critical": sum(1 for i in items if i["risk_level"] in ("high", "critical"))}, "items": items}
