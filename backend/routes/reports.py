import os

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, Response

from database import db
from services import reports

router = APIRouter(prefix="/api/reports", tags=["reports"])


def _row(analysis_id: int):
    row = db.get_analysis_by_id(analysis_id)
    if not row:
        raise HTTPException(status_code=404, detail="Analysis not found.")
    return row


@router.get("/{analysis_id}")
def report_info(analysis_id: int):
    row = _row(analysis_id)
    rec = db.get_report_record(analysis_id)
    return {"analysis_id": analysis_id, "report_id": rec["report_id"] if rec else reports.report_id_for(analysis_id, row["created_at"]),
            "generated": bool(rec), "pdf_url": f"/api/reports/{analysis_id}/pdf"}


@router.get("/{analysis_id}/pdf")
def report_pdf(analysis_id: int):
    row = _row(analysis_id)
    rec = db.get_report_record(analysis_id)
    if rec and rec.get("pdf_path") and os.path.exists(rec["pdf_path"]):
        return FileResponse(rec["pdf_path"], media_type="application/pdf", filename=f"{rec['report_id']}.pdf")
    # Older analyses (made before reports existed) or a deleted file: rebuild from the stored result.
    result = row["result"]
    if not result.get("input_text") and not result.get("extracted_text") and row["input_type"] == "message":
        result["input_text"] = (row.get("input_summary") or "") + " (stored preview only - older record)"
    try:
        rid, path = reports.generate_and_store(analysis_id, row["input_type"], row["created_at"], result)
    except Exception as exc:
        raise HTTPException(status_code=500, detail="Could not generate the PDF report: " + str(exc)[:150])
    return FileResponse(path, media_type="application/pdf", filename=f"{rid}.pdf")
