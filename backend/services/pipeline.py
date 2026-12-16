"""Single place where every completed analysis is saved and its PDF report is generated."""
import logging

from database import db
from services import reports

log = logging.getLogger(__name__)


def finalize(input_type: str, summary: str, result: dict, input_text: str = None) -> dict:
    result["input_type"] = input_type
    if input_text is not None:
        result["input_text"] = input_text[:8000]
    analysis_id = db.save_analysis(input_type, summary, result)
    result["id"] = analysis_id
    created = db.now_iso()
    try:
        rid, _ = reports.generate_and_store(analysis_id, input_type, created, result)
        result["report"] = {"available": True, "report_id": rid, "pdf_url": f"/api/reports/{analysis_id}/pdf"}
    except Exception as exc:  # a report failure must never lose the analysis itself
        log.exception("Report generation failed")
        result["report"] = {"available": False, "error": "The PDF report could not be generated: " + str(exc)[:150]}
    db.update_result(analysis_id, result)
    return result
