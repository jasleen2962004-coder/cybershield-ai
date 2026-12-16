from fastapi import APIRouter, UploadFile, File, Form, HTTPException
from typing import Optional

from services.message_analysis import analyze_message_full
from services.url_intel import analyze_url_full
from services.ocr_service import extract_text_from_image
from services.entities import extract_entities
from services.payment_service import check_payment
from services.scoring import level_from_score
from services import pipeline, qr_service
from ml.inference import analyze_text
from schemas.schemas import MessageRequest, UrlRequest, PaymentRequest

router = APIRouter(prefix="/api/analyze", tags=["analyze"])

MAX_IMAGE_BYTES = 8 * 1024 * 1024


async def _read_image(file: UploadFile) -> bytes:
    if not file.content_type or not file.content_type.startswith("image/"):
        raise HTTPException(status_code=400, detail="Please upload an image file (PNG, JPG, WEBP...).")
    data = await file.read(MAX_IMAGE_BYTES + 1)
    if len(data) > MAX_IMAGE_BYTES:
        raise HTTPException(status_code=413, detail="That image is larger than 8 MB. Please upload a smaller one.")
    if not data:
        raise HTTPException(status_code=400, detail="The uploaded file is empty.")
    return data


@router.post("/message")
def analyze_message(payload: MessageRequest):
    result = analyze_message_full(payload.text, include_ai=payload.use_ai)
    result["similar_examples"] = _similar_examples(result["scam_type"])
    return pipeline.finalize("message", payload.text, result, input_text=payload.text)


@router.post("/url")
def analyze_url_endpoint(payload: UrlRequest):
    try:
        result = analyze_url_full(payload.url, active=payload.active)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return pipeline.finalize("url", payload.url, result)


@router.post("/screenshot")
async def analyze_screenshot(file: UploadFile = File(...), use_ai: bool = Form(True)):
    image_bytes = await _read_image(file)
    ocr_result = extract_text_from_image(image_bytes)
    extracted_text = ocr_result["text"]

    if extracted_text:
        result = analyze_message_full(extracted_text, include_ai=use_ai)
    else:
        result = {
            "risk_score": 0, "risk_level": "low", "is_scam": False,
            "scam_type": "No text detected", "confidence": 0,
            "explanation": ocr_result.get("note") or "No readable text was found in the image.",
            "detected_tactics": [], "risk_indicators": [], "recommended_action": [
                "Try uploading a clearer, higher-resolution screenshot.",
                "If the image contains a QR code, use the QR Code Scanner instead.",
            ],
            "extracted_entities": {"urls": [], "phone_numbers": [], "emails": [], "upi_ids": []},
            "limitations": ["No text could be read from the image, so no scam analysis was possible."],
        }
    result["extracted_text"] = extracted_text
    result["ocr"] = {"available": ocr_result.get("ocr_available"), "note": ocr_result.get("note")}
    result["evidence_file"] = {"name": file.filename, "content_type": file.content_type, "bytes": len(image_bytes)}
    result["similar_examples"] = _similar_examples(result["scam_type"])
    result.setdefault("limitations", []).append("Text was read from the image with OCR, which can misread characters; check the extracted text against the original.")
    return pipeline.finalize("screenshot", extracted_text or "(no text extracted)", result)


@router.post("/qr")
async def analyze_qr_endpoint(file: UploadFile = File(...), active: bool = Form(False)):
    data = await _read_image(file)
    result = qr_service.analyze_qr(data, active=active)
    if result.get("status") == "bad_image":
        raise HTTPException(status_code=400, detail=result["detail"])
    if result.get("status") == "no_qr":
        raise HTTPException(status_code=422, detail=result["detail"])
    result["evidence_file"] = {"name": file.filename, "content_type": file.content_type, "bytes": len(data)}
    return pipeline.finalize("qr", result["extracted_text"][:300], result)


@router.post("/payment")
def analyze_payment(payload: PaymentRequest):
    if not (payload.upi_id or payload.payment_link):
        raise HTTPException(status_code=400, detail="Enter a UPI ID or a payment link to check.")
    check = check_payment(payload.upi_id, payload.payment_link, payload.note)
    score = check["risk_score"]
    indicators = [{"key": f["key"], "label": f["label"], "explanation": f["explanation"]} for f in check["findings"]]
    extra = {}
    if payload.payment_link:  # run the link through the full URL intelligence too
        try:
            ur = analyze_url_full(payload.payment_link, active=False)
            extra = {"url_report": ur["url_report"], "threat_intel": ur["threat_intel"]}
            score = max(score, ur["risk_score"])
            indicators += [i for i in ur["risk_indicators"] if i["label"] not in {x["label"] for x in indicators}]
        except ValueError as exc:
            indicators.append({"key": "bad_link", "label": "Payment link could not be analysed", "explanation": str(exc)})
            score = min(100, score + 15)
    result = {
        "risk_score": score,
        "risk_level": level_from_score(score),
        "is_scam": score > 60,
        "scam_type": "Suspicious Payment Request" if score > 60 else "No structural red flags found",
        "confidence": score,
        "explanation": check["disclaimer"],
        "detected_tactics": [],
        "risk_indicators": indicators,
        "recommended_action": [
            "Verify the recipient's identity through a separate, trusted channel before paying.",
            "Never pay an upfront 'fee' to receive a prize, refund, or job offer.",
            "You never need to enter your UPI PIN to RECEIVE money.",
            "Report suspicious payment requests to your bank or cybercrime.gov.in (helpline 1930).",
        ],
        "similar_examples": [],
        "extracted_entities": {"upi_ids": [payload.upi_id.strip().lower()] if payload.upi_id else [], "urls": [payload.payment_link] if payload.payment_link else []},
        "evidence_summary": "; ".join(x for x in [f"UPI ID: {payload.upi_id}" if payload.upi_id else "", f"Payment link: {payload.payment_link}" if payload.payment_link else "",
                                                  f"Context: {payload.note}" if payload.note else ""] if x),
        "limitations": ["No public reputation database exists for UPI IDs; only format, wording and local-history checks were possible."],
        **extra,
    }
    summary = payload.upi_id or payload.payment_link or "payment check"
    return pipeline.finalize("payment", summary, result)


@router.post("/investigation")
def scam_investigation(payload: dict):
    """Legacy single-call investigation (kept for compatibility). The full multi-evidence
    investigation with graph is at POST /api/investigations."""
    texts = []
    if payload.get("message"):
        texts.append(payload["message"])
    if payload.get("url"):
        texts.append(payload["url"])
    combined_text = " ".join(texts) if texts else ""
    result = analyze_text(combined_text) if combined_text else {
        "risk_score": 0, "risk_level": "low", "is_scam": False, "scam_type": "Insufficient evidence",
        "confidence": 0, "explanation": "Not enough evidence was provided to analyze.",
        "detected_tactics": [], "risk_indicators": [], "recommended_action": [],
    }
    evidence_pieces = {k: v for k, v in payload.items() if v}
    result["evidence_considered"] = list(evidence_pieces.keys())
    result["similar_examples"] = []
    return pipeline.finalize("investigation", str(evidence_pieces), result)


def _similar_examples(scam_type: str):
    examples = {
        "Banking / KYC Phishing": [
            {"title": "KYC Scam", "text": "Your KYC has expired. Update it immediately to avoid account suspension.", "is_sample": True},
            {"title": "Banking Scam", "text": "Your account will be blocked today. Verify your information using the link below.", "is_sample": True},
        ],
        "Lottery / Prize Scam": [
            {"title": "Lottery Scam", "text": "Congratulations! You've won a cash prize. Pay a small fee to claim it.", "is_sample": True},
        ],
        "Fake Job Offer Scam": [
            {"title": "Job Scam", "text": "Work from home, earn Rs 5000/day, pay a registration fee to start.", "is_sample": True},
        ],
        "Investment / Trading Scam": [
            {"title": "Investment Scam", "text": "Guaranteed 300% returns in a month, invest now.", "is_sample": True},
        ],
        "Tech Support Scam": [
            {"title": "Tech Support Scam", "text": "Your computer has a virus, call this number immediately.", "is_sample": True},
        ],
    }
    return examples.get(scam_type, [])
