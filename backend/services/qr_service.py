"""
QR Code Security Scanner
-------------------------
Decodes QR images with OpenCV and classifies what they contain. The decoded
content is NEVER opened, dialled, joined or paid - it is only analysed.
"""
import re
from urllib.parse import parse_qs, urlparse, unquote

import cv2
import numpy as np

from ml.inference import analyze_text
from services.entities import extract_entities, URL_RE
from services.payment_service import analyze_upi, URGENT_WORDS
from services.scoring import clamp, level_from_score

MAX_DIM = 3000
UPI_SCHEMES = {"upi", "phonepe", "paytmmp", "tez", "gpay", "bhim", "credpay", "mobikwik"}


def decode_qr(image_bytes: bytes) -> dict:
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return {"status": "bad_image", "codes": [], "detail": "That file could not be read as an image."}
    h, w = img.shape[:2]
    if max(h, w) > MAX_DIM:
        scale = MAX_DIM / max(h, w)
        img = cv2.resize(img, (int(w * scale), int(h * scale)), interpolation=cv2.INTER_AREA)
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    variants = [img, gray]
    variants.append(cv2.copyMakeBorder(gray, 40, 40, 40, 40, cv2.BORDER_CONSTANT, value=255))  # QR cropped edge-to-edge
    if max(img.shape[:2]) < 900:
        variants.append(cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC))
    variants.append(cv2.adaptiveThreshold(gray, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 10))
    variants.append(255 - gray)  # inverted QR codes

    detector = cv2.QRCodeDetector()
    found = []
    for v in variants:
        try:
            ok, infos, _, _ = detector.detectAndDecodeMulti(v)
            if ok:
                found.extend(i for i in infos if i)
            if not found:
                data, _, _ = detector.detectAndDecode(v)
                if data:
                    found.append(data)
        except cv2.error:
            continue
        if found:
            break
    codes = list(dict.fromkeys(found))
    if not codes:
        return {"status": "no_qr", "codes": [], "detail": "No readable QR code was found. Try a sharper, well-lit image with the whole code visible."}
    return {"status": "ok", "codes": codes[:5], "detail": ""}


def classify_payload(raw: str) -> dict:
    s = raw.strip()
    low = s.lower()
    scheme = low.split(":", 1)[0] if ":" in low else ""
    if scheme in UPI_SCHEMES or ("pa=" in low and "://" in low and "pay" in low):
        q = {k.lower(): v[0] for k, v in parse_qs(urlparse(s).query).items() if v}
        action = (urlparse(s).netloc or "pay").lower()
        return {"kind": "upi", "label": "UPI payment request", "fields": {
            "payee_vpa": q.get("pa"), "payee_name": unquote(q.get("pn", "")) or None, "amount": q.get("am"),
            "currency": q.get("cu"), "note": unquote(q.get("tn", "")) or None, "merchant_code": q.get("mc"),
            "transaction_ref": q.get("tr"), "action": action,
        }}
    if low.startswith(("http://", "https://")) or re.match(r"^www\.", low) or URL_RE.fullmatch(s):
        return {"kind": "url", "label": "Web link", "fields": {"url": s}}
    for pref, label in (("wifi:", "Wi-Fi network"), ("tel:", "Phone call"), ("sms:", "SMS message"), ("smsto:", "SMS message"),
                        ("mailto:", "E-mail"), ("begin:vcard", "Contact card"), ("bitcoin:", "Crypto payment"), ("geo:", "Location")):
        if low.startswith(pref):
            return {"kind": "other", "label": label, "fields": {"scheme": pref.rstrip(":")}}
    return {"kind": "text", "label": "Plain text", "fields": {}}


def analyze_payload(raw: str, active: bool = False) -> dict:
    """Return {kind,label,fields,risk_score,risk_level,findings,summary,url_report?,ai?}."""
    info = classify_payload(raw)
    kind, f = info["kind"], info["fields"]
    findings, score, extra = [], 0, {}

    def add(key, label, expl, pts=0):
        findings.append({"key": key, "label": label, "explanation": expl, "points": pts})

    if kind == "url":
        from services.url_intel import analyze_url_full
        try:
            rep = analyze_url_full(f["url"], active=active)
            extra["url_report"], extra["threat_intel"] = rep["url_report"], rep["threat_intel"]
            score = rep["risk_score"]
            findings = [{"key": i["key"], "label": i["label"], "explanation": i["explanation"], "points": 0} for i in rep["risk_indicators"]]
            summary = rep["explanation"]
        except ValueError as exc:
            score, summary = 20, f"The link inside the QR code could not be analysed: {exc}"
            add("bad_url", "Unusable link in QR code", str(exc), 20)
        add("qr_hides_url", "QR codes hide the destination from your eyes",
            "You cannot see where a QR link goes before scanning, which is why scammers print fake QR stickers over real ones. The destination above was analysed without opening it.")
    elif kind == "upi":
        vpa = f.get("payee_vpa")
        if not vpa:
            score += 25
            add("no_payee", "No payee ID found in the payment request", "A valid UPI QR code always includes a payee ID (pa=).", 25)
        else:
            u = analyze_upi(vpa)
            score += u["score"]
            findings += [{**x} for x in u["findings"]]
            extra["upi"] = {k: u[k] for k in ("vpa", "valid_format", "handle", "handle_known", "local_prior_mentions")}
        if f.get("action") == "mandate":
            score += 40
            add("upi_mandate", "Recurring-debit (mandate) request", "A mandate lets someone pull money from your account repeatedly. Do not approve it unless you set it up yourself.", 40)
        try:
            amt = float(f["amount"]) if f.get("amount") else None
        except ValueError:
            amt = None
        if amt:
            pts = 15 + (10 if amt >= 10000 else 0)
            score += pts
            add("prefilled_amount", f"Asks you to PAY ₹{amt:,.2f}",
                "This code is a request to SEND money. Scammers say “scan to receive money” - receiving money never needs a QR scan or a UPI PIN.", pts)
        if not f.get("payee_name"):
            score += 10
            add("no_payee_name", "No payee name shown", "Genuine merchant QR codes normally carry a business name you can check on the payment screen.", 10)
        if f.get("note") and any(w in f["note"].lower() for w in URGENT_WORDS):
            score += 15
            add("note_pressure", "Payment note uses pressure words", f"The note says “{f['note'][:80]}”.", 15)
        summary = ("This QR code is a UPI payment request" + (f" to {vpa}" if vpa else "") +
                   ". CyberShield only reviewed its structure: no public reputation database exists for UPI IDs, so confirm the payee before paying.")
    elif kind == "text":
        r = analyze_text(raw)
        score = r["risk_score"]
        findings = [{"key": x["key"], "label": x["label"], "explanation": x["explanation"], "points": 0} for x in r["risk_indicators"]]
        extra["ml_prediction"] = r["ml_prediction"]
        summary = r["explanation"]
    else:
        score = 20
        add("action_qr", f"QR code triggers: {info['label']}", "Scanning could prompt your phone to place a call, send an SMS/e-mail or join a network. Nothing was triggered by CyberShield.", 20)
        if f.get("scheme") == "wifi":
            score = 25
            add("wifi", "Joining unknown Wi-Fi can expose your traffic", "Only join networks you trust.", 5)
        summary = f"This QR code would trigger: {info['label']}. Review the content before acting."

    score = int(round(clamp(score)))
    return {**info, "raw": raw, "risk_score": score, "risk_level": level_from_score(score),
            "findings": findings, "summary": summary, **extra}


def analyze_qr(image_bytes: bytes, active: bool = False) -> dict:
    dec = decode_qr(image_bytes)
    if dec["status"] != "ok":
        return {"status": dec["status"], "detail": dec["detail"]}
    analyses = [analyze_payload(c, active=active and i == 0) for i, c in enumerate(dec["codes"][:3])]
    primary = max(range(len(analyses)), key=lambda i: analyses[i]["risk_score"])
    p = analyses[primary]
    score, level = p["risk_score"], p["risk_level"]
    ent = extract_entities(p["raw"])
    kind = p["kind"]
    actions = {
        "url": ["Do not open this link from the QR code. If you must visit the site, type its official address yourself.",
                "Never enter passwords, card details, UPI PIN or OTP on a page you reached by scanning a QR code."],
        "upi": ["Check the payee name on your UPI app's confirmation screen matches who you intend to pay.",
                "You never need to scan a QR code or enter your UPI PIN to RECEIVE money - if someone says so, it is a scam."],
    }.get(kind, ["Only act on this QR code if you trust where you found it."])
    actions += ["If the QR code is a sticker in a public place, check it has not been pasted over the original.",
                "Report suspected QR scams to your bank and cybercrime.gov.in (helpline 1930)."]
    return {
        "status": "ok",
        "risk_score": score, "risk_level": level, "is_scam": score > 50,
        "scam_type": {"url": "Suspicious QR link", "upi": "Suspicious payment QR"}.get(kind, "QR code content") if score > 50 else "No major red flags found",
        "confidence": score,
        "explanation": p["summary"] + (f" (This image contains {len(dec['codes'])} QR codes; the highest-risk one is shown.)" if len(dec["codes"]) > 1 else ""),
        "detected_tactics": [],
        "risk_indicators": [{"key": f["key"], "label": f["label"], "explanation": f["explanation"]} for f in p["findings"] if f["key"] != "upi_note"],
        "recommended_action": actions,
        "similar_examples": [],
        "input_type": "qr",
        "extracted_text": p["raw"],
        "extracted_entities": ent,
        "qr": {
            "count": len(dec["codes"]), "primary_index": primary,
            "codes": [{"index": i, "raw": a["raw"], "kind": a["kind"], "label": a["label"], "fields": a["fields"],
                       "risk_score": a["risk_score"], "risk_level": a["risk_level"], "summary": a["summary"]} for i, a in enumerate(analyses)],
            "safety_note": "CyberShield only decoded this QR code. It did not open the link, call, join a network or start a payment.",
        },
        **({"url_report": p["url_report"], "threat_intel": p["threat_intel"]} if "url_report" in p else {}),
        **({"upi": p["upi"]} if "upi" in p else {}),
        "limitations": [
            "QR analysis depends on the clarity of the image; a code that cannot be decoded cannot be assessed.",
            "UPI IDs have no public reputation database, so only structure and context were reviewed.",
            "A physical QR sticker may have been tampered with - the digital content can be harmless while the sticker is a replacement.",
        ],
    }
