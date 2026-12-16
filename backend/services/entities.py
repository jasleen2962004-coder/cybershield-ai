"""
Entity extraction (phone numbers, URLs, e-mails, UPI IDs, payment info).
Pure regex/text processing - deterministic and explainable. Used by message
analysis, OCR, QR analysis and the investigation system.
"""
import re

SHORT_DOMAINS = r"(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|cutt\.ly|rb\.gy|shorturl\.at|ow\.ly|t\.ly|buff\.ly|rebrand\.ly|tiny\.cc)"
URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\]\)]+|\b" + SHORT_DOMAINS + r"/[^\s<>\"'\]\)]+",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"(?<![\w.%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")
# UPI IDs look like name@handle where the handle has NO dot (an e-mail's domain always does)
UPI_RE = re.compile(r"(?<![\w.%+-])[A-Za-z0-9._\-]{2,64}@[A-Za-z][A-Za-z0-9]{1,31}\b(?!\.[A-Za-z])")
PHONE_RE = re.compile(r"(?<![\d])(?:(?:\+|00)?91[\-\s]?)?[6-9]\d{4}[\-\s]?\d{5}(?![\d])|(?<![\d\w])\+\d{1,3}[\-\s]?\d{6,12}(?![\d])")
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
ACCOUNT_RE = re.compile(r"(?:a/c|acct?\.?|account)(?:\s*(?:no|number|num|#))?\.?\s*[:\-]?\s*(\d{9,18})\b", re.IGNORECASE)
AMOUNT_RE = re.compile(r"(?:₹|rs\.?|inr)\s?\d[\d,]*(?:\.\d+)?", re.IGNORECASE)


def _dedupe(items):
    return list(dict.fromkeys(i for i in items if i))


def clean_url(u: str) -> str:
    return u.rstrip(".,;:!?)\"'")


def normalize_phone(raw: str) -> str:
    digits = re.sub(r"\D", "", raw)
    if raw.strip().startswith("+") and not digits.startswith("91"):
        return "+" + digits
    if digits.startswith("00"):
        digits = digits[2:]
    if len(digits) == 10:
        return "+91" + digits
    if len(digits) == 12 and digits.startswith("91"):
        return "+" + digits
    return "+" + digits


def extract_entities(text: str) -> dict:
    text = text or ""
    urls = _dedupe(clean_url(u) for u in URL_RE.findall(text))
    emails = _dedupe(e.lower() for e in EMAIL_RE.findall(text))
    # UPI-looking matches that sit inside an e-mail address or URL are not UPI IDs
    blocked = [m.span() for m in EMAIL_RE.finditer(text)] + [m.span() for m in URL_RE.finditer(text)]
    upi_ids = _dedupe(
        m.group(0).lower() for m in UPI_RE.finditer(text)
        if not any(a <= m.start() and m.end() <= b for a, b in blocked)
    )
    phones = _dedupe(normalize_phone(p) for p in PHONE_RE.findall(text))
    return {
        "urls": urls,
        "phone_numbers": phones,
        "emails": emails,
        "upi_ids": upi_ids,
        "bank_accounts": _dedupe(ACCOUNT_RE.findall(text)),
        "ifsc_codes": _dedupe(IFSC_RE.findall(text)),
        "amounts": _dedupe(a.strip() for a in AMOUNT_RE.findall(text)),
    }


def flatten(entities: dict) -> list:
    """[(type, value)] with the singular type names used by the investigation graph."""
    mapping = {
        "urls": "url", "phone_numbers": "phone", "emails": "email", "upi_ids": "upi",
        "bank_accounts": "bank_account", "ifsc_codes": "ifsc",
    }
    out = []
    for key, etype in mapping.items():
        for v in entities.get(key, []):
            out.append((etype, v))
    return out
