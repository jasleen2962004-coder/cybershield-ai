"""
Screenshot Intelligence - OCR + Entity Extraction
----------------------------------------------------
Pipeline: Screenshot -> OCR -> Text Extraction -> URL/Phone/UPI
extraction -> (handed off to the tactic + ML pipeline by the caller).

Uses pytesseract if the Tesseract binary is installed on the host
system; otherwise degrades gracefully so the rest of the demo still
works (the frontend clearly shows when OCR could not run).
"""
import re
import io

try:
    import pytesseract
    from PIL import Image
    OCR_AVAILABLE = True
except ImportError:
    OCR_AVAILABLE = False


URL_PATTERN = re.compile(r"(?:https?://|www\.)[^\s]+", re.IGNORECASE)
PHONE_PATTERN = re.compile(r"\b(?:\+?91[\-\s]?)?[6-9]\d{9}\b")
UPI_PATTERN = re.compile(r"\b[\w.\-]{2,256}@[a-zA-Z]{2,64}\b")


def extract_text_from_image(image_bytes: bytes) -> dict:
    if not OCR_AVAILABLE:
        return {
            "ocr_available": False,
            "text": "",
            "note": "OCR engine (Tesseract) is not installed on this server. Install tesseract-ocr and pytesseract to enable screenshot text extraction.",
        }
    try:
        image = Image.open(io.BytesIO(image_bytes))
        text = pytesseract.image_to_string(image)
        return {"ocr_available": True, "text": text.strip(), "note": None}
    except Exception as exc:  # pragma: no cover - defensive
        return {"ocr_available": False, "text": "", "note": f"Could not process image: {exc}"}


def extract_entities(text: str) -> dict:
    urls = URL_PATTERN.findall(text)
    phones = PHONE_PATTERN.findall(text)
    # UPI IDs look like an email but usually end in a known handle;
    # filter out obvious email providers to reduce false positives.
    email_like = UPI_PATTERN.findall(text)
    common_email_domains = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com"}
    upi_ids = [e for e in email_like if e.split("@")[-1].lower() not in common_email_domains]

    return {
        "urls": list(dict.fromkeys(urls)),
        "phone_numbers": list(dict.fromkeys(phones)),
        "upi_ids": list(dict.fromkeys(upi_ids)),
    }
