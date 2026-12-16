"""
Payment Safety Check
----------------------
Checks a UPI ID / payment link for structural red flags. Importantly,
this NEVER claims an identifier is fraudulent purely because it is
absent from a database - absence of evidence is not evidence of fraud.

There is no public reputation database for UPI IDs, so the checks here are:
format validation, known-handle check, payee-name heuristics, payment-context
pressure language, and whether the same ID appeared in THIS installation's
earlier analyses (local data only).
"""
import re

from services.scoring import level_from_score

SUSPICIOUS_LINK_PATTERNS = [r"bit\.ly", r"tinyurl", r"\.xyz", r"\.top", r"\.click"]

# Common NPCI-registered PSP handles (NOT exhaustive - an unknown handle is a prompt to verify, not proof of fraud)
KNOWN_HANDLES = {
    "okhdfcbank", "okicici", "oksbi", "okaxis", "ybl", "ibl", "axl", "paytm", "apl", "upi", "sbi", "hdfcbank", "icici",
    "axisbank", "pnb", "boi", "cnrb", "barodampay", "unionbank", "uboi", "idfcbank", "idfcfirst", "kotak", "fbl", "rbl", "yesbank",
    "yesbankltd", "aubank", "indus", "freecharge", "postbank", "ippb", "airtel", "jio", "fam", "mbk", "waicici", "waaxis",
    "wahdfcbank", "wasbi", "ptyes", "ptaxis", "pthdfc", "ptsbi", "abfspay", "ikwik", "okbizaxis", "cmsidfc", "kbl", "dbs",
    "citi", "hsbc", "sc", "scb", "federal", "csbpay", "dlb", "jkb", "tmb", "sib", "ezetap", "tapicici", "slc", "jupiteraxis",
}
SCAMMY_NAME_WORDS = ["refund", "kyc", "prize", "lottery", "reward", "cashback", "support", "helpdesk", "care", "official",
                     "customer", "claim", "winner", "govt", "rbi", "taxrefund", "insurance", "lucky", "verify"]
URGENT_WORDS = ["immediately", "urgent", "advance", "before", "today only", "processing fee", "registration fee", "refund"]
VPA_RE = re.compile(r"^[A-Za-z0-9._\-]{2,64}@[A-Za-z][A-Za-z0-9]{1,31}$")


def _f(key, label, explanation, points=0):
    return {"key": key, "label": label, "explanation": explanation, "points": points}


def analyze_upi(vpa: str, exclude_id=None) -> dict:
    vpa = (vpa or "").strip()
    findings, score = [], 0
    valid = bool(VPA_RE.match(vpa))
    handle = vpa.split("@")[-1].lower() if "@" in vpa else ""
    if not valid:
        findings.append(_f("malformed_upi", "Unusual UPI ID format",
                           "This does not look like a standard UPI ID (name@bank). Double-check it was copied correctly.", 15))
        score += 15
    else:
        name = vpa.split("@")[0].lower()
        if handle not in KNOWN_HANDLES:
            findings.append(_f("unknown_handle", f"Unrecognised bank handle “@{handle}”",
                               "The handle after @ is not in our list of common UPI providers. The list is not exhaustive, so verify with your payment app before paying.", 10))
            score += 10
        hit = [w for w in SCAMMY_NAME_WORDS if w in name]
        if hit:
            findings.append(_f("official_sounding_name", "Payee ID uses official-sounding words",
                               f"The ID contains “{hit[0]}”. Scammers choose IDs like this to look like refunds, support desks or officials. Real organisations do not collect refunds or prizes via personal UPI IDs.", 20))
            score += 20
        if len(re.findall(r"\d", name)) >= 8 and not re.fullmatch(r"\d{10}", name):
            findings.append(_f("many_digits", "ID contains a long run of digits", "Auto-generated or throwaway IDs often have many digits.", 5))
            score += 5
        findings.append(_f("upi_note", "UPI ID format looks valid",
                           "The format is standard. This does not confirm the recipient is trustworthy - verify who you are paying, independent of this check."))
    prior = 0
    try:
        from database import db
        prior = db.count_prior_mentions(vpa, exclude_id) if valid else 0
    except Exception:
        prior = 0
    if prior:
        findings.append(_f("seen_before_locally", f"Seen in {prior} of your earlier analyses",
                           "This ID appeared in other items you checked on this installation. Repetition across suspicious items is worth noting, but it is not proof of fraud.", 10))
        score += 10
    return {"vpa": vpa, "valid_format": valid, "handle": handle, "handle_known": handle in KNOWN_HANDLES,
            "findings": findings, "score": min(100, score), "local_prior_mentions": prior}


def check_payment(upi_id: str = None, payment_link: str = None, note: str = None) -> dict:
    findings = []
    score = 0

    if upi_id:
        u = analyze_upi(upi_id)
        findings.extend({k: f[k] for k in ("key", "label", "explanation")} for f in u["findings"])
        score += u["score"]

    if payment_link:
        if any(re.search(p, payment_link, re.IGNORECASE) for p in SUSPICIOUS_LINK_PATTERNS):
            findings.append({
                "key": "suspicious_payment_link",
                "label": "Shortened or unusual payment link",
                "explanation": "The payment link uses a shortener or an uncommon domain, which can hide the real destination.",
            })
            score += 35
        if not payment_link.lower().startswith("https://"):
            findings.append({
                "key": "no_https_payment",
                "label": "Payment link is not secure (no HTTPS)",
                "explanation": "A legitimate payment page should always use a secure HTTPS connection.",
            })
            score += 25

    if note and any(w in note.lower() for w in URGENT_WORDS):
        findings.append({
            "key": "payment_pressure_context",
            "label": "Urgency around the payment",
            "explanation": "The context around this payment uses urgency, a common pressure tactic in payment scams.",
        })
        score += 20

    score = min(100, score)
    return {
        "risk_score": score,
        "risk_level": level_from_score(score),
        "findings": findings,
        "disclaimer": "We cannot confirm whether a specific person or account is fraudulent, and no public reputation database exists for UPI IDs. "
                      "This check only looks for structural warning signs - always verify the recipient independently before paying.",
    }
