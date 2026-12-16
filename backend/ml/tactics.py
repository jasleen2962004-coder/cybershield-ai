"""
Scam Tactic Detection Engine
-----------------------------
A transparent, keyword/pattern based layer that sits alongside the ML
classifier. The ML model decides *whether/what type* something is;
this module explains *why* in plain language by detecting known
persuasion / manipulation tactics. This keeps the explanation
deterministic and easy to defend in a viva ("why did it flag this?").
"""
import re

TACTIC_PATTERNS = {
    "urgency": {
        "label": "Urgency",
        "patterns": [r"\bimmediately\b", r"\btoday\b", r"\burgent\b", r"\bwithin \d+ (minutes|hours|days)\b",
                     r"\bexpires? (today|soon|now)\b", r"\bact now\b", r"\blimited time\b", r"\bhurry\b",
                     r"\blast chance\b", r"\bfinal notice\b"],
        "explanation": "Uses words that pressure you to act fast, such as \u201cimmediately\u201d or \u201ctoday\u201d, before you have time to think it through.",
    },
    "fear": {
        "label": "Fear",
        "patterns": [r"\bblocked\b", r"\bsuspend(ed)?\b", r"\bdeactivat", r"\bpenalt(y|ies)\b",
                     r"\bfreeze\b", r"\blegal action\b", r"\barrest\b", r"\bfine\b", r"\bhacked\b", r"\bvirus\b"],
        "explanation": "Threatens a negative consequence (like your account being blocked) to make you anxious and react without checking first.",
    },
    "authority_impersonation": {
        "label": "Authority impersonation",
        "patterns": [r"\brbi\b", r"\bincome tax\b", r"\bmicrosoft\b", r"\bgovernment\b", r"\bpolice\b",
                     r"\bbank\b", r"\bsbi\b", r"\bpaytm\b", r"\bamazon\b", r"\baadhaar\b", r"\bpan card\b",
                     r"\bcustomer care\b", r"\bofficial\b support"],
        "explanation": "Pretends to be from a trusted organisation (a bank, government body, or well-known company) to seem more credible.",
    },
    "reward_greed": {
        "label": "Reward / greed",
        "patterns": [r"\bwon\b", r"\bwinner\b", r"\blottery\b", r"\bprize\b", r"\bguaranteed (profit|return)",
                     r"\bfree (iphone|gift|cash)\b", r"\bdouble your money\b", r"\bhigh returns?\b",
                     r"\b\d{2,3}% returns?\b", r"\bcashback\b"],
        "explanation": "Offers an unusually large reward or return for little effort, which is a classic lure to lower your guard.",
    },
    "payment_pressure": {
        "label": "Payment pressure",
        "patterns": [r"\bpay (a )?(small|token|processing)?\s*(fee|deposit|amount)\b", r"\bregistration fee\b",
                     r"\bsecurity deposit\b", r"\bupi id\b", r"\bsend.{0,15}(money|payment|bank details)\b",
                     r"\bshare your (bank|upi|card) details\b"],
        "explanation": "Asks you to pay money upfront or share payment/bank details before providing anything of real value.",
    },
    "suspicious_link": {
        "label": "Suspicious link",
        "patterns": [r"https?://\S+", r"\bbit\.ly\b", r"\btinyurl\b", r"\bclick (this|here|the link)\b",
                     r"\bverify (your|now)\b.*link", r"\bclick here\b"],
        "explanation": "Asks you to click a link to \u201cverify\u201d or \u201cclaim\u201d something, a common way to lead you to a fake website.",
    },
    "social_pressure": {
        "label": "Social pressure",
        "patterns": [r"\blimited seats\b", r"\bexclusive\b", r"\bonly \d+ (left|spots|slots)\b",
                     r"\bdon\'t miss\b", r"\beveryone is\b", r"\bjoin (our|the) (group|telegram)\b"],
        "explanation": "Suggests scarcity or exclusivity (\u201climited seats\u201d, \u201cjoin now\u201d) to push you into a quick decision.",
    },
}

RISK_INDICATOR_CHECKS = [
    ("suspicious_url", r"https?://\S+|bit\.ly|tinyurl", "Suspicious URL", "The message contains a link that does not clearly belong to an official, verifiable domain."),
    ("bank_impersonation", r"\bbank\b|\bsbi\b|\bkyc\b|\baadhaar\b|\bpan card\b", "Bank/ID impersonation", "References banking or government identity terms in a way commonly used in impersonation scams."),
    ("urgency_language", r"\bimmediately\b|\burgent\b|\btoday\b|\bwithin \d+ (minutes|hours)\b", "Urgency / account-threat language", "Uses time pressure or the threat of account suspension."),
    ("personal_info_request", r"\bupi id\b|\bbank details\b|\bcard details\b|\botp\b|\bpassword\b", "Request for personal/financial information", "Asks for personal, banking, or one-time-password information."),
    ("payment_request", r"\bpay\b.{0,20}(fee|deposit|amount)\b|\bregistration fee\b|\bsecurity deposit\b", "Upfront payment request", "Asks you to pay money before receiving any real service, job, or prize."),
]


def clean(text: str) -> str:
    return text.lower()


def detect_tactics(text: str):
    text_l = clean(text)
    detected = []
    for key, cfg in TACTIC_PATTERNS.items():
        for pattern in cfg["patterns"]:
            if re.search(pattern, text_l):
                detected.append({
                    "key": key,
                    "label": cfg["label"],
                    "detected": True,
                    "explanation": cfg["explanation"],
                })
                break
    return detected


def detect_risk_indicators(text: str):
    text_l = clean(text)
    indicators = []
    for key, pattern, label, explanation in RISK_INDICATOR_CHECKS:
        if re.search(pattern, text_l):
            indicators.append({"key": key, "label": label, "explanation": explanation})
    return indicators


def build_explanation(tactics, category_label: str, is_scam: bool) -> str:
    """Compose a plain-language explanation from detected tactics."""
    if not is_scam:
        return "This message does not show the common pressure tactics or impersonation patterns typically seen in scam messages. It appears to be routine communication, but always stay alert to unexpected requests for money or personal information."

    if not tactics:
        return f"This message shares wording patterns commonly seen in {category_label.replace('_', ' ')} scams, although no single obvious pressure tactic was detected. Treat it with caution."

    labels = [t["label"].lower() for t in tactics]
    joined = ", ".join(labels[:-1]) + (" and " + labels[-1] if len(labels) > 1 else labels[0])
    lead = tactics[0]["explanation"]
    return f"This message shows signs of {joined}. {lead}"


def recommended_action(category: str, is_scam: bool):
    if not is_scam:
        return [
            "No urgent action needed, but stay cautious with unexpected requests.",
            "Never share OTPs or passwords, even with people or numbers you recognise.",
            "When in doubt, verify directly through the official app or website.",
        ]
    base = [
        "Do not click any link in this message.",
        "Do not share your OTP, password, PIN, or card/UPI details.",
        "Verify directly through the official app or website, not through this message.",
    ]
    category_specific = {
        "banking_kyc": "Contact your bank using the number printed on your card or their official app, never a number from the message.",
        "lottery": "Remember: legitimate prizes never ask you to pay a fee to receive money you've \"won\".",
        "job": "Legitimate employers do not ask candidates to pay a registration or security fee.",
        "investment": "Be skeptical of any investment that guarantees fixed, high returns \u2014 all real investments carry risk.",
        "tech_support": "Do not call the number in the message or grant remote access to your device.",
    }
    tip = category_specific.get(category)
    if tip:
        base.append(tip)
    base.append("Report the message through your telecom operator, bank's fraud helpline, or cybercrime.gov.in.")
    return base
