"""
Suspicious sentence highlighting.

Deterministic rule hits (ml/tactics.py patterns) and verified LLM sentences are
merged into character ranges over the ORIGINAL message so the UI can highlight
them in place. Each highlight records where its reason came from.
"""
import re

from ml.tactics import TACTIC_PATTERNS
from services.entities import URL_RE, UPI_RE, PHONE_RE

SENTENCE_RE = re.compile(r".+?(?:[.!?]+(?=\s|$)|\n|$)", re.S)


def _sentences(text: str):
    for m in SENTENCE_RE.finditer(text):
        seg = m.group(0)
        stripped = seg.strip()
        if not stripped:
            continue
        start = m.start() + (len(seg) - len(seg.lstrip()))
        yield start, start + len(stripped), stripped


def build_highlights(text: str, ai_sentences=None) -> list:
    spans = []
    for start, end, sent in _sentences(text):
        reasons = []
        for key, cfg in TACTIC_PATTERNS.items():
            if any(re.search(p, sent, re.IGNORECASE) for p in cfg["patterns"]):
                reasons.append({"source": "rules", "tactic": cfg["label"], "text": cfg["explanation"]})
        if URL_RE.search(sent) and not any(r["tactic"] == "Suspicious link" for r in reasons):
            reasons.append({"source": "rules", "tactic": "Link", "text": "Contains a link - check where it really leads before opening."})
        if UPI_RE.search(sent) or PHONE_RE.search(sent):
            reasons.append({"source": "rules", "tactic": "Contact / payment detail",
                            "text": "Contains a phone number or payment ID that you are being asked to use."})
        if reasons:
            spans.append({"start": start, "end": end, "text": sent, "reasons": reasons})

    low = text.lower()
    for s in ai_sentences or []:
        needle = re.sub(r"\s+", " ", s["text"]).strip().lower()
        idx = low.find(needle)
        if idx < 0:  # whitespace differences: fall back to a tolerant regex
            pat = r"\s+".join(re.escape(w) for w in needle.split(" "))
            m = re.search(pat, low)
            idx, length = (m.start(), m.end() - m.start()) if m else (-1, 0)
        else:
            length = len(needle)
        if idx < 0:
            continue
        reason = {"source": "ai", "tactic": "AI observation", "text": s["reason"]}
        host = next((sp for sp in spans if sp["start"] <= idx < sp["end"]), None)
        if host:
            host["reasons"].append(reason)
        else:
            spans.append({"start": idx, "end": idx + length, "text": text[idx:idx + length], "reasons": [reason]})
    spans.sort(key=lambda s: s["start"])
    for sp in spans:
        sp["sources"] = sorted({r["source"] for r in sp["reasons"]})
    return spans
