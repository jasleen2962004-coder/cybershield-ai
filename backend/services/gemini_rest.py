"""
Shared Gemini REST helper for the NEW modules (incident personalisation, chatbot).
Same pattern as services/gemini_service.py (which is not modified): key only from
the environment and sent in the x-goog-api-key header, honest status values,
secrets redacted from every error string. Callers own validation of the output.
"""
import logging

import requests

import config
from services import ratelimit
from services.safe_http import redact

log = logging.getLogger("cybershield.gemini")


def configured() -> bool:
    return bool(config.get("GEMINI_API_KEY"))


def generate(system: str, contents: list, *, rate_name: str, rate_per_min: int, json_mode: bool = False,
             max_tokens: int = 1500, temperature: float = 0.3) -> dict:
    """Returns {"status": ok|not_configured|rate_limited|error, "text": str, "message": str}."""
    key = config.get("GEMINI_API_KEY")
    if not key:
        return {"status": "not_configured", "text": "", "message": "GEMINI_API_KEY is not set on the server."}
    if not ratelimit.allow(rate_name, rate_per_min):
        return {"status": "rate_limited", "text": "", "message": "AI request limit reached for this minute. Try again shortly."}
    model = config.get("GEMINI_MODEL", "gemini-2.5-flash")
    gen = {"temperature": temperature, "maxOutputTokens": max_tokens}
    if json_mode:
        gen["responseMimeType"] = "application/json"
    body = {"system_instruction": {"parts": [{"text": system}]}, "contents": contents, "generationConfig": gen}
    try:
        r = requests.post(f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                          json=body, headers={"x-goog-api-key": key, "Content-Type": "application/json"}, timeout=(5, 90))
    except requests.RequestException as exc:
        log.warning("Gemini request failed: %s", redact(exc))
        return {"status": "error", "text": "", "message": "Could not reach the Gemini API."}
    if r.status_code == 429:
        return {"status": "rate_limited", "text": "", "message": "Gemini quota exceeded (HTTP 429). Try again later."}
    if r.status_code in (400, 401, 403):
        return {"status": "error", "text": "", "message": "Gemini rejected the request - check GEMINI_API_KEY and GEMINI_MODEL."}
    if r.status_code != 200:
        return {"status": "error", "text": "", "message": f"Gemini returned HTTP {r.status_code}."}
    try:
        parts = r.json()["candidates"][0]["content"]["parts"]
        text = "".join(p.get("text", "") for p in parts).strip()
    except (KeyError, IndexError, ValueError, TypeError):
        return {"status": "error", "text": "", "message": "The AI response could not be used (empty or blocked)."}
    if not text:
        return {"status": "error", "text": "", "message": "The AI returned an empty response."}
    return {"status": "ok", "text": text, "message": ""}
