
"""
Shared Gemini REST helper for the NEW modules (incident personalisation, chatbot).
Retries temporary server errors and supports a fallback model.
"""
import logging
import time

import requests

import config
from services import ratelimit
from services.safe_http import redact

log = logging.getLogger("cybershield.gemini")


def configured() -> bool:
    return bool(config.get("GEMINI_API_KEY"))


def generate(system: str, contents: list, *, rate_name: str, rate_per_min: int, json_mode: bool = False,
             max_tokens: int = 1500, temperature: float = 0.3) -> dict:
    key = config.get("GEMINI_API_KEY")
    if not key:
        return {"status": "not_configured", "text": "", "message": "GEMINI_API_KEY is not set on the server."}

    if not ratelimit.allow(rate_name, rate_per_min):
        return {"status": "rate_limited", "text": "", "message": "AI request limit reached for this minute. Try again shortly."}

    model = config.get("GEMINI_MODEL", "gemini-2.5-flash")
    fallback = config.get("GEMINI_FALLBACK_MODEL", "gemini-3.5-flash-lite")

    gen = {"temperature": temperature, "maxOutputTokens": max_tokens}
    if json_mode:
        gen["responseMimeType"] = "application/json"

    body = {
        "system_instruction": {"parts": [{"text": system}]},
        "contents": contents,
        "generationConfig": gen
    }

    r = None
    models = [(model, 2)]
    if fallback != model:
        models.append((fallback, 1))

    for current_model, attempts in models:
        for attempt in range(attempts):
            try:
                r = requests.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{current_model}:generateContent",
                    json=body,
                    headers={"x-goog-api-key": key, "Content-Type": "application/json"},
                    timeout=(5, 90)
                )
            except requests.RequestException as exc:
                log.warning("Gemini request failed: %s", redact(exc))
                return {"status": "error", "text": "", "message": f"Could not reach the Gemini API ({type(exc).__name__})."}

            if r.status_code not in (500, 503):
                break

            if attempt < attempts - 1:
                time.sleep(1.5)

        if r.status_code not in (500, 503):
            break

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

