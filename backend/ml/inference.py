"""
CyberShield AI - Inference Layer
----------------------------------
Loads the trained TF-IDF vectorizer + classifiers and exposes a single
`analyze_text()` function that the FastAPI routes call. Combines:

  - ML prediction (probability + category)      -> "what / how confident"
  - Rule-based tactic & indicator detection      -> "why"

If model artifacts are missing (e.g. first run before training),
falls back to a safe keyword-heuristic so the API still works end to
end for the demo.
"""
import os
import joblib
import re

from .tactics import detect_tactics, detect_risk_indicators, build_explanation, recommended_action
from services.scoring import level_from_score
import json
import logging

log = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ARTIFACT_DIR = os.path.join(BASE_DIR, "artifacts")

_vectorizer = None
_binary_model = None
_category_model = None
_models_loaded = False


def _load_models():
    global _vectorizer, _binary_model, _category_model, _models_loaded
    if _models_loaded:
        return
    try:
        _vectorizer = joblib.load(os.path.join(ARTIFACT_DIR, "vectorizer.joblib"))
        _binary_model = joblib.load(os.path.join(ARTIFACT_DIR, "binary_model.joblib"))
        _category_model = joblib.load(os.path.join(ARTIFACT_DIR, "category_model.joblib"))
    except FileNotFoundError:
        _vectorizer = None
        _binary_model = None
        _category_model = None
    except Exception as exc:  # e.g. scikit-learn version mismatch with the pickled artifacts
        log.warning("Could not load ML artifacts (%s). Re-run `python ml/train_model.py`. Using rule-based fallback.", exc)
        _vectorizer = None
        _binary_model = None
        _category_model = None
    _models_loaded = True


def get_vectorizer():
    """Shared TF-IDF vectorizer (used by the investigation module for wording similarity)."""
    _load_models()
    return _vectorizer


def model_info() -> dict:
    _load_models()
    meta_path = os.path.join(ARTIFACT_DIR, "model_meta.json")
    meta = {}
    if os.path.exists(meta_path):
        try:
            with open(meta_path, encoding="utf-8") as fh:
                meta = json.load(fh)
        except (OSError, ValueError):
            meta = {}
    return {"loaded": _binary_model is not None, **meta}


def _fallback_predict(text: str):
    """Very small heuristic used only if the trained model artifacts
    are not present, so the API never hard-fails during a demo."""
    tactics = detect_tactics(text)
    score = min(0.95, 0.15 + 0.14 * len(tactics))
    category = "banking_kyc" if re.search(r"kyc|bank|account", text.lower()) else (
        "lottery" if re.search(r"won|winner|lottery|prize", text.lower()) else (
            "job" if re.search(r"job|hiring|salary", text.lower()) else (
                "investment" if re.search(r"invest|returns|profit|crypto", text.lower()) else (
                    "tech_support" if re.search(r"virus|microsoft|support|hacked", text.lower()) else "other"
                )
            )
        )
    )
    return score, category


def risk_level(score: float) -> str:
    """score is 0-1 here; the shared scale (incl. 'critical') lives in services.scoring."""
    return level_from_score(score * 100)


CATEGORY_DISPLAY = {
    "banking_kyc": "Banking / KYC Phishing",
    "lottery": "Lottery / Prize Scam",
    "job": "Fake Job Offer Scam",
    "investment": "Investment / Trading Scam",
    "tech_support": "Tech Support Scam",
    "other": "Unclassified Suspicious Content",
}


def analyze_text(text: str) -> dict:
    _load_models()
    text_clean = text.lower().strip()

    tactics = detect_tactics(text)
    tactic_signal = min(1.0, 0.17 * len(tactics))  # rule-based corroborating signal

    ml_available = _vectorizer is not None and _binary_model is not None
    ml_score = None
    ml_category = None
    if ml_available:
        X = _vectorizer.transform([text_clean])
        proba = _binary_model.predict_proba(X)[0]
        # probability of class "1" (scam)
        classes = list(_binary_model.classes_)
        ml_score = float(proba[classes.index(1)]) if 1 in classes else float(max(proba))

        # Blend the ML probability with the transparent tactic signal.
        # This keeps the score grounded in a trained classifier while
        # compensating for the very small demo training set - a
        # production system would rely on the ML score alone once
        # trained on a much larger, real-world labelled dataset.
        score = 0.4 * ml_score + 0.6 * tactic_signal

        category = "other"
        if score > 0.5 and _category_model is not None:
            category = _category_model.predict(X)[0]
        ml_category = category
    else:
        score, category = _fallback_predict(text)

    is_scam = score > 0.5
    indicators = detect_risk_indicators(text)
    category_label = CATEGORY_DISPLAY.get(category, category.replace("_", " ").title())
    explanation = build_explanation(tactics, category, is_scam)
    action = recommended_action(category, is_scam)

    return {
        "risk_score": round(score * 100, 1),
        "risk_level": risk_level(score),
        "is_scam": is_scam,
        "scam_type": category_label if is_scam else "No scam pattern detected",
        "confidence": round(score * 100, 1) if is_scam else round((1 - score) * 100, 1),
        "explanation": explanation,
        "detected_tactics": tactics,
        "risk_indicators": indicators,
        "recommended_action": action,
        # Clearly separated first-layer model output (vs. LLM output / external threat intel)
        "ml_prediction": {
            "model_available": ml_available,
            "ml_probability": round(ml_score * 100, 1) if ml_score is not None else None,
            "ml_category": CATEGORY_DISPLAY.get(ml_category, ml_category) if ml_category else None,
            "rule_signals": len(tactics),
            "method": "TF-IDF + Logistic Regression blended with rule-based tactic signals"
            if ml_available else "Rule-based fallback (trained model not loaded)",
            "kind": "model_prediction",
        },
    }
