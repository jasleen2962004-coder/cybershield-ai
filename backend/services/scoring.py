"""
Unified risk scoring used by EVERY feature (message, URL, QR, payment,
investigation, reports) so a "High" means the same thing everywhere.

    0-30  Low      31-60  Medium      61-85  High      86-100  Critical
"""

LEVELS = ("low", "medium", "high", "critical")


def level_from_score(score: float) -> str:
    if score <= 30:
        return "low"
    if score <= 60:
        return "medium"
    if score <= 85:
        return "high"
    return "critical"


def clamp(score: float) -> float:
    return max(0.0, min(100.0, float(score)))


def max_level(*levels: str) -> str:
    return max(levels, key=lambda l: LEVELS.index(l) if l in LEVELS else 0)
