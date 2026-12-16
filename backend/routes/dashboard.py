from fastapi import APIRouter, HTTPException
from database import db

router = APIRouter(prefix="/api", tags=["dashboard"])


@router.get("/history")
def get_history(limit: int = 50):
    return db.get_history(limit)


@router.get("/history/{analysis_id}")
def get_history_item(analysis_id: int):
    item = db.get_analysis_by_id(analysis_id)
    if not item:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return item


@router.get("/dashboard/stats")
def dashboard_stats():
    stats = db.get_dashboard_stats()
    stats["training_progress"] = db.get_training_progress_pct()  # real value (0 until quiz results are recorded)
    return stats


@router.post("/report/{analysis_id}")
def submit_report(analysis_id: int):
    item = db.get_analysis_by_id(analysis_id)
    if not item:
        raise HTTPException(status_code=404, detail="Analysis not found")
    db.submit_report(analysis_id)
    return {"status": "reported", "analysis_id": analysis_id}


# ---------------- Sample / demo data for pages not yet wired to live models ----------------

@router.get("/trends")
def scam_trends():
    """DEMO data (kept only for backward compatibility; the app now uses /api/intel/summary)."""
    return {
        "is_sample_data": True,
        "trending_categories": [
            {"category": "Banking / KYC Phishing", "change_pct": 34, "trend": "up"},
            {"category": "Investment Scams", "change_pct": 21, "trend": "up"},
            {"category": "Fake Job Offers", "change_pct": -8, "trend": "down"},
            {"category": "Lottery Scams", "change_pct": 5, "trend": "up"},
        ],
        "common_tactics": ["Urgency", "Authority impersonation", "Payment pressure"],
        "distribution": {"SMS": 42, "WhatsApp": 33, "Email": 15, "Call": 10},
        "regional_activity": [
            {"state": "Maharashtra", "reports": 210},
            {"state": "Delhi", "reports": 180},
            {"state": "Karnataka", "reports": 165},
            {"state": "Tamil Nadu", "reports": 140},
            {"state": "Punjab", "reports": 95},
            {"state": "Uttar Pradesh", "reports": 230},
        ],
    }


@router.get("/heatmap")
def scam_heatmap():
    return {
        "is_sample_data": True,
        "data": [
            {"state": "Maharashtra", "kyc": 80, "banking": 60, "investment": 40, "job": 20, "lottery": 10},
            {"state": "Delhi", "kyc": 70, "banking": 55, "investment": 35, "job": 25, "lottery": 15},
            {"state": "Karnataka", "kyc": 65, "banking": 50, "investment": 45, "job": 18, "lottery": 12},
            {"state": "Tamil Nadu", "kyc": 55, "banking": 40, "investment": 30, "job": 22, "lottery": 8},
            {"state": "Punjab", "kyc": 40, "banking": 30, "investment": 20, "job": 15, "lottery": 6},
            {"state": "Uttar Pradesh", "kyc": 90, "banking": 70, "investment": 30, "job": 28, "lottery": 20},
        ],
    }


@router.get("/risk-over-time")
def risk_over_time(period: str = "7D"):
    """REAL data: average risk of this installation's own analyses (local, not global)."""
    return {"is_sample_data": False, "source": "local", "period": period, "data": db.get_risk_series(period)}


@router.get("/insight")
def safety_insight():
    stats = db.get_dashboard_stats()
    if stats["total_analyses"] == 0:
        text = "You haven't analyzed anything yet. Try checking a suspicious message or link to build your safety profile."
    elif stats["phishing_exposure"] in ("Medium", "High"):
        text = "You have encountered several phishing-related messages recently. Be especially careful with unexpected banking and KYC requests."
    else:
        text = "Your recent activity looks low-risk. Keep verifying unexpected messages through official channels."
    return {"insight": text}


@router.get("/training/questions")
def training_questions():
    return {
        "progress_pct": 70,
        "categories": ["Phishing", "Banking scams", "Job scams", "Investment scams", "KYC scams", "Social engineering"],
        "questions": [
            {
                "id": "q1",
                "category": "Banking scams",
                "prompt": "Your account will be blocked in 10 minutes. Click here to verify.",
                "options": [
                    {"id": "a", "text": "Click immediately"},
                    {"id": "b", "text": "Share OTP"},
                    {"id": "c", "text": "Verify through the official bank app"},
                    {"id": "d", "text": "Reply to sender"},
                ],
                "correct_option_id": "c",
                "explanation": "Banks never ask you to verify your account through a link sent by SMS. Always use the official app or website.",
            },
            {
                "id": "q2",
                "category": "Job scams",
                "prompt": "A recruiter offers you a job but asks for a 'registration fee' before your first day.",
                "options": [
                    {"id": "a", "text": "Pay the fee to secure the job"},
                    {"id": "b", "text": "Decline and verify the company independently"},
                    {"id": "c", "text": "Ask a friend to pay for you"},
                    {"id": "d", "text": "Share your bank details for 'verification'"},
                ],
                "correct_option_id": "b",
                "explanation": "Legitimate employers do not charge candidates fees to be hired.",
            },
            {
                "id": "q3",
                "category": "Investment scams",
                "prompt": "An online contact guarantees 300% returns in a month if you invest now.",
                "options": [
                    {"id": "a", "text": "Invest a small amount to test it"},
                    {"id": "b", "text": "Invest everything before the offer ends"},
                    {"id": "c", "text": "Walk away \u2014 guaranteed high returns are a red flag"},
                    {"id": "d", "text": "Share the offer with your bank"},
                ],
                "correct_option_id": "c",
                "explanation": "All legitimate investments carry risk. Guaranteed high returns are a hallmark of investment fraud.",
            },
        ],
    }


@router.get("/education/lessons")
def education_lessons():
    return {
        "lessons": [
            {
                "title": "Banking / KYC Phishing",
                "what_happened": "You receive a message claiming your bank account or KYC will be suspended unless you act immediately.",
                "why_it_works": "It combines fear (losing access to your money) with urgency (a short deadline), which short-circuits careful thinking.",
                "how_to_identify": "Banks do not ask you to 'verify' your account via a link in an SMS or WhatsApp message, and rarely give countdown deadlines.",
                "what_to_do": "Do not click the link. Open your bank's official app or call the number on your card instead.",
            },
            {
                "title": "Lottery / Prize Scams",
                "what_happened": "A message says you've won a prize but must pay a small fee or share bank details to claim it.",
                "why_it_works": "It appeals to excitement and greed, making the 'small fee' feel worth the risk.",
                "how_to_identify": "You cannot win a lottery or contest you never entered, and real prizes never require an upfront payment.",
                "what_to_do": "Ignore and delete the message. Never share bank or card details to 'receive' money.",
            },
        ]
    }
