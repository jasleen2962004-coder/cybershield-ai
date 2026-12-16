from pydantic import BaseModel, Field
from typing import List, Optional


class MessageRequest(BaseModel):
    text: str = Field(..., min_length=3, max_length=8000, description="Suspicious message text to analyze")
    use_ai: bool = True


class UrlRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    # Opt-in: let CyberShield read redirect headers / TLS certificate from the site itself.
    # (Shorteners are always traced because their destination is otherwise invisible.)
    active: bool = False


class PaymentRequest(BaseModel):
    upi_id: Optional[str] = Field(None, max_length=200)
    payment_link: Optional[str] = Field(None, max_length=2048)
    note: Optional[str] = Field(None, max_length=1000)


class Tactic(BaseModel):
    key: str
    label: str
    detected: bool
    explanation: str


class RiskIndicator(BaseModel):
    key: str
    label: str
    explanation: str


class AnalysisResponse(BaseModel):
    id: Optional[int] = None
    input_type: str
    risk_score: float
    risk_level: str
    is_scam: bool
    scam_type: str
    confidence: float
    explanation: str
    detected_tactics: List[Tactic]
    risk_indicators: List[RiskIndicator]
    recommended_action: List[str]
    similar_examples: List[dict] = []
    extracted_text: Optional[str] = None
    extracted_entities: Optional[dict] = None
