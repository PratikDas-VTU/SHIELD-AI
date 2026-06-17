from pydantic import BaseModel, Field
from typing import List, Dict, Optional

class Attachment(BaseModel):
    filename: str
    content_type: str
    size_bytes: int
    sha256_hash: str

class UrlInfo(BaseModel):
    url: str
    domain: str

class AuthenticationResults(BaseModel):
    raw_header: Optional[str] = None
    spf: str = "none"
    dkim: str = "none"
    dmarc: str = "none"

class ParsingStatistics(BaseModel):
    time_to_parse_ms: float
    num_attachments: int
    num_urls: int
    has_html_body: bool
    has_text_body: bool

class EmailDocument(BaseModel):
    id: str = Field(description="Unique UUID or file hash")
    timestamp: str
    headers: Dict[str, str]
    sender_domain: str
    return_path: Optional[str]
    subject: str
    body_text: str
    body_html: Optional[str]
    urls: List[UrlInfo]
    attachments: List[Attachment]
    auth_results: AuthenticationResults
    statistics: ParsingStatistics

class Evidence(BaseModel):
    engine: str
    score: float
    confidence: float
    rationale: List[str]
    raw_metrics: Dict[str, float] = Field(default_factory=dict)
    sensor_available: bool = True

class Verdict(BaseModel):
    score: float
    classification: str
    reason: str
    confidence: float = 1.0
    consistency: float = 1.0

class AnalysisResult(BaseModel):
    file: str
    document_id: str
    evidence: List[Evidence]
    verdict: Verdict
    feature_vector: List[float] = Field(default_factory=lambda: [0.0] * 30)
    # B.3 shadow-mode dual-path fields
    fallback_verdict: Optional[Verdict] = None
    xgboost_verdict: Optional[Verdict] = None
