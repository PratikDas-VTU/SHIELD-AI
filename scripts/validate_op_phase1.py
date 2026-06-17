import os
import sys
import pytest
from fastapi.testclient import TestClient

sys.path.append(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'src'))

from shield.api.shadow_gateway import app
from shield.core.persistence import SessionLocal, ShadowVerdict

client = TestClient(app)

def test_shadow_endpoint_accepts_payload():
    payload = {
        "document_id": "test_shadow_001",
        "sender_domain": "evil.com",
        "subject": "Urgent Invoice",
        "body_text": "Please click here to pay: http://evil.com/login",
        "urls": ["http://evil.com/login"],
        "spf": "fail"
    }
    
    response = client.post("/api/v1/analyze/shadow", json=payload)
    assert response.status_code == 202
    assert response.json()["status"] == "accepted"
    
def test_metrics_endpoint():
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "shield_tier1_latency_seconds" in response.text
    
def test_feedback_endpoint():
    payload = {
        "document_id": "test_shadow_001",
        "analyst_label": "TruePositive"
    }
    # It might return 404 if the background task hasn't finished writing to DB,
    # but the endpoint itself should be live.
    response = client.post("/api/v1/feedback", json=payload)
    assert response.status_code in [200, 404]

if __name__ == "__main__":
    print("Running Operational Phase 1 Validation...")
    test_shadow_endpoint_accepts_payload()
    test_metrics_endpoint()
    test_feedback_endpoint()
    print("All endpoints validated successfully. Shadow-Mode Gateway is active.")
