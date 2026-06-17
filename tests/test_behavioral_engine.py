import pytest
from shield.core.models import EmailDocument, AuthenticationResults, ParsingStatistics
from shield.engines.behavioral_engine import BehavioralEngine

def test_behavioral_engine_ema():
    engine = BehavioralEngine()
    doc = EmailDocument(
        id="test", timestamp="", headers={"from": "u@ema.com"}, sender_domain="ema.com", subject="", body_text="",
        urls=[], attachments=[], auth_results=AuthenticationResults(), statistics=ParsingStatistics(
            time_to_parse_ms=0, num_attachments=0, num_urls=0, has_html_body=False, has_text_body=False
        )
    )
    ev = engine.analyze(doc)
    assert "volume_anomaly" in ev.raw_metrics

def test_behavioral_engine_missing_mailer():
    engine = BehavioralEngine()
    doc = EmailDocument(
        id="test", timestamp="", headers={"from": "u@b.com"}, sender_domain="b.com", subject="", body_text="",
        urls=[], attachments=[], auth_results=AuthenticationResults(), statistics=ParsingStatistics(
            time_to_parse_ms=0, num_attachments=0, num_urls=0, has_html_body=False, has_text_body=False
        )
    )
    ev = engine.analyze(doc)
    assert ev.raw_metrics["geo_device_anomaly"] == 0.0
