import pytest
import json
import os
from shield.core.models import EmailDocument, AuthenticationResults, ParsingStatistics
from shield.engines.brand_engine import BrandEngine

def create_doc(sender_domain, sender_header):
    auth_results = AuthenticationResults()
    stats = ParsingStatistics(time_to_parse_ms=0, num_attachments=0, num_urls=0, has_html_body=False, has_text_body=False)
    return EmailDocument(
        id="test", timestamp="", headers={"from": sender_header}, sender_domain=sender_domain, 
        subject="", body_text="", urls=[], attachments=[], auth_results=auth_results, statistics=stats
    )

def test_brand_engine_mismatch():
    engine = BrandEngine()
    doc = create_doc("scam.net", '"PayPal Support" <admin@scam.net>')
    evidence = engine.analyze(doc)
    
    assert evidence.score == 1.0
    assert "not approved" in evidence.rationale[0]

def test_brand_engine_aligned():
    engine = BrandEngine()
    doc = create_doc("paypal.com", '"PayPal Support" <support@paypal.com>')
    evidence = engine.analyze(doc)
    
    assert evidence.score == 0.0

def test_brand_engine_subdomain():
    engine = BrandEngine()
    doc = create_doc("security.paypal.com", '"PayPal" <admin@security.paypal.com>')
    evidence = engine.analyze(doc)
    
    assert evidence.score == 0.0
