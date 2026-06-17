import pytest
from shield.core.models import EmailDocument, AuthenticationResults, ParsingStatistics
from shield.engines.auth_engine import AuthEngine

def create_mock_doc(raw_header):
    auth_results = AuthenticationResults(raw_header=raw_header)
    stats = ParsingStatistics(time_to_parse_ms=0, num_attachments=0, num_urls=0, has_html_body=False, has_text_body=False)
    return EmailDocument(
        id="test", timestamp="", headers={}, sender_domain="", subject="", body_text="",
        urls=[], attachments=[], auth_results=auth_results, statistics=stats
    )

def test_auth_engine_pass():
    engine = AuthEngine()
    doc = create_mock_doc("spf=pass smtp.mailfrom=example.com; dkim=pass; dmarc=pass")
    engine.analyze(doc)
    assert doc.auth_results.spf == "pass"

def test_auth_engine_fail():
    engine = AuthEngine()
    doc = create_mock_doc("spf=fail smtp.mailfrom=attacker.com; dkim=fail; dmarc=fail")
    engine.analyze(doc)
    assert doc.auth_results.spf == "fail"

def test_auth_engine_whitespace_and_multiple():
    engine = AuthEngine()
    # E.g. Multiple headers joined by newlines
    header = "Authentication-Results: server1; spf = fail\nAuthentication-Results: server2; dkim  =  pass"
    doc = create_mock_doc(header)
    engine.analyze(doc)
    
    assert doc.auth_results.spf == "fail"
    assert doc.auth_results.dkim == "pass"

def test_auth_engine_bestguesspass():
    engine = AuthEngine()
    doc = create_mock_doc("dmarc=bestguesspass")
    engine.analyze(doc)
    assert doc.auth_results.dmarc == "bestguesspass"
