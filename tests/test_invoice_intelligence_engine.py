import pytest
from shield.utils.financial_extractors import FinancialExtractor
from shield.engines.invoice_intelligence_engine import InvoiceIntelligenceEngine
from shield.core.models import EmailDocument, Attachment, AuthenticationResults, ParsingStatistics

def test_aba_routing_validation():
    # Valid Federal Reserve Bank of Dallas routing
    assert FinancialExtractor.validate_aba_routing("111000025") == True
    # Invalid mathematically
    assert FinancialExtractor.validate_aba_routing("111000026") == False

def test_iban_validation():
    # Invalid length/format/mod97
    assert FinancialExtractor.validate_iban("GB82WEST123") == False

def test_entity_extraction():
    text = "Please send payment to routing 111000025 account 1234. Or IBAN GB82WEST12345698765432."
    entities = FinancialExtractor.extract_entities(text)
    assert "111000025" in entities

def test_iie_engine():
    engine = InvoiceIntelligenceEngine()
    doc = EmailDocument(
        id="test", timestamp="", headers={"from": "u@b.com"}, sender_domain="b.com", subject="", body_text="",
        urls=[], attachments=[Attachment(filename="invoice.pdf", content_type="application/pdf", size_bytes=10000, sha256_hash="")], 
        auth_results=AuthenticationResults(), statistics=ParsingStatistics(
            time_to_parse_ms=0, num_attachments=1, num_urls=0, has_html_body=False, has_text_body=False
        )
    )
    ev = engine.analyze(doc, is_clean_verdict=False)
    assert ev.raw_metrics["has_financial_data"] == 1.0
    assert ev.raw_metrics["account_change_anomaly"] == 1.0
