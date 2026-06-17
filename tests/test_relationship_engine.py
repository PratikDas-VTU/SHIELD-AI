import pytest
import time
from shield.core.models import EmailDocument, AuthenticationResults, ParsingStatistics
from shield.engines.relationship_engine import RelationshipEngine

def create_doc(sender, recipient, headers=None):
    if headers is None:
        headers = {"from": sender, "to": recipient}
    else:
        headers["from"] = sender
        headers["to"] = recipient
        
    return EmailDocument(
        id="test", timestamp="", headers=headers, sender_domain="", subject="", body_text="",
        urls=[], attachments=[], auth_results=AuthenticationResults(), statistics=ParsingStatistics(
            time_to_parse_ms=0, num_attachments=0, num_urls=0, has_html_body=False, has_text_body=False
        )
    )

def test_relationship_engine_first_seen():
    engine = RelationshipEngine()
    # Unique addresses to avoid state bleeding
    sender = f"user_{time.time()}@a.com"
    recip = f"user_{time.time()}@b.com"
    doc = create_doc(sender, recip)
    
    ev = engine.analyze(doc)
    assert ev.raw_metrics["is_first_seen"] == 1.0
    assert ev.raw_metrics["freq_score"] > 0.0

def test_relationship_engine_reply_chain():
    engine = RelationshipEngine()
    doc = create_doc("c@a.com", "d@b.com", {"in-reply-to": "<some-id>"})
    ev = engine.analyze(doc)
    assert ev.raw_metrics["reply_chain_verified"] == 1.0
