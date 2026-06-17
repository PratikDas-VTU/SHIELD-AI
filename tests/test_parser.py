import pytest
import os
import hashlib
from email.message import EmailMessage
from shield.core.parser import EmlParser

def test_extract_domain_from_email():
    parser = EmlParser()
    assert parser._extract_domain_from_email("Test User <user@example.com>") == "example.com"
    assert parser._extract_domain_from_email("user@example.com") == "example.com"
    assert parser._extract_domain_from_email("invalid_email") == "unknown"

def test_extract_urls():
    parser = EmlParser()
    text = "Check out https://example.com/login. and http://test.com:8080/path"
    html = '<html><a href="https://phish.com:443">Click</a></html>'
    
    urls = parser._extract_urls(text, html)
    assert len(urls) == 3
    domains = {u.domain for u in urls}
    assert "example.com" in domains
    assert "test.com" in domains
    assert "phish.com" in domains
    
    raw_urls = {u.url for u in urls}
    assert "https://example.com/login." not in raw_urls
    assert "https://example.com/login" in raw_urls

def test_path_traversal_filename():
    parser = EmlParser()
    msg = EmailMessage()
    msg.add_attachment(b"test", maintype="application", subtype="octet-stream", filename="../../../malware.exe")
    
    doc = parser.parse(msg.as_bytes())
    assert len(doc.attachments) == 1
    assert doc.attachments[0].filename == "malware.exe"

def test_missing_subject_and_date():
    parser = EmlParser()
    msg = EmailMessage()
    msg["From"] = "test@example.com"
    # No Subject, No Date
    
    doc = parser.parse(msg.as_bytes())
    assert doc.subject == ""
    assert doc.timestamp == ""

def test_large_attachment():
    parser = EmlParser()
    msg = EmailMessage()
    # Create fake payload that exceeds MAX_EMAIL_SIZE (25MB)
    large_payload = b" " * (26 * 1024 * 1024)
    with pytest.raises(ValueError, match="exceeds maximum allowed size"):
        parser.parse(large_payload)

def test_mime_bomb():
    parser = EmlParser()
    msg = EmailMessage()
    msg.set_content("Base")
    
    current = msg
    for _ in range(55):
        new_msg = EmailMessage()
        new_msg.set_content("Nested")
        current.make_mixed()
        current.attach(new_msg)
        current = new_msg
        
    doc = parser.parse(msg.as_bytes())
    # Should not crash, should truncate depth
    assert doc is not None
