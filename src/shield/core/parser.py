import email
from email.message import EmailMessage
import hashlib
import time
import re
import os
import urllib.parse
import logging
from bs4 import BeautifulSoup
from typing import Tuple, List, Dict
from shield.core.models import EmailDocument, Attachment, UrlInfo, AuthenticationResults, ParsingStatistics

logger = logging.getLogger(__name__)

class EmlParser:
    URL_REGEX = re.compile(r'https?://[^\s<>"\'\.,\)]+')
    MAX_EMAIL_SIZE = 25 * 1024 * 1024 # 25 MB limit
    MAX_MIME_DEPTH = 50

    def __init__(self):
        pass

    def parse(self, raw_bytes: bytes) -> EmailDocument:
        start_time = time.time()
        
        if len(raw_bytes) > self.MAX_EMAIL_SIZE:
            raise ValueError("Email exceeds maximum allowed size (25MB)")
            
        document_id = hashlib.sha256(raw_bytes).hexdigest()
        msg = email.message_from_bytes(raw_bytes)
        
        headers = {str(k).lower(): str(v) for k, v in msg.items()}
        
        subject = str(msg.get("Subject", "")).strip()
        if subject == "None": subject = ""
        
        timestamp = str(msg.get("Date", "")).strip()
        if timestamp == "None": timestamp = ""
        
        return_path = str(msg.get("Return-Path", "")).strip()
        if return_path == "None": return_path = ""
        
        sender = str(msg.get("From", "")).strip()
        sender_domain = self._extract_domain_from_email(sender)
        
        body_text_parts = []
        body_html_parts = []
        attachments = []
        
        # Custom walker to track depth and avoid MIME bombs
        def walk_mime(part, depth=0):
            if depth > self.MAX_MIME_DEPTH:
                logger.warning(f"Max MIME depth exceeded for {document_id}")
                return
                
            content_type = str(part.get_content_type()).lower()
            content_disposition = str(part.get("Content-Disposition", "")).lower()
            
            # Extract attachments
            if "attachment" in content_disposition or part.get_filename():
                raw_filename = part.get_filename() or "unknown_attachment"
                filename = os.path.basename(raw_filename) # Prevent path traversal
                
                payload = part.get_payload(decode=True)
                if payload:
                    sha256_hash = hashlib.sha256(payload).hexdigest()
                    attachments.append(Attachment(
                        filename=filename,
                        content_type=content_type,
                        size_bytes=len(payload),
                        sha256_hash=sha256_hash
                    ))
                return # Don't parse attachment text as email body
                
            # Extract body text/html
            if content_type == "text/plain":
                payload = part.get_payload(decode=True)
                if payload:
                    charset = str(part.get_content_charset() or 'utf-8')
                    try:
                        body_text_parts.append(payload.decode(charset, errors='replace'))
                    except LookupError:
                        body_text_parts.append(payload.decode('utf-8', errors='replace'))
            
            elif content_type == "text/html":
                payload = part.get_payload(decode=True)
                if payload:
                    charset = str(part.get_content_charset() or 'utf-8')
                    try:
                        body_html_parts.append(payload.decode(charset, errors='replace'))
                    except LookupError:
                        body_html_parts.append(payload.decode('utf-8', errors='replace'))
            
            # Recurse
            if part.is_multipart():
                for subpart in part.get_payload():
                    walk_mime(subpart, depth + 1)

        walk_mime(msg)
        
        body_text = "\n".join(body_text_parts).strip()
        body_html = "\n".join(body_html_parts).strip()

        urls = self._extract_urls(body_text, body_html)
        
        # Handle multiple Authentication-Results headers
        auth_headers = msg.get_all("Authentication-Results", [])
        raw_auth = "\n".join([str(h) for h in auth_headers]) if auth_headers else None
        auth_results = AuthenticationResults(raw_header=raw_auth)
        
        end_time = time.time()
        time_to_parse_ms = (end_time - start_time) * 1000
        
        stats = ParsingStatistics(
            time_to_parse_ms=time_to_parse_ms,
            num_attachments=len(attachments),
            num_urls=len(urls),
            has_html_body=bool(body_html),
            has_text_body=bool(body_text)
        )
        
        return EmailDocument(
            id=document_id,
            timestamp=timestamp,
            headers=headers,
            sender_domain=sender_domain,
            return_path=return_path if return_path else None,
            subject=subject,
            body_text=body_text,
            body_html=body_html if body_html else None,
            urls=urls,
            attachments=attachments,
            auth_results=auth_results,
            statistics=stats
        )

    def _extract_domain_from_email(self, email_str: str) -> str:
        if not email_str:
            return "unknown"
        match = re.search(r'@([\w.-]+)', str(email_str))
        if match:
            return match.group(1).lower()
        return "unknown"

    def _extract_urls(self, text: str, html: str) -> List[UrlInfo]:
        extracted = set()
        
        for match in self.URL_REGEX.finditer(text):
            extracted.add(match.group(0))
            
        if html:
            try:
                # Use lxml for speed and robustness
                soup = BeautifulSoup(html, 'lxml')
                for a_tag in soup.find_all('a', href=True):
                    href = a_tag['href'].strip()
                    if href.startswith('http://') or href.startswith('https://'):
                        extracted.add(href)
            except Exception as e:
                logger.warning(f"BeautifulSoup parsing failed: {e}")
                    
        urls = []
        for url in extracted:
            try:
                parsed = urllib.parse.urlparse(url)
                domain = parsed.netloc.lower()
                domain = domain.split(':')[0] # Strip port
                if domain:
                    urls.append(UrlInfo(url=url, domain=domain))
            except Exception as e:
                logger.warning(f"URL parsing failed for {url}: {e}")
                
        return urls
