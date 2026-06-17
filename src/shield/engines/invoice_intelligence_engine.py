import logging
import json
import os
from shield.core.models import EmailDocument, Evidence
from shield.threatintel.redis_client import RedisClient
from shield.utils.financial_extractors import FinancialExtractor

try:
    import fitz
except ImportError:
    fitz = None
try:
    import docx
except ImportError:
    docx = None
try:
    import openpyxl
except ImportError:
    openpyxl = None
try:
    import pytesseract
except ImportError:
    pytesseract = None
from PIL import Image
import io

logger = logging.getLogger(__name__)

class InvoiceIntelligenceEngine:
    def __init__(self):
        self.redis = RedisClient()

    def _extract_pdf(self, filepath: str) -> tuple[str, bool]:
        """ Returns (text, requires_ocr) using PyMuPDF. """
        if not fitz or not os.path.exists(filepath): return "", False
        text = ""
        requires_ocr = False
        try:
            doc = fitz.open(filepath)
            if len(doc) > 0:
                p1_text = doc[0].get_text()
                text += p1_text
                # If page 1 yields less than 50 chars, assume image-PDF
                if len(p1_text.strip()) < 50:
                    requires_ocr = True
            
            # Adaptive scanning: only read pages with financial keywords to prevent DoS
            keywords = ["iban", "routing", "swift", "wire", "account", "payable"]
            for i in range(1, len(doc)):
                page_text = doc[i].get_text()
                if any(k in page_text.lower() for k in keywords):
                    text += " " + page_text
        except Exception as e:
            logger.error(f"PyMuPDF extraction failed: {e}")
        return text, requires_ocr

    def _run_ocr(self, filepath: str) -> str:
        """ Returns OCR text using Tesseract with strict timeout protections. """
        if not pytesseract or not fitz or not os.path.exists(filepath): return ""
        ocr_text = ""
        try:
            doc = fitz.open(filepath)
            if len(doc) > 0:
                # Render page 1 to pixmap
                pix = doc[0].get_pixmap()
                img = Image.open(io.BytesIO(pix.tobytes("png")))
                # Execute OCR with a strict 3-second timeout protection
                ocr_text = pytesseract.image_to_string(img, timeout=3)
        except Exception as e:
            logger.error(f"Tesseract OCR failed: {e}")
        return ocr_text

    def _extract_docx(self, filepath: str) -> str:
        if not docx or not os.path.exists(filepath): return ""
        try:
            doc = docx.Document(filepath)
            return "\n".join([p.text for p in doc.paragraphs])
        except Exception:
            return ""
            
    def _extract_xlsx(self, filepath: str) -> str:
        if not openpyxl or not os.path.exists(filepath): return ""
        try:
            wb = openpyxl.load_workbook(filepath, data_only=True)
            text = []
            for sheet in wb.worksheets:
                for row in sheet.iter_rows(values_only=True):
                    for cell in row:
                        if cell: text.append(str(cell))
            return " ".join(text)
        except Exception:
            return ""

    def analyze(self, doc: EmailDocument, is_clean_verdict: bool = False) -> Evidence:
        sender_domain = doc.sender_domain
        if not sender_domain:
            return Evidence(engine="InvoiceIntelligenceEngine", score=0.0, confidence=0.0, rationale=["No domain"])
            
        key = f"iie:vendor:{sender_domain}"
        
        has_financial_data = 0.0
        account_change_anomaly = 0.0
        # B.0.3 INTENTIONALLY DISABLED: Beneficiary_Mismatch_Anomaly requires
        # payee-name extraction + a Redis vendor-name baseline that are not yet
        # implemented.  The feature is defined in the schema (index 24) but is
        # permanently 0.0 in v1.0.  Enable as part of the v1.1 invoice hardening sprint.
        beneficiary_mismatch_anomaly = 0.0
        ocr_fallback_required = 0.0
        vendor_financial_confidence = 0.0
        extracted_accounts = []
        
        for att in doc.attachments:
            ext = att.filename.lower()
            text = ""
            requires_ocr = False
            file_path = getattr(att, 'file_path', att.filename)
            
            if ext.endswith(".pdf"):
                has_financial_data = 1.0
                text, requires_ocr = self._extract_pdf(file_path)
                if requires_ocr:
                    ocr_fallback_required = 1.0
                    text += " " + self._run_ocr(file_path)
            elif ext.endswith(".docx"):
                has_financial_data = 1.0
                text = self._extract_docx(file_path)
            elif ext.endswith(".xlsx"):
                has_financial_data = 1.0
                text = self._extract_xlsx(file_path)
                
            if text:
                entities = FinancialExtractor.extract_entities(text)
                extracted_accounts.extend(entities)

        if has_financial_data > 0.0 and self.redis.client:
            raw_data = self.redis.get(key)
            trusted_accounts = set()
            trusted_invoice_count = 0
            
            if raw_data:
                try:
                    data = json.loads(raw_data)
                    trusted_accounts = set(data.get("trusted_accounts", []))
                    trusted_invoice_count = data.get("trusted_invoice_count", 0)
                    vendor_financial_confidence = min(1.0, trusted_invoice_count / 10.0)
                except Exception:
                    pass
            
            for acc in extracted_accounts:
                if acc not in trusted_accounts:
                    account_change_anomaly = 1.0
                    
            if is_clean_verdict and extracted_accounts:
                for acc in extracted_accounts:
                    trusted_accounts.add(acc)
                new_data = {
                    "trusted_accounts": list(trusted_accounts),
                    "trusted_invoice_count": trusted_invoice_count + 1
                }
                self.redis.set(key, json.dumps(new_data), ex=31536000)
                
        metrics = {
            "has_financial_data": has_financial_data,
            "account_change_anomaly": account_change_anomaly,
            "beneficiary_mismatch_anomaly": beneficiary_mismatch_anomaly,
            "ocr_fallback_required": ocr_fallback_required,
            "vendor_financial_confidence": vendor_financial_confidence
        }
        
        return Evidence(
            engine="InvoiceIntelligenceEngine",
            score=account_change_anomaly,
            confidence=vendor_financial_confidence,
            rationale=["Invoice extraction complete"],
            raw_metrics=metrics
        )
