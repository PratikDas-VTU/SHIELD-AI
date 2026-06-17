import json
import os
import re
from shield.core.models import EmailDocument, Evidence
try:
    from thefuzz import fuzz
except ImportError:
    fuzz = None

class BrandEngine:
    def __init__(self, bkb_path: str = "brands.json"):
        self.bkb = {}
        if os.path.exists(bkb_path):
            try:
                with open(bkb_path, 'r') as f:
                    self.bkb = json.load(f)
            except Exception:
                pass
        else:
            # Fallback BKB
            self.bkb = {
                "paypal": {
                    "primary_domains": ["paypal.com"],
                    "approved_subdomains": ["*"],
                    "approved_sending_domains": ["paypal-communication.com", "e.paypal.com"],
                    "confidence_level": 90
                },
                "microsoft": {
                    "primary_domains": ["microsoft.com"],
                    "approved_subdomains": ["*"],
                    "approved_sending_domains": ["email.microsoft.com", "microsoftsupport.com"],
                    "confidence_level": 90
                }
            }

    def analyze(self, doc: EmailDocument) -> Evidence:
        if not fuzz:
            return Evidence(engine="BrandEngine", score=0.0, confidence=0.0, rationale=["thefuzz not installed"])

        # Extract Display Name from "From: Display Name <email>"
        sender_header = doc.headers.get("from", "")
        display_name = ""
        match = re.match(r'^(.*?)\s*<', sender_header)
        if match:
            display_name = match.group(1).strip('"\' ')
        
        if not display_name:
            return Evidence(engine="BrandEngine", score=0.0, confidence=0.0, rationale=[])
            
        display_name_lower = display_name.lower()
        
        matched_brand = None
        for brand_name, rules in self.bkb.items():
            # Partial ratio is good for "PayPal Support" -> matches "paypal"
            score = fuzz.partial_ratio(brand_name, display_name_lower)
            if score >= rules.get("confidence_level", 90):
                matched_brand = brand_name
                break
                
        if not matched_brand:
            return Evidence(engine="BrandEngine", score=0.0, confidence=0.0, rationale=[])
            
        # We have a brand match in the Display Name. Verify the sending domain.
        rules = self.bkb[matched_brand]
        sender_domain = doc.sender_domain
        
        is_approved = False
        if sender_domain in rules.get("primary_domains", []):
            is_approved = True
        elif sender_domain in rules.get("approved_sending_domains", []):
            is_approved = True
        elif "*" in rules.get("approved_subdomains", []):
            for primary in rules.get("primary_domains", []):
                if sender_domain.endswith("." + primary):
                    is_approved = True
                    break
                    
        if not is_approved:
            return Evidence(
                engine="BrandEngine", 
                score=1.0, 
                confidence=0.95, 
                rationale=[f"Display name claims '{matched_brand}' but sender domain '{sender_domain}' is not approved"]
            )
            
        return Evidence(
            engine="BrandEngine", 
            score=0.0, 
            confidence=1.0, 
            rationale=[f"Brand '{matched_brand}' is aligned with sender domain"]
        )
