import re
from shield.core.models import EmailDocument, Evidence

class AuthEngine:
    def __init__(self):
        pass
        
    def analyze(self, doc: EmailDocument) -> Evidence:
        raw_header = doc.auth_results.raw_header
        
        spf = "none"
        dkim = "none"
        dmarc = "none"
        
        if raw_header:
            raw_header_lower = raw_header.lower()
            
            # Using tolerant regex with whitespace
            spf_match = re.search(r'spf\s*=\s*(pass|fail|softfail|neutral|none)', raw_header_lower)
            if spf_match:
                spf = spf_match.group(1)
                
            dkim_match = re.search(r'dkim\s*=\s*(pass|fail|neutral|none)', raw_header_lower)
            if dkim_match:
                dkim = dkim_match.group(1)
                
            dmarc_match = re.search(r'dmarc\s*=\s*(pass|fail|bestguesspass|none)', raw_header_lower)
            if dmarc_match:
                dmarc = dmarc_match.group(1)

        doc.auth_results.spf = spf
        doc.auth_results.dkim = dkim
        doc.auth_results.dmarc = dmarc
        
        score = 0.0
        rationale = []
        
        if spf in ['fail', 'softfail']:
            score += 0.5
            rationale.append(f"SPF failed ({spf})")
        elif spf == 'pass':
            rationale.append("SPF passed")
            
        if dkim == 'fail':
            score += 0.5
            rationale.append("DKIM failed")
        elif dkim == 'pass':
            rationale.append("DKIM passed")
            
        if dmarc == 'fail':
            score += 0.5
            rationale.append("DMARC failed")
        elif dmarc in ['pass', 'bestguesspass']:
            rationale.append(f"DMARC passed ({dmarc})")
            
        if score == 0.0 and spf == 'none' and dkim == 'none' and dmarc == 'none':
            score = 0.2
            rationale.append("No authentication records found")
            
        return Evidence(
            engine="AuthEngine",
            score=min(1.0, score),
            confidence=1.0 if raw_header else 0.5,
            rationale=rationale
        )
