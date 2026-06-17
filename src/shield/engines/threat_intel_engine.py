import hashlib
import json
from typing import Optional
from shield.core.models import EmailDocument, Evidence
from shield.threatintel.redis_client import RedisClient
from shield.threatintel.feeds.abuseipdb import AbuseIPDB

class ThreatIntelEngine:
    def __init__(self, abuseipdb_api_key: Optional[str] = None):
        self.redis = RedisClient()
        self.abuseipdb = AbuseIPDB(abuseipdb_api_key)

    def analyze_fast(self, doc: EmailDocument) -> Evidence:
        """Stage 1: Redis lookups for URLs"""
        score = 0.0
        rationale = []
        
        if not self.redis.client:
            return Evidence(engine="ThreatIntelEngine", score=0.0, confidence=0.0, rationale=["Redis disconnected"])
            
        for url_info in doc.urls:
            url_hash = hashlib.sha256(url_info.url.encode('utf-8')).hexdigest()
            key = f"ti:url:{url_hash}"
            val = self.redis.get(key)
            if val:
                try:
                    data = json.loads(val)
                    score = 1.0
                    rationale.append(f"URL matched in Threat Intel ({data.get('source')})")
                    break # One hit is enough to max out TI score
                except Exception:
                    pass
                    
        return Evidence(
            engine="ThreatIntelEngine",
            score=score,
            confidence=1.0 if score > 0 else 0.0,
            rationale=rationale
        )

    def analyze_gated(self, doc: EmailDocument) -> Optional[Evidence]:
        """Stage 2: On-Demand AbuseIPDB check (Only called if gated condition is met)"""
        # Extract sender IP from headers (typically from Received headers)
        sender_ip = doc.headers.get("x-originating-ip", "").strip("[]")
        
        if not sender_ip:
            return None
            
        cache_key = f"ti:ip:{sender_ip}"
        
        # Check cache first
        if self.redis.client:
            val = self.redis.get(cache_key)
            if val:
                try:
                    data = json.loads(val)
                    abuse_score = data.get("score", 0)
                    return Evidence(
                        engine="ThreatIntelEngine(IP)",
                        score=abuse_score / 100.0,
                        confidence=1.0,
                        rationale=[f"Sender IP cached AbuseIPDB score: {abuse_score}"]
                    )
                except Exception:
                    pass
        
        # Cache miss, call API
        abuse_score = self.abuseipdb.check_ip(sender_ip)
        if abuse_score is not None:
            if self.redis.client:
                # Cache for 7 days
                self.redis.set(cache_key, json.dumps({"source": "abuseipdb", "score": abuse_score}), ex=7 * 24 * 3600)
                
            return Evidence(
                engine="ThreatIntelEngine(IP)",
                score=abuse_score / 100.0,
                confidence=1.0,
                rationale=[f"Sender IP live AbuseIPDB score: {abuse_score}"]
            )
            
        return None
