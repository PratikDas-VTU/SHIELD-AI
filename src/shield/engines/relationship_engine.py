import time
import hashlib
import json
import logging
import math
from shield.core.models import EmailDocument, Evidence
from shield.threatintel.redis_client import RedisClient

logger = logging.getLogger(__name__)

class RelationshipEngine:
    def __init__(self):
        self.redis = RedisClient()

    def _hash_edge(self, sender: str, recipient: str) -> str:
        # Strict Directional Hashing
        edge_string = f"{sender}->{recipient}"
        return hashlib.sha256(edge_string.encode('utf-8')).hexdigest()

    def analyze(self, doc: EmailDocument) -> Evidence:
        sender = doc.headers.get("from", "").lower().strip()
        recipient = doc.headers.get("to", "").lower().strip()
        
        # If headers are missing, default neutral
        if not sender or not recipient:
            return Evidence(engine="RelationshipEngine", score=0.0, confidence=0.0, rationale=["Missing sender/recipient"])
            
        edge_id = self._hash_edge(sender, recipient)
        key = f"rie:edge:{edge_id}"
        
        now = int(time.time())
        is_first_seen = 1.0
        days_since_last_seen = 0.0
        count = 1
        
        reply_chain_verified = 0.0
        # Check if In-Reply-To is present
        if "in-reply-to" in doc.headers:
            reply_chain_verified = 1.0
            
        if True:
            raw_data = self.redis.get(key)
            if raw_data:
                try:
                    data = json.loads(raw_data)
                    is_first_seen = 0.0
                    last_seen = data.get("last_seen", now)
                    count = data.get("count", 0) + 1
                    
                    diff_seconds = max(0, now - last_seen)
                    days_since_last_seen = min(90.0, diff_seconds / 86400.0)
                    
                    new_data = {
                        "count": count,
                        "first_seen": data.get("first_seen", now),
                        "last_seen": now
                    }
                    # 90 day TTL
                    self.redis.set(key, json.dumps(new_data), ex=7776000)
                except Exception:
                    pass
            else:
                new_data = {
                    "count": 1,
                    "first_seen": now,
                    "last_seen": now
                }
                self.redis.set(key, json.dumps(new_data), ex=7776000)
                
        freq_score = min(1.0, math.log10(count + 1) / 3.0)
        
        # Trust Score calculation (Derived feature, may be removed later if XGBoost learns it)
        trust_score = min(1.0, (freq_score * 0.7) + (0.3 if is_first_seen == 0.0 else 0.0))
        
        rationale = f"Trust: {trust_score:.2f}, FirstSeen: {is_first_seen}, LastSeenDays: {days_since_last_seen:.1f}, Freq: {freq_score:.2f}"
        
        metrics = {
            "trust_score": trust_score,
            "is_first_seen": is_first_seen,
            "reply_chain_verified": reply_chain_verified,
            "days_since_last_seen": days_since_last_seen,
            "freq_score": freq_score
        }
        
        return Evidence(
            engine="RelationshipEngine",
            score=trust_score,
            confidence=1.0,
            rationale=[rationale],
            raw_metrics=metrics
        )
