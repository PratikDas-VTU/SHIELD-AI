import time
import json
import logging
import ipaddress
from shield.core.models import EmailDocument, Evidence
from shield.threatintel.redis_client import RedisClient
from shield.utils.geoip import GeoIPLookup

logger = logging.getLogger(__name__)

# Pre-compiled regex for IPv4 and IPv6 inside Received headers.
import re
_IP4_PATTERN = re.compile(
    r'(?:^|\s|\[)((?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)'
    r'\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?))(?:\]|\s|:|$)'
)

_PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # APIPA / link-local
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]

class BehavioralEngine:
    def __init__(self):
        self.redis = RedisClient()
        self.geo = GeoIPLookup()

    @staticmethod
    def _is_public_ip(ip_str: str) -> bool:
        """Returns True if ip_str is a routable public IPv4/IPv6 address."""
        try:
            addr = ipaddress.ip_address(ip_str)
            for net in _PRIVATE_NETS:
                if addr in net:
                    return False
            return not addr.is_loopback and not addr.is_link_local and not addr.is_unspecified
        except ValueError:
            return False

    def _extract_originating_ip(self, doc: EmailDocument) -> str:
        """
        Extracts the first routable public IP from email routing headers.

        Strategy (in order of precedence):
        1. X-Originating-IP header  (set by many webmail providers)
        2. Received headers          (parse all, pick outermost public IP)

        Returns an empty string when no public IP can be determined so that
        downstream GeoIP gracefully falls back to 'UNKNOWN' without crashing.
        """
        # 1. X-Originating-IP (clean, explicit)
        xoip = doc.headers.get("x-originating-ip", "").strip().strip("[]")
        if xoip and self._is_public_ip(xoip):
            return xoip

        # 2. Scan all Received header lines for public IPs.
        # The Python email library stores only the *last* value for duplicate
        # keys in a plain dict.  The EmlParser concatenates multiple
        # Authentication-Results headers but does the same for Received.
        # We search whatever is available.
        received_combined = doc.headers.get("received", "")
        for candidate in _IP4_PATTERN.findall(received_combined):
            if self._is_public_ip(candidate):
                return candidate

        return ""

    def _calculate_ema(self, current_value: float, previous_ema: float, alpha: float = 0.1) -> float:
        if previous_ema == 0.0:
            return current_value
        return (current_value * alpha) + (previous_ema * (1 - alpha))

    def analyze(self, doc: EmailDocument) -> Evidence:
        sender_domain = doc.sender_domain
        sender_email = doc.headers.get("from", "").lower().strip()
        
        if not sender_domain or not sender_email:
            return Evidence(engine="BehavioralEngine", score=0.0, confidence=0.0, rationale=["No sender information"])

        key = f"bie:sender:{sender_email}"
        now = int(time.time())
        current_hour = (now // 3600) % 24
        current_day = now // 86400
        
        x_mailer = doc.headers.get("x-mailer", "Unknown")
        # B.1.1: Extract real originating IP from Received headers.
        # Replaces the previous hardcoded 10.0.0.1 stub that permanently
        # disabled geographic and ASN anomaly detection.
        originating_ip = self._extract_originating_ip(doc)
        geo_data = self.geo.lookup(originating_ip)
        country = geo_data["country_iso"]
        asn = geo_data["asn"]
        
        time_anomaly = 0.0
        volume_anomaly = 0.0
        attachment_anomaly = 0.0
        geo_device_anomaly = 0.0
        baseline_confidence = 0.0
        
        if True:
            raw_data = self.redis.get(key)
            if raw_data:
                try:
                    data = json.loads(raw_data)
                    email_count = data.get("count", 0) + 1
                    data["count"] = email_count
                    baseline_confidence = min(1.0, email_count / 50.0)
                    
                    # 1. Volume EMA
                    last_day = data.get("last_day", current_day)
                    daily_volume = data.get("daily_volume", 0)
                    ema_volume = data.get("ema_volume", 0.0)
                    
                    if current_day > last_day:
                        # Commit previous day to EMA
                        ema_volume = self._calculate_ema(daily_volume, ema_volume)
                        data["ema_volume"] = ema_volume
                        data["daily_volume"] = 1
                        data["last_day"] = current_day
                    else:
                        data["daily_volume"] = daily_volume + 1
                        
                    # Trigger volume anomaly if current day exceeds 3x EMA
                    if ema_volume > 5 and data["daily_volume"] > (ema_volume * 3):
                        volume_anomaly = min(1.0, data["daily_volume"] / (ema_volume * 5))
                    
                    # 2. Time Histogram
                    hours = data.get("hours", {})
                    total_hours = sum(hours.values())
                    hour_prob = hours.get(str(current_hour), 0) / (total_hours if total_hours > 0 else 1)
                    if hour_prob < 0.05 and email_count > 20:
                        time_anomaly = 0.8
                    hours[str(current_hour)] = hours.get(str(current_hour), 0) + 1
                    data["hours"] = hours
                    
                    # 3. Geo Reputation & Devices
                    known_devices = set(data.get("devices", []))
                    known_countries = set(data.get("countries", []))
                    known_asns = set(data.get("asns", []))
                    
                    geo_device_score = 0.0
                    if x_mailer != "Unknown" and x_mailer not in known_devices and email_count > 10:
                        geo_device_score += 0.4
                    if country != "UNKNOWN" and country not in known_countries and email_count > 10:
                        geo_device_score += 0.8
                    if asn != "UNKNOWN" and asn not in known_asns and email_count > 10:
                        geo_device_score += 0.5
                        
                    geo_device_anomaly = min(1.0, geo_device_score)
                    
                    if x_mailer != "Unknown": known_devices.add(x_mailer)
                    if country != "UNKNOWN": known_countries.add(country)
                    if asn != "UNKNOWN": known_asns.add(asn)
                    
                    data["devices"] = list(known_devices)
                    data["countries"] = list(known_countries)
                    data["asns"] = list(known_asns)
                    
                    # 4. Attachment Payloads
                    known_mimes = set(data.get("mime_types", []))
                    current_mimes = [att.content_type for att in doc.attachments]
                    for mime in current_mimes:
                        if mime not in known_mimes and email_count > 10:
                            attachment_anomaly = 1.0
                        known_mimes.add(mime)
                    data["mime_types"] = list(known_mimes)
                    
                    self.redis.set(key, json.dumps(data), ex=7776000) # 90 Days
                except Exception as e:
                    logger.error(f"Redis parsing error: {e}")
            else:
                # Cold start initialization
                data = {
                    "count": 1,
                    "last_day": current_day,
                    "daily_volume": 1,
                    "ema_volume": 0.0,
                    "hours": {str(current_hour): 1},
                    "devices": [x_mailer] if x_mailer != "Unknown" else [],
                    "countries": [country] if country != "UNKNOWN" else [],
                    "asns": [asn] if asn != "UNKNOWN" else [],
                    "mime_types": [att.content_type for att in doc.attachments]
                }
                self.redis.set(key, json.dumps(data), ex=7776000)
                
        metrics = {
            "time_anomaly": time_anomaly,
            "volume_anomaly": volume_anomaly,
            "attachment_anomaly": attachment_anomaly,
            "geo_device_anomaly": geo_device_anomaly,
            "baseline_confidence": baseline_confidence
        }
        
        score = max(time_anomaly, volume_anomaly, attachment_anomaly, geo_device_anomaly)
        
        return Evidence(
            engine="BehavioralEngine",
            score=score,
            confidence=baseline_confidence,
            rationale=["Behavioral check complete"],
            raw_metrics=metrics
        )
