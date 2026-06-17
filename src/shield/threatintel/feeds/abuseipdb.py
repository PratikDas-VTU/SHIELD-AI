import requests
import logging
from typing import Optional

logger = logging.getLogger(__name__)

class AbuseIPDB:
    URL = "https://api.abuseipdb.com/api/v2/check"
    
    def __init__(self, api_key: str):
        self.api_key = api_key

    def check_ip(self, ip_address: str) -> Optional[int]:
        """Returns the abuseConfidenceScore (0-100) or None if failed"""
        if not self.api_key:
            logger.warning("AbuseIPDB API key not configured")
            return None
            
        headers = {
            'Accept': 'application/json',
            'Key': self.api_key
        }
        params = {
            'ipAddress': ip_address,
            'maxAgeInDays': 90
        }
        
        try:
            response = requests.get(self.URL, headers=headers, params=params, timeout=10)
            response.raise_for_status()
            data = response.json()
            return data.get('data', {}).get('abuseConfidenceScore')
        except Exception as e:
            logger.error(f"AbuseIPDB lookup failed for {ip_address}: {e}")
            return None
