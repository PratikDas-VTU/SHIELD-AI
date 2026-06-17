import requests
import logging
import hashlib
from typing import Dict

logger = logging.getLogger(__name__)

class OpenPhishFeed:
    URL = "https://openphish.com/feed.txt"

    @classmethod
    def fetch(cls) -> Dict[str, str]:
        """Fetches the OpenPhish community feed and returns a dict of {sha256_url: url}"""
        results = {}
        try:
            logger.info(f"Fetching OpenPhish feed from {cls.URL}")
            response = requests.get(cls.URL, timeout=30)
            response.raise_for_status()
            
            lines = response.text.strip().split('\n')
            for line in lines:
                url = line.strip()
                if url:
                    url_hash = hashlib.sha256(url.encode('utf-8')).hexdigest()
                    results[url_hash] = url
            logger.info(f"Successfully fetched {len(results)} URLs from OpenPhish")
        except Exception as e:
            logger.error(f"Failed to fetch OpenPhish feed: {e}")
            
        return results
