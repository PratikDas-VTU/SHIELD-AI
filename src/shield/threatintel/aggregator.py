import logging
import time
from shield.threatintel.redis_client import RedisClient
from shield.threatintel.feeds.openphish import OpenPhishFeed

logger = logging.getLogger(__name__)

class ThreatIntelAggregator:
    def __init__(self):
        self.redis = RedisClient()
        self.ttl = 48 * 3600 # 48 hours

    def run(self):
        logger.info("Starting Threat Intel Aggregation run")
        start_time = time.time()
        
        # Fetch OpenPhish
        openphish_data = OpenPhishFeed.fetch()
        
        if self.redis.client and openphish_data:
            # Use Redis Pipeline for bulk insert
            pipeline = self.redis.client.pipeline()
            for url_hash, url in openphish_data.items():
                key = f"ti:url:{url_hash}"
                val = f'{{"source": "openphish", "url": "{url}"}}'
                pipeline.set(key, val, ex=self.ttl)
                
            try:
                pipeline.execute()
                logger.info(f"Successfully loaded {len(openphish_data)} OpenPhish URLs into Redis")
            except Exception as e:
                logger.error(f"Failed to load OpenPhish into Redis: {e}")
                
        # Space for URLHaus, PhishTank etc.
        
        logger.info(f"Aggregation run complete in {time.time() - start_time:.2f} seconds")
