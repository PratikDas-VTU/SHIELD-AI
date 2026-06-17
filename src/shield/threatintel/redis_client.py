import redis
import logging
from typing import Optional

logger = logging.getLogger(__name__)

class RedisClient:
    _instance = None

    def __new__(cls, host='localhost', port=6379, db=0):
        if cls._instance is None:
            cls._instance = super(RedisClient, cls).__new__(cls)
            cls._instance._mock_cache = {}
            try:
                # Use a connection pool for thread safety and performance with a short timeout
                pool = redis.ConnectionPool(host=host, port=port, db=db, decode_responses=True, socket_timeout=1)
                cls._instance.client = redis.Redis(connection_pool=pool)
                # Ping to verify connection
                cls._instance.client.ping()
                logger.info(f"Connected to Redis at {host}:{port}/{db}")
            except (redis.ConnectionError, redis.exceptions.TimeoutError) as e:
                logger.warning(f"Failed to connect to Redis. Enabling degraded in-memory mode. Error: {e}")
                cls._instance.client = None
        return cls._instance

    def get(self, key: str) -> Optional[str]:
        if self.client:
            try:
                return self.client.get(key)
            except redis.RedisError as e:
                logger.debug(f"Redis get error for {key}: {e}")
        return self._mock_cache.get(key)

    def set(self, key: str, value: str, ex: int = None) -> bool:
        if self.client:
            try:
                return self.client.set(key, value, ex=ex)
            except redis.RedisError as e:
                logger.debug(f"Redis set error for {key}: {e}")
        self._mock_cache[key] = value
        return True
