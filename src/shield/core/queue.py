import os
import json
import sqlite3
import asyncio
import logging
from abc import ABC, abstractmethod
from typing import Optional, Dict, Any

logger = logging.getLogger(__name__)

class DurableQueue(ABC):
    @abstractmethod
    async def put(self, item: Dict[str, Any]):
        pass
        
    @abstractmethod
    async def get(self) -> Dict[str, Any]:
        pass
        
    @abstractmethod
    async def qsize(self) -> int:
        pass

class SQLiteDetonationQueue(DurableQueue):
    """
    Local robust fallback queue mimicking Redis semantics using SQLite.
    """
    def __init__(self, db_path: str = "shield_queue.db"):
        self.db_path = db_path
        self._init_db()
        self._new_item_event = asyncio.Event()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute('''CREATE TABLE IF NOT EXISTS queue (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            payload TEXT
                        )''')
        conn.commit()
        conn.close()
        
    def _get_sync(self) -> Optional[Dict[str, Any]]:
        conn = sqlite3.connect(self.db_path)
        try:
            cursor = conn.cursor()
            conn.execute("BEGIN EXCLUSIVE")
            cursor.execute("SELECT id, payload FROM queue ORDER BY id ASC LIMIT 1")
            row = cursor.fetchone()
            if row:
                cursor.execute("DELETE FROM queue WHERE id = ?", (row[0],))
                conn.commit()
                return json.loads(row[1])
            conn.rollback()
            return None
        except Exception as e:
            conn.rollback()
            logger.error(f"Queue DB Error: {e}")
            return None
        finally:
            conn.close()

    async def put(self, item: Dict[str, Any]):
        def _put():
            conn = sqlite3.connect(self.db_path)
            conn.execute("INSERT INTO queue (payload) VALUES (?)", (json.dumps(item),))
            conn.commit()
            conn.close()
            
        await asyncio.to_thread(_put)
        # Notify waiters on this loop instance
        self._new_item_event.set()
        
    async def get(self) -> Dict[str, Any]:
        while True:
            item = await asyncio.to_thread(self._get_sync)
            if item is not None:
                return item
            
            self._new_item_event.clear()
            # Wait for put() notification or poll periodically (for multi-process)
            try:
                await asyncio.wait_for(self._new_item_event.wait(), timeout=1.0)
            except asyncio.TimeoutError:
                pass

    async def qsize(self) -> int:
        def _size():
            conn = sqlite3.connect(self.db_path)
            cursor = conn.execute("SELECT COUNT(*) FROM queue")
            count = cursor.fetchone()[0]
            conn.close()
            return count
        return await asyncio.to_thread(_size)

class RedisDetonationQueue(DurableQueue):
    def __init__(self, redis_url: str = "redis://localhost:6379", queue_key: str = "shield:detonation_queue"):
        import redis.asyncio as redis
        self.redis = redis.from_url(redis_url, decode_responses=True)
        self.queue_key = queue_key

    async def put(self, item: Dict[str, Any]):
        await self.redis.lpush(self.queue_key, json.dumps(item))

    async def get(self) -> Dict[str, Any]:
        # BRPOP blocks until an item is available
        result = await self.redis.brpop(self.queue_key, timeout=0)
        # result is a tuple (list_name, item)
        if result:
            return json.loads(result[1])
        return None

    async def qsize(self) -> int:
        return await self.redis.llen(self.queue_key)

def get_queue() -> DurableQueue:
    backend = os.getenv("SHIELD_QUEUE_BACKEND", "sqlite").lower()
    if backend == "redis":
        return RedisDetonationQueue()
    else:
        return SQLiteDetonationQueue()
