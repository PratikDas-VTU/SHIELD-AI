import os
import json
import logging
import asyncio
from typing import List, Dict, Any
from shield.core.models import EmailDocument, Evidence
from shield.workers.playwright_detonation_worker import DetonationJob

logger = logging.getLogger(__name__)

# Real asyncio.Queue for Tier 2 Detonation tasks (initialized in gateway lifespan)
DETONATION_QUEUE: asyncio.Queue = None

class DetonationEngine:
    def __init__(self, artifacts_dir: str = "artifacts"):
        self.artifacts_dir = artifacts_dir
        if not os.path.exists(self.artifacts_dir):
            os.makedirs(self.artifacts_dir, exist_ok=True)
            
    def analyze(self, doc: EmailDocument) -> Evidence:
        """
        Tier 1 Synchronous Phase:
        Extracts URLs and dispatches them to the asynchronous worker queue.
        Always returns 0.0 latency-bound initial risk so as to not block the pipeline.
        """
        urls_to_scan = []
        for uinfo in doc.urls:
            urls_to_scan.append(uinfo.url)
            
        # Dispatch to queue
        global DETONATION_QUEUE
        if urls_to_scan and DETONATION_QUEUE is not None:
            job = DetonationJob(document_id=doc.id, urls=urls_to_scan)
            try:
                loop = asyncio.get_event_loop()
                asyncio.run_coroutine_threadsafe(DETONATION_QUEUE.put(job.__dict__), loop)
            except RuntimeError:
                asyncio.run(DETONATION_QUEUE.put(job.__dict__))
            
        # Return empty/safe Tier 1 evidence
        return Evidence(
            engine="DetonationEngine",
            score=0.0,
            confidence=0.0,
            rationale=["URLs queued for asynchronous detonation."],
            raw_metrics={
                "Link_Redirection_Depth": 0.0,
                "Detonation_Risk_Score": 0.0
            },
            sensor_available=True
        )
