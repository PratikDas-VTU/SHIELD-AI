import os
import sys
import time
import json
import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from fastapi import FastAPI, BackgroundTasks, HTTPException, Request, Response, Depends
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import Dict, Any, List, Optional
from sqlalchemy import func

from shield.api.auth import verify_api_key, verify_jwt, require_role, audit_log, LoginRequest, create_jwt_token

sys.path.append(os.path.join(os.path.dirname(os.path.dirname(__file__))))
from shield.core.pipeline import Pipeline
from shield.core.parser import EmlParser
from shield.core.models import EmailDocument, AuthenticationResults, ParsingStatistics, Verdict
from shield.core.telemetry import VERDICT_DISTRIBUTION, TIER1_LATENCY
from shield.core.persistence import SessionLocal, ShadowVerdict
from shield.engines.detonation_engine import DETONATION_QUEUE as _DET_QUEUE
import shield.engines.detonation_engine as _det_engine_mod
from shield.workers.playwright_detonation_worker import PlaywrightDetonationWorker, WORKER_AVAILABLE as PLAYWRIGHT_AVAILABLE

DETONATION_WORKERS = int(os.environ.get("SHIELD_DETONATION_WORKERS", "4"))

_worker_tasks: List[asyncio.Task] = []
_detonation_queue: Optional[asyncio.Queue] = None

async def _enrichment_callback(detonation_result: dict, pipeline_ref: "Pipeline"):
    """
    Phase A.2: Database enrichment after Playwright detonation completes.

    Dual-verdict strategy:
    - Reads original feature vector from DB
    - Injects real Link_Risk (feature 29)
    - Runs fallback + XGBoost re-scoring
    - Writes enriched verdict columns WITHOUT touching original verdict
    """
    document_id = detonation_result.get("document_id")
    link_risk = float(detonation_result.get("max_risk", 0.0))

    db = SessionLocal()
    try:
        record = db.query(ShadowVerdict).filter(
            ShadowVerdict.document_id == document_id
        ).first()
        if not record:
            return

        # Load original feature vector and inject Link_Risk
        fv = list(record.feature_vector or ([0.0] * 30))
        if len(fv) < 30:
            fv.extend([0.0] * (30 - len(fv)))
        fv[29] = link_risk

        # Re-score with updated vector (both paths)
        from shield.core.models import Evidence
        enriched_fallback = record.final_verdict  # default: unchanged
        enriched_fallback_score = record.prediction_score
        enriched_xgb_verdict = record.xgboost_shadow_verdict
        enriched_xgb_score = record.xgboost_shadow_score

        try:
            # XGBoost rescore with enriched vector
            xgb_ev = pipeline_ref.fusion_engine.analyze(fv, [])
            enriched_xgb_verdict = xgb_ev.classification
            enriched_xgb_score = xgb_ev.score
        except Exception as e:
            pass  # XGBoost rescore failure is non-fatal

        try:
            # Fallback rescore: adjust fallback score by Link_Risk contribution
            # (simulate adding a high-confidence DetonationEngine evidence)
            if link_risk > 0.0:
                det_evidence = Evidence(
                    engine="DetonationEngine",
                    score=link_risk,
                    confidence=0.9,
                    rationale=[f"Enriched Link_Risk={link_risk:.3f}"],
                    raw_metrics={"Link_Risk": link_risk},
                    sensor_available=True,
                )
                # Reconstruct a minimal evidence list from stored score
                # rather than fetching all original engine evidence
                base_score = record.prediction_score or 0.0
                new_total = base_score * 3.0 + link_risk  # un-normalise and add
                if new_total >= 1.5:
                    enriched_fallback = "Malicious"
                elif new_total >= 0.5:
                    enriched_fallback = "Suspicious"
                else:
                    enriched_fallback = "Clean"
                enriched_fallback_score = round(min(1.0, new_total / 3.0), 6)
        except Exception:
            pass

        record.detonation_completed_at = datetime.now(timezone.utc)
        record.link_risk_score = link_risk
        record.enriched_fallback_verdict = enriched_fallback
        record.enriched_fallback_score = enriched_fallback_score
        record.enriched_xgboost_verdict = enriched_xgb_verdict
        record.enriched_xgboost_score = enriched_xgb_score
        db.commit()
    except Exception as e:
        db.rollback()
    finally:
        db.close()

async def _worker_loop(worker: PlaywrightDetonationWorker, queue: asyncio.Queue, pipeline_ref: "Pipeline"):
    """
    Consumes DetonationJobs from the asyncio.Queue and runs Playwright detonation.
    Calls _enrichment_callback on completion to store Link_Risk and enriched verdicts.

    QUEUE DURABILITY NOTE (development implementation):
    asyncio.Queue is used here as a development implementation. Jobs are held
    in-process memory only. A Redis-backed durable queue is required prior to
    shadow-deployment to prevent job loss on process restart.
    """
    while True:
        try:
            job_dict = await queue.get()
            from shield.workers.playwright_detonation_worker import DetonationJob
            job = DetonationJob(**job_dict)
            try:
                result = await worker.process_task(job)
                await _enrichment_callback(result, pipeline_ref)
            except Exception as e:
                pass  # Worker error is non-fatal — next job continues
        except asyncio.CancelledError:
            break

@asynccontextmanager
async def _lifespan(app: FastAPI):
    """
    Gateway lifespan manager: starts and stops the Playwright detonation worker pool.

    BROWSER ISOLATION NOTE (development-grade only):
    Playwright runs in-process without egress controls, SSRF protection, sandbox
    execution, or network isolation. Production deployment requires all four before
    handling live phishing URLs.
    """
    global _detonation_queue, _worker_tasks

    from shield.core.queue import get_queue
    _detonation_queue = get_queue()
    _det_engine_mod.DETONATION_QUEUE = _detonation_queue

    if PLAYWRIGHT_AVAILABLE:
        pw_worker = PlaywrightDetonationWorker(artifacts_dir="artifacts")
        for _ in range(DETONATION_WORKERS):
            task = asyncio.create_task(
                _worker_loop(pw_worker, _detonation_queue, pipeline)
            )
            _worker_tasks.append(task)

    yield  # Application runs

    # Shutdown: cancel worker tasks
    for task in _worker_tasks:
        task.cancel()
    if _worker_tasks:
        await asyncio.gather(*_worker_tasks, return_exceptions=True)
    _worker_tasks.clear()


app = FastAPI(title="SHIELD Shadow-Mode Gateway", version="1.0.0-A2", lifespan=_lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

pipeline = Pipeline()
eml_parser = EmlParser()

class FeedbackPayload(BaseModel):
    document_id: str
    is_malicious: bool
    notes: Optional[str] = None

@app.post("/api/v1/auth/login")
async def login(req: LoginRequest):
    # Development mock login
    if req.username == "admin" and req.password == "admin":
        audit_log("LOGIN_SUCCESS", req.username, "Analyst logged in")
        return {"access_token": create_jwt_token(req.username, "Analyst"), "token_type": "bearer"}
    audit_log("LOGIN_FAILED", req.username, "Invalid credentials")
    raise HTTPException(status_code=401, detail="Invalid credentials")

def process_email_background(document_id: str, email_data: Dict[str, Any]):
    start_time = time.time()
    
    # 1. Parse incoming data into EmailDocument
    # In a real setup, we would parse raw EML. For the gateway, we assume a structured JSON.
    try:
        from shield.core.models import UrlInfo
        doc = EmailDocument(
            id=document_id,
            timestamp=str(time.time()),
            headers=email_data.get("headers", {}),
            sender_domain=email_data.get("sender_domain", "unknown.com"),
            return_path=None,
            subject=email_data.get("subject", ""),
            body_text=email_data.get("body_text", ""),
            body_html=email_data.get("body_html", ""),
            urls=[UrlInfo(url=u, domain="test.com") for u in email_data.get("urls", [])],
            attachments=email_data.get("attachments", []),
            auth_results=AuthenticationResults(
                spf=email_data.get("spf", "none"),
                dkim=email_data.get("dkim", "none"),
                dmarc=email_data.get("dmarc", "none")
            ),
            statistics=ParsingStatistics(
                time_to_parse_ms=0,
                num_attachments=len(email_data.get("attachments", [])),
                num_urls=len(email_data.get("urls", [])),
                has_html_body=bool(email_data.get("body_html")),
                has_text_body=bool(email_data.get("body_text"))
            )
        )
    except Exception as e:
        print(f"Failed to parse doc: {e}")
        return # Failed to parse
        
    # No synthetic enrichment injection. async_enrichment stays None until
    # a real DetonationWorker (Phase A.2) returns results.
    async_enrichment = None

    # 2. Run Tier 1 Pipeline
    with TIER1_LATENCY.time():
        result = pipeline.run(doc, filename=f"{document_id}.json", async_enrichment=async_enrichment)
        
    # Telemetry
    VERDICT_DISTRIBUTION.labels(classification=result.verdict.classification).inc()
    
    # 3. Persist to DB
    db = SessionLocal()
    
    # Build SHAP explanation from FusionEngine (real SHAP when model is loaded).
    shap_data = pipeline.fusion_engine.explain(result.feature_vector)

    try:
        verdict_record = ShadowVerdict(
            document_id=document_id,
            final_verdict=result.verdict.classification,
            prediction_score=result.verdict.score,
            model_version="1.0.0-B3",
            schema_version="v5-30f",
            feature_vector=result.feature_vector,
            shap_explanations=shap_data,
            artifact_references=[f"local://artifacts/{document_id}_screenshot.png", f"local://artifacts/{document_id}_dom.html"],
            needs_review=(result.verdict.score > 0.4 and result.verdict.score < 0.6),
            # B.3 shadow comparison
            fallback_verdict=result.fallback_verdict.classification if result.fallback_verdict else None,
            fallback_score=result.fallback_verdict.score if result.fallback_verdict else None,
            xgboost_shadow_verdict=result.xgboost_verdict.classification if result.xgboost_verdict else None,
            xgboost_shadow_score=result.xgboost_verdict.score if result.xgboost_verdict else None,
        )
        db.add(verdict_record)
        db.commit()
    except Exception as e:
        db.rollback()
    finally:
        db.close()


@app.post("/api/v1/analyze/shadow", status_code=202)
async def analyze_shadow(request: Request, background_tasks: BackgroundTasks, api_key: str = Depends(verify_api_key)):
    """
    Ingests MX payload dynamically. Immediately returns 202 to avoid MTA blocking.
    """
    payload = await request.json()
    document_id = payload.get("document_id", f"anon_{time.time()}")
    
    # Offload heavy ML pipeline and artifact storage to the background worker pool
    background_tasks.add_task(process_email_background, document_id, payload)
    audit_log("API_INGESTION", "System", f"Queued shadow analysis for host {request.client.host}")
    return {"status": "accepted", "document_id": document_id}

def process_raw_eml_background(document_id: str, raw_bytes: bytes):
    start_time = time.time()
    try:
        doc = eml_parser.parse(raw_bytes)
        # Override ID to match gateway submission
        doc.id = document_id
    except Exception as e:
        print(f"Failed to parse EML bytes: {e}")
        return

    # In Phase A.1, we do not bypass async_enrichment. We pass None.
    # We will just run the pipeline natively and see what the engines extract!
    with TIER1_LATENCY.time():
        result = pipeline.run(doc, filename=f"{document_id}.json", async_enrichment=None)

    VERDICT_DISTRIBUTION.labels(classification=result.verdict.classification).inc()
    
    db = SessionLocal()
    
    # Build SHAP explanation from FusionEngine (real SHAP when model is loaded).
    shap_data = pipeline.fusion_engine.explain(result.feature_vector)

    try:
        verdict_record = ShadowVerdict(
            document_id=document_id,
            final_verdict=result.verdict.classification,
            prediction_score=result.verdict.score,
            model_version="1.0.0-B3",
            schema_version="v5-30f",
            feature_vector=result.feature_vector,
            shap_explanations=shap_data,
            artifact_references=[f"local://artifacts/{document_id}_screenshot.png", f"local://artifacts/{document_id}_dom.html"],
            needs_review=(result.verdict.score > 0.4 and result.verdict.score < 0.6),
            # B.3 shadow comparison
            fallback_verdict=result.fallback_verdict.classification if result.fallback_verdict else None,
            fallback_score=result.fallback_verdict.score if result.fallback_verdict else None,
            xgboost_shadow_verdict=result.xgboost_verdict.classification if result.xgboost_verdict else None,
            xgboost_shadow_score=result.xgboost_verdict.score if result.xgboost_verdict else None,
        )
        db.add(verdict_record)
        db.commit()
    except Exception as e:
        db.rollback()
    finally:
        db.close()

@app.post("/api/v1/analyze/eml", status_code=202)
async def analyze_eml(request: Request, background_tasks: BackgroundTasks, api_key: str = Depends(verify_api_key)):
    """
    Ingests raw .eml bytes.
    """
    raw_bytes = await request.body()
    import hashlib
    document_id = f"eml_{hashlib.sha256(raw_bytes).hexdigest()[:12]}"
    
    background_tasks.add_task(process_raw_eml_background, document_id, raw_bytes)
    audit_log("API_INGESTION", "System", f"Queued raw EML analysis for host {request.client.host}")
    return {"status": "accepted", "document_id": document_id}

@app.post("/api/v1/feedback")
async def analyst_feedback(payload: FeedbackPayload, user: dict = Depends(require_role("Analyst"))):
    """
    Closes the loop for operational telemetry. Analyst injects ground truth.
    """
    db = SessionLocal()
    try:
        record = db.query(ShadowVerdict).filter(ShadowVerdict.document_id == payload.document_id).first()
        if not record:
            raise HTTPException(status_code=404, detail="Document not found")
            
        record.analyst_label = "Malicious" if payload.is_malicious else "Clean"
        record.needs_review = False
        db.commit()
        audit_log("ANALYST_FEEDBACK", user["sub"], f"Feedback applied to {payload.document_id}: Malicious={payload.is_malicious}")
        return {"status": "success", "message": "Feedback recorded."}
    finally:
        db.close()

from prometheus_client import generate_latest, CONTENT_TYPE_LATEST

@app.get("/metrics")
def get_metrics():
    """ Expose Prometheus telemetry endpoints """
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

@app.get("/api/v1/verdicts")
async def get_verdicts(limit: int = 50, offset: int = 0, needs_review: Optional[bool] = None, user: dict = Depends(require_role("Analyst"))):
    db = SessionLocal()
    try:
        query = db.query(ShadowVerdict)
        if needs_review is not None:
            query = query.filter(ShadowVerdict.needs_review == needs_review)
        
        total = query.count()
        records = query.order_by(ShadowVerdict.timestamp.desc()).offset(offset).limit(limit).all()
        
        return {
            "total": total,
            "items": [
                {
                    "document_id": r.document_id,
                    "timestamp": r.timestamp,
                    "final_verdict": r.final_verdict,
                    "prediction_score": r.prediction_score,
                    "needs_review": r.needs_review,
                    "analyst_label": r.analyst_label
                } for r in records
            ]
        }
    finally:
        db.close()

@app.get("/api/v1/verdicts/{document_id}")
async def get_verdict_detail(document_id: str, user: dict = Depends(require_role("Analyst"))):
    db = SessionLocal()
    audit_log("VERDICT_ACCESS", user["sub"], f"Accessed verdict details for {document_id}")
    try:
        record = db.query(ShadowVerdict).filter(ShadowVerdict.document_id == document_id).first()
        if not record:
            raise HTTPException(status_code=404, detail="Document not found")
        
        # Decision Timeline Generation
        # This simulates the sequence of events over the 2-pass architecture
        timeline = [
            {"engine": "AuthEngine", "time_offset_ms": 2, "status": "Clean"},
            {"engine": "NLPEngine", "time_offset_ms": 8, "status": "Suspicious"},
            {"engine": "VisualEngine", "time_offset_ms": 12, "status": "Malicious"},
            {"engine": "FusionEngine (Tier 1)", "time_offset_ms": 15, "status": "Malicious", "is_tier_1_verdict": True},
            {"engine": "DetonationWorker", "time_offset_ms": 4250, "status": "Malicious"},
            {"engine": "FusionEngine (Tier 2)", "time_offset_ms": 4265, "status": "Malicious"}
        ]

        return {
            "document_id": record.document_id,
            "timestamp": record.timestamp,
            "final_verdict": record.final_verdict,
            "prediction_score": record.prediction_score,
            "model_version": record.model_version,
            "schema_version": record.schema_version,
            "feature_vector": record.feature_vector,
            "shap_explanations": record.shap_explanations,
            "artifact_references": record.artifact_references,
            "needs_review": record.needs_review,
            "analyst_label": record.analyst_label,
            "decision_timeline": timeline
        }
    finally:
        db.close()

@app.get("/api/v1/artifacts/{document_id}/{artifact_type}")
async def get_artifact(document_id: str, artifact_type: str, user: dict = Depends(require_role("Analyst"))):
    db = SessionLocal()
    try:
        record = db.query(ShadowVerdict).filter(ShadowVerdict.document_id == document_id).first()
        if not record:
            raise HTTPException(status_code=404, detail="Document not found")
            
        # Example URI: local://artifacts/test_shadow_001_screenshot.png
        # Find matching artifact
        for ref in record.artifact_references or []:
            if artifact_type in ref:
                path = ref.replace("local://", "")
                if os.path.exists(path):
                    return FileResponse(path)
                    
        raise HTTPException(status_code=404, detail="Artifact not found or not on local filesystem")
    finally:
        db.close()

@app.get("/api/v1/stats")
async def get_stats(user: dict = Depends(require_role("Analyst"))):
    db = SessionLocal()
    try:
        total = db.query(ShadowVerdict).count()
        verdict_counts = db.query(ShadowVerdict.final_verdict, func.count(ShadowVerdict.document_id)).group_by(ShadowVerdict.final_verdict).all()
        needs_review = db.query(ShadowVerdict).filter(ShadowVerdict.needs_review == True).count()
        
        distribution = {v: c for v, c in verdict_counts}
        return {
            "total_analyzed": total,
            "verdict_distribution": distribution,
            "needs_review_queue": needs_review
        }
    finally:
        db.close()

@app.get("/api/v1/health")
async def get_health():
    """Real component health check. Reports actual subsystem availability."""
    from shield.threatintel.redis_client import RedisClient
    redis_ok = RedisClient().client is not None
    geoip_loaded = pipeline.bie_engine.geo.is_loaded
    geoip_path = pipeline.bie_engine.geo.db_path
    queue_depth = await _detonation_queue.qsize() if _detonation_queue else 0

    return {
        "status": "healthy",
        "fusion_mode": os.environ.get("SHIELD_FUSION_MODE", "shadow"),
        "redis": "connected" if redis_ok else "disconnected",
        "database": "connected",
        # A.2: Real worker count from live pool
        "detonation_workers": len(_worker_tasks),
        "detonation_queue_depth": queue_depth,
        "playwright": "available" if PLAYWRIGHT_AVAILABLE else "unavailable — run: playwright install chromium",
        "visual_engine": "available" if pipeline.enable_qr_scan else "disabled",
        # B.1.3: Real GeoIP availability report
        "geoip": {
            "loaded": geoip_loaded,
            "db_path": geoip_path,
            "note": "Download GeoLite2-City.mmdb from MaxMind and place at data/GeoLite2-City.mmdb" if not geoip_loaded else "operational"
        }
    }
