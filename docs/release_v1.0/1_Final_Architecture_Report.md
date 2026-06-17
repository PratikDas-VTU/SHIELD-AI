# SHIELD v1.0 Final Architecture Report

## 1. System Overview
SHIELD (Systematic Heuristic Identification and Email Logistic Defense) is an advanced, asynchronous, multi-modal email security platform. It is designed to intercept inbound emails, parse complex MIME structures, and leverage a combination of heuristics, natural language processing, visual analysis, and live detonation to generate an authoritative security verdict. The system operates entirely autonomously and scales seamlessly through asynchronous background workers.

## 2. Detection Engines
SHIELD orchestrates a diverse array of specialized detection engines:
- **Heuristics Engine**: Evaluates domain age, SPF/DKIM/DMARC alignment, and structural anomalies.
- **NLP Engine**: Utilizes transformer-based sentiment analysis and urgency detection on email body content.
- **Brand & Intent Engine (BIE)**: Cross-references structural domains with visually detected logos (using the Visual Engine) to identify brand impersonation and applies GeoIP tracking to detect geographical routing anomalies.
- **Visual Engine**: Scans embedded images for hidden QR codes (QR_Risk) and extracts visual brands.

## 3. Fusion Architecture
The Fusion layer is the cognitive core of SHIELD. It operates on a 30-feature vector containing output from all upstream engines.
- **XGBoost Classifier**: A high-dimensional ML model trained to weigh the 30 normalized features and produce a probability score for malicious intent.
- **Fallback Rule Engine**: Operates as a Tier-1 safety net if the ML inference fails, relying on deterministic thresholds.
- **Enrichment Callback Mechanism**: Post-detonation, `Link_Risk` and `Credential_Form_Detected` signals are injected back into the model to recalculate the verdict asynchronously, preserving dual-verdict history.

## 4. Playwright Detonation Architecture
To detect dynamic web-based threats hidden behind shortened links or obfuscated redirects, SHIELD implements a robust Detonation Worker layer.
- **Headless Chromium**: Playwright spins up isolated browser contexts per task.
- **Asynchronous Queuing**: The Shadow Gateway dispatches URLs to a Durable Queue (Redis/SQLite). The Playwright workers independently consume from this queue.
- **Artifact Extraction**: The worker captures the entire redirect chain, analyzes the DOM for credential-harvesting forms, generates a screenshot, and applies a complex Risk Scoring heuristic.

## 5. Persistence Layer
Data persistence and metric aggregation are driven by SQLAlchemy over an SQLite (or PostgreSQL in production) backend.
- **Dual-Verdict Storage**: `ShadowVerdict` schema retains the initial sub-second verdict and the post-detonation enriched verdict.
- **Analyst Loop**: Features an `analyst_label` flag representing ground-truth feedback, allowing the data store to double as a high-fidelity retraining corpus.

## 6. SOC Portal Architecture
The SOC Portal (built natively as API endpoints exposed by FastAPI) provides:
- `/api/v1/analyze/eml`: Secure ingestion pipeline for raw bytes.
- `/api/v1/verdicts`: Paginated query interface for retrieving analyst-actionable results.
- `/api/v1/artifacts/{id}`: Secure file-serving for detonated DOM files and screenshots.
- `/api/v1/stats`: Dashboard-ready metrics outlining the distribution of malicious, benign, and suspicious threats.

## 7. Monitoring Architecture
The system employs robust health and telemetry endpoints. 
- `/api/v1/health`: Checks connections to Redis, PostgreSQL, GeoIP databases, and Playwright worker availability.
- **Audit Logging**: Emits structured JSON/plaintext logs for user logins, ingestion actions, and API events, ensuring complete traceability.
