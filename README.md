<div align="center">
  <h1>🛡️ SHIELD AI</h1>
  <h3>Systematic Heuristic Identification and Email Logistic Defense</h3>
  <p>A next-generation, agentic multi-modal email security proxy engineered to neutralize advanced threats like Business Email Compromise (BEC), QR-code phishing (Quishing), and credential harvesting.</p>

  [![Version](https://img.shields.io/badge/version-1.0.0-blue.svg)](https://github.com/PratikDas-VTU/SHIELD-AI/releases)
  [![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
  [![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
</div>

---

## Overview

Traditional email gateways rely on "known-bad" static indicators (hashes, IPs, domains). **SHIELD AI** acts like a human SOC analyst:
1. **NLP Context**: Reads the tone of the email using Transformer models to detect urgency and financial fraud.
2. **Visual Analysis**: Extracts embedded images, decodes QR codes, and identifies spoofed brand logos.
3. **Live Detonation**: Opens suspicious links asynchronously via Headless Chromium to unmask redirects and credential phishing forms.

All signals are fused into a highly-dimensional **XGBoost Machine Learning Model** that outputs an explainable (SHAP-backed), real-time malicious probability score.

## Key Features

- 🧠 **Multi-Modal Fusion ML**: Normalizes text, visual, and behavioral data into a cohesive 30-feature schema.
- 🕷️ **Asynchronous Playwright Detonation**: Evaluates dynamic web-threats in isolated Chromium contexts.
- ⚡ **Zero-Blocking Gateway**: Ensures sub-second MTA (Mail Transfer Agent) latency via a durable Redis/SQLite queue.
- 🔒 **Production Hardened**: Built-in SSRF protections, JWT Auth, API Keys, and RBAC SOC access.

## Quick Start

### 1. Requirements
- Python 3.10+
- Playwright Chromium (`playwright install chromium`)
- Redis (Optional, for production queues)
- PostgreSQL (Optional, for production persistence)

### 2. Installation
```bash
git clone https://github.com/PratikDas-VTU/SHIELD-AI.git
cd SHIELD-AI
pip install -r requirements.txt
playwright install chromium
```

### 3. Run Gateway
```bash
# Start the FastAPI Server
uvicorn src.shield.api.shadow_gateway:app --host 0.0.0.0 --port 8000
```

## Documentation
- [Architecture Details](ARCHITECTURE.md)
- [Deployment Guide](DEPLOYMENT.md)
- [Security Assessment](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)

## License
MIT License. See `LICENSE` for details.
