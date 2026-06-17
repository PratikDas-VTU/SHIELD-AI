# Contributing to SHIELD AI

We welcome contributions to SHIELD AI! Whether you're interested in improving the ML model, writing new parsers, adding tests, or optimizing the asynchronous gateway, your help is appreciated.

## Getting Started
1. Fork the repository.
2. Clone your fork locally.
3. Install the dependencies: `pip install -r requirements.txt`.
4. Install Playwright: `playwright install chromium`.
5. Run the gateway locally: `uvicorn src.shield.api.shadow_gateway:app`.

## Submitting a Pull Request
- Create a new branch: `git checkout -b feature/your-feature-name`
- Ensure all tests pass.
- Submit a detailed Pull Request.
- Wait for maintainer review.

## Architecture Guidelines
- **No Blocking I/O**: The `shadow_gateway.py` endpoints MUST NOT perform blocking I/O (like synchronous DB queries, `requests.get`, or ML inference that exceeds 100ms). Use `asyncio` or `BackgroundTasks`.
- **SSRF Safety**: If you touch the `PlaywrightDetonationWorker`, do NOT remove the `page.route` DNS validation.
- **Explainability**: If you add a new feature to the XGBoost schema, ensure it is properly named and documented for the SHAP explainer.
