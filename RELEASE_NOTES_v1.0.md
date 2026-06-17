# SHIELD AI v1.0.0 Release Notes

Welcome to the first official major release of **SHIELD AI (Systematic Heuristic Identification and Email Logistic Defense)**.

## Highlights
- **Active Shadow Detonation**: We've introduced a robust asynchronous worker pool powered by Playwright to safely visit and unroll malicious URLs without slowing down the core mail-flow.
- **Multi-Modal ML**: Our XGBoost model now actively fuses 30 dynamic features, parsing NLP urgency, SPF/DKIM misalignments, and visual QR-code signals in real-time.
- **SOC Analyst Portal**: We've launched secure API endpoints to empower SOC analysts to query historical verdicts, view Detonation screenshots, and submit ground-truth labels directly into the database.
- **Security Hardened**: Protected against server-side request forgery (SSRF) and completely durable with Redis.

## Deployment Notes
- Ensure `SHIELD_QUEUE_BACKEND` is set to `redis` in production.
- Make sure `playwright install chromium` is run on all worker nodes.
- Refer to `DEPLOYMENT.md` for scaling the ASGI web server.

Thank you to all contributors who have made SHIELD v1.0 a reality!
