# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-06-17
### Added
- **Multi-Modal Detection Pipeline**: NLP, Heuristics, and Visual engines fully integrated.
- **Live Detonation Worker**: Headless Chromium via Playwright executing async jobs.
- **Durable Queuing**: `SQLite` and `Redis` fallback modes implemented.
- **SOC API Portal**: Endpoints for ingestion, artifact serving, feedback looping, and statistics.
- **Fusion ML**: XGBoost classification model utilizing a 30-feature schema.
- **Security**: Strict SSRF protections implemented at the DNS layer. RBAC Auth applied to the portal.
- **Shadow Mode Telemetry**: Real-world Shadow Operations Campaign tooling.

### Changed
- Refactored `DetonationEngine` to decouple it from the gateway thread.
- Updated database schema (`ShadowVerdict`) to maintain both Initial and Enriched verdicts.

### Fixed
- Feature schema dimensionality mismatch between dictionary serialization and XGBoost input.
- Missing `processing_time_ms` handling in telemetry scripts.
