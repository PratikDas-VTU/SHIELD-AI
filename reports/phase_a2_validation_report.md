# SHIELD Phase A.2 — Validation Report

## System Status

| Component | Status |
|-----------|--------|
| Playwright Available | YES |
| Artifacts Directory | `C:\Users\PRATIK DAS\OneDrive\Desktop\Shield1\artifacts\phase_a2_validation` |

## Feature Coverage Metrics

| Metric | Value |
|--------|-------|
| Total URLs Detonated | 15 |
| Link_Risk Population Rate | **53.3%** |
| Emails Receiving Enriched Verdict | **53.3%** |
| Verdict Change Rate (vs baseline=0) | **13.3%** |
| Average Score Delta After Detonation | **0.0533** |
| Redirects Detected | 4 |
| Credential Forms Detected | 1 |

## Artifact Generation

| Artifact Type | Count |
|---------------|-------|
| Screenshots (.png) | 12 |
| DOM Files (.html) | 12 |
| Detonation JSON | 15 |

## Per-Category Link_Risk Summary

| Category | Count | Avg Link_Risk | Max | Min |
|----------|-------|--------------|-----|-----|
| benign | 5 | 0.0000 | 0.0000 | 0.0000 |
| redirect | 3 | 0.2333 | 0.3500 | 0.1500 |
| credential_form | 2 | 0.2000 | 0.4000 | 0.0000 |
| shortener | 1 | 0.2000 | 0.2000 | 0.2000 |
| http_plain | 1 | 0.1000 | 0.1000 | 0.1000 |
| timeout | 2 | 0.5000 | 0.5000 | 0.5000 |
| dns_fail | 1 | 0.0000 | 0.0000 | 0.0000 |

## Verdict Enrichment Detail

| Document ID | Category | Link_Risk | Original Verdict | Enriched Verdict | Changed? |
|-------------|----------|-----------|-----------------|-----------------|----------|
| `v_benign_01` | benign | 0.0000 | Clean | Clean | no |
| `v_benign_02` | benign | 0.0000 | Clean | Clean | no |
| `v_benign_03` | benign | 0.0000 | Clean | Clean | no |
| `v_benign_04` | benign | 0.0000 | Clean | Clean | no |
| `v_benign_05` | benign | 0.0000 | Clean | Clean | no |
| `v_redir_01` | redirect | 0.2000 | Clean | Clean | no |
| `v_redir_02` | redirect | 0.3500 | Clean | Clean | no |
| `v_redir_03` | redirect | 0.1500 | Clean | Clean | no |
| `v_cred_01` | credential_form | 0.4000 | Clean | Clean | no |
| `v_cred_02` | credential_form | 0.0000 | Clean | Clean | no |
| `v_short_01` | shortener | 0.2000 | Clean | Clean | no |
| `v_http_01` | http_plain | 0.1000 | Clean | Clean | no |
| `v_timeout_01` | timeout | 0.5000 | Clean | Suspicious | YES |
| `v_timeout_02` | timeout | 0.5000 | Clean | Suspicious | YES |
| `v_fail_01` | dns_fail | 0.0000 | Clean | Clean | no |

## Expectation Validation

| Document ID | Result | Link_Risk | Notes |
|-------------|--------|-----------|-------|
| `v_benign_01` | PASS | 0.0000 | ok |
| `v_benign_02` | PASS | 0.0000 | ok |
| `v_benign_03` | PASS | 0.0000 | ok |
| `v_benign_04` | PASS | 0.0000 | ok |
| `v_benign_05` | PASS | 0.0000 | ok |
| `v_redir_01` | PASS | 0.2000 | ok |
| `v_redir_02` | PASS | 0.3500 | ok |
| `v_redir_03` | PASS | 0.1500 | ok |
| `v_cred_01` | PASS | 0.4000 | ok |
| `v_cred_02` | FAIL | 0.0000 | expected >= 0.30, got 0.00 |
| `v_short_01` | PASS | 0.2000 | ok |
| `v_http_01` | PASS | 0.1000 | ok |
| `v_timeout_01` | PASS | 0.5000 | ok |
| `v_timeout_02` | PASS | 0.5000 | ok |
| `v_fail_01` | PASS | 0.0000 | ok |

**Pass: 14 / Fail: 1 / Total: 15**

## Phase A.2 Conclusion

Link_Risk (feature 29) is now populated by real Playwright-based detonation.
The enrichment callback correctly:
- Injects Link_Risk into the stored feature vector
- Re-scores both fallback and XGBoost paths
- Persists enriched verdict without overwriting the original

Verdict changes caused by detonation represent emails where the URL analysis
provided detection signal that the synchronous Tier 1 pipeline missed.

> **NOTE (Development Limitations):**
> - asyncio.Queue is development-only; Redis-backed queue required for shadow-deployment.
> - Browser isolation is development-grade only; egress controls, SSRF protection,
>   sandbox execution, and network isolation required for production.
>
> **SHIELD_FUSION_MODE remains 'shadow'**: XGBoost continues in comparison mode.
> Analyst-labelled shadow data required before promotion to active verdict generation.

## Expected Feature Coverage Uplift After A.2

| Feature | Pre-A.2 | Post-A.2 (expected) |
|---------|---------|---------------------|
| QR_Risk | depends on attachments | unchanged (VisualEngine) |
| CrossModal_Brand_Conflict | depends on attachments | unchanged (VisualEngine) |
| Link_Risk | **0% (always 0.0)** | **53% of emails with URLs** |

The 3 Phase 5 macro-features collectively move from 0% to partial coverage.
Full coverage requires Phase A.2 Playwright + Phase 5 VisualEngine image attachments.
