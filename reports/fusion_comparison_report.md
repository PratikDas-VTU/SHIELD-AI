# SHIELD Fusion Model — Fusion Comparison Report (Phase B.3)

## Summary

During Phase B.3, the pipeline runs in **shadow mode**: the fallback verdict
(rule-based engine-score summation) is the authoritative verdict served to analysts,
while XGBoost runs concurrently for comparison only.

| Metric | Fallback Verdict | XGBoost Shadow |
|--------|-----------------|----------------|
| Accuracy vs ground truth | 54.94% | 65.07% |
| F1 vs ground truth | 0.0429 | 0.6863 |
| Overall agreement | — | **34.7%** |

## Per-Class Agreement (XGBoost vs Fallback)

| Class | Agreement Rate |
|-------|---------------|
| Clean | 35.1% |
| Suspicious | 4.2% |
| Malicious | 0.0% |

## Decision Thresholds Applied

| Classification | Threshold |
|----------------|-----------|
| Suspicious | ≥ 0.2988 |
| Malicious | ≥ 0.9625 |

## Interpretation

- Agreement rate ≥ 85% indicates XGBoost is ready to be promoted to `SHIELD_FUSION_MODE=active`.
- Disagreements are most likely in the Suspicious band where both models are near the boundary.
- Analyst labels collected during shadow mode should be used for the next retraining cycle
  (especially for Suspicious cases where XGBoost and fallback diverge).

## Promotion Criteria

Set `SHIELD_FUSION_MODE=active` when all of the following are met:
1. ROC-AUC ≥ 0.92 on held-out test split
2. XGBoost / fallback agreement ≥ 85%
3. XGBoost false-positive rate ≤ 2% on shadow-mode analyst-labelled verdicts
