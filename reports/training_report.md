# SHIELD Fusion Model — Training Report (Phase B.3)

## Overview

| Parameter | Value |
|-----------|-------|
| Schema version | `v5-30f` |
| Feature count | 30 |
| Training samples | 18,204 |
| Test samples | 4,552 |
| Total samples | 22,756 |
| Positive rate | 46.0% |
| Datasets | CEAS_08, Enron, Ling, Nazario, Nigerian_Fraud, SpamAssasin |

## Test-Split Performance Metrics

| Metric | Value |
|--------|-------|
| **ROC-AUC** | **0.6758** |
| **PR-AUC** | **0.5882** |
| **F1 Score** | **0.6795** |
| Precision | 0.5849 |
| Recall | 0.8105 |
| Accuracy | 0.6481 |

## Confusion Matrix

|  | Predicted Clean | Predicted Threat |
|--|----------------|-----------------|
| **Actual Clean** | TN = 1252 | FP = 1205 |
| **Actual Threat** | FN = 397 | TP = 1698 |

False Positive Rate: 49.04%  
False Negative Rate: 18.95%

## Calibrated Decision Thresholds

| Classification | Score Threshold |
|----------------|----------------|
| Clean | `< 0.2988` |
| Suspicious | `0.2988` – `0.9625` |
| Malicious | `>= 0.9625` |

Thresholds calibrated by:
- **Suspicious**: F1-optimal on PR curve
- **Malicious**: First threshold achieving precision ≥ 0.95

## Feature Notes

> **Warning:** Features 27 (QR_Risk), 28 (CrossModal_Brand_Conflict), and 29 (Link_Risk)
> are all-zero in training data. XGBoost will assign near-zero weight to them.
> These features become meaningful after Phase A.2 (Playwright detonation) is deployed
> and analyst-labelled shadow-mode data is available for retraining.

> **Note:** Features 11 (Sender_Age) and 24 (Beneficiary_Mismatch_Anomaly) are
> intentionally disabled in v1.0 and are permanent zeros.

## XGBoost Hyperparameters

| Param | Value |
|-------|-------|
| n_estimators | 300 |
| max_depth | 6 |
| learning_rate | 0.05 |
| subsample | 0.8 |
| colsample_bytree | 0.8 |
| scale_pos_weight | auto (neg/pos) |
| tree_method | hist |
