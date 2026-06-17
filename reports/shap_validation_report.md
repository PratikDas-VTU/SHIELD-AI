# SHIELD Fusion Model — SHAP Validation Report (Phase B.3)

## Global Feature Importance (Mean |SHAP|)

Computed via `shap.TreeExplainer` on up to 2,000 test-split samples.

| Rank | Feature | Mean |SHAP| |
|------|---------|-----------|
| 1 | `Num_URLs` | 0.663397 |
| 2 | `Link_Risk` | 0.039993 |
| 3 | `NLP_Ham` | 0.037611 |
| 4 | `Brand_Mismatch` | 0.027003 |
| 5 | `Num_Attachments` | 0.015180 |
| 6 | `NLP_Phishing` | 0.007906 |
| 7 | `Has_Financial_Data` | 0.004893 |
| 8 | `CrossModal_Brand_Conflict` | 0.003462 |
| 9 | `NLP_Fraud` | 0.001490 |
| 10 | `Auth_SPF_Fail` | 0.000000 |
| 11 | `Auth_DKIM_Fail` | 0.000000 |
| 12 | `TI_URL_Hit` | 0.000000 |
| 13 | `TI_IP_Score` | 0.000000 |
| 14 | `Auth_DMARC_Fail` | 0.000000 |
| 15 | `Sender_Age` | 0.000000 |
| 16 | `Graph_Trust` | 0.000000 |
| 17 | `Is_First_Seen` | 0.000000 |
| 18 | `Reply_Chain_Verified` | 0.000000 |
| 19 | `Days_Since_Last_Seen` | 0.000000 |
| 20 | `Freq_Score` | 0.000000 |
| 21 | `Time_Anomaly` | 0.000000 |
| 22 | `Volume_Anomaly` | 0.000000 |
| 23 | `Attachment_Anomaly` | 0.000000 |
| 24 | `Geo_Device_Anomaly` | 0.000000 |
| 25 | `Baseline_Confidence` | 0.000000 |
| 26 | `Account_Change_Anomaly` | 0.000000 |
| 27 | `Beneficiary_Mismatch_Anomaly` | 0.000000 |
| 28 | `OCR_Fallback_Required` | 0.000000 |
| 29 | `Vendor_Financial_Confidence` | 0.000000 |
| 30 | `QR_Risk` | 0.000000 |

## Key Observations

- Auth features (SPF/DKIM/DMARC) are expected to rank high for mass-phishing campaigns.
- NLP_Phishing and NLP_Fraud proxy signals rank according to keyword density.
- QR_Risk (27), CrossModal_Brand_Conflict (28), Link_Risk (29) will rank near 0.0
  because they are zero in all training vectors. SHAP weight will be learned from
  real shadow-mode data collected after Phase A.2 deployment.
- Is_First_Seen (13) is constant 1.0 in training; XGBoost ignores it automatically.
