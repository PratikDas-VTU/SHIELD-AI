import os
import json
import logging
import numpy as np
import pandas as pd
import xgboost as xgb
import shap
from sklearn.metrics import precision_score, recall_score, f1_score, roc_auc_score, average_precision_score, confusion_matrix

logging.basicConfig(level=logging.INFO, format='%(message)s')
logger = logging.getLogger(__name__)

def main():
    print("=" * 60)
    print(" SHIELD ML VALIDATION AUDIT REPORT")
    print("=" * 60)
    
    # Load Schema
    schema_path = "models/feature_schema.json"
    if not os.path.exists(schema_path):
        logger.error("Feature schema not found.")
        return
    with open(schema_path, "r") as f:
        schema = json.load(f)
    feature_names = [item["name"] for item in sorted(schema, key=lambda x: x["index"])]
    
    # Load Model and Config
    model_dir = "models/xgboost"
    model_path = os.path.join(model_dir, "xgb_model.json")
    config_path = os.path.join(model_dir, "model_config.json")
    
    if not os.path.exists(model_path) or not os.path.exists(config_path):
        logger.error("Model or config not found. Please train the model first.")
        return
        
    model = xgb.XGBClassifier()
    model.load_model(model_path)
    
    with open(config_path, "r") as f:
        config = json.load(f)
        
    suspicious_thresh = config.get("thresholds", {}).get("suspicious", 0.5)
    malicious_thresh = config.get("thresholds", {}).get("malicious", 0.9)
    test_roc_auc = config.get("metrics", {}).get("test_roc_auc", 0.0)
    test_pr_auc = config.get("metrics", {}).get("test_pr_auc", 0.0)
    
    print("\n--- 1. Dataset & Class Balance ---")
    holdout_path = "data/holdout_features.csv"
    train_path = "data/features.csv"
    
    try:
        df_train = pd.read_csv(train_path)
        df_holdout = pd.read_csv(holdout_path)
    except Exception as e:
        logger.error(f"Failed to load datasets: {e}")
        return
        
    print(f"Main Dataset Size: {len(df_train)}")
    print(f"Main Dataset Class Balance: {df_train['label'].value_counts().to_dict()}")
    print(f"Holdout Dataset Size: {len(df_holdout)}")
    print(f"Holdout Dataset Class Balance: {df_holdout['label'].value_counts().to_dict()}")
    
    print("\n--- 2. Feature Coverage Report (Holdout) ---")
    X_holdout = df_holdout[feature_names].values
    y_holdout = df_holdout['label'].values
    
    coverage = (X_holdout != 0).mean(axis=0)
    missing = np.isnan(X_holdout).sum(axis=0)
    
    for i, name in enumerate(feature_names):
        print(f"  {name:30} | Coverage: {coverage[i]*100:>5.1f}% | Missing: {missing[i]}")
        
    print("\n--- 3. Validation Metrics ---")
    print("Metrics derived from Temporal Test Split during training:")
    print(f"  Test ROC-AUC: {test_roc_auc:.4f}")
    print(f"  Test PR-AUC:  {test_pr_auc:.4f}")
    print(f"  Suspicious Threshold: {suspicious_thresh:.4f}")
    print(f"  Malicious Threshold:  {malicious_thresh:.4f}")
    
    print("\n--- 4. Holdout Metrics ---")
    probs = model.predict_proba(X_holdout)[:, 1]
    
    # Evaluate at suspicious threshold
    preds = (probs >= suspicious_thresh).astype(int)
    
    if len(np.unique(y_holdout)) > 1:
        roc_auc = roc_auc_score(y_holdout, probs)
        pr_auc = average_precision_score(y_holdout, probs)
    else:
        roc_auc = 0.0
        pr_auc = 0.0
        
    prec = precision_score(y_holdout, preds, zero_division=0)
    rec = recall_score(y_holdout, preds, zero_division=0)
    f1 = f1_score(y_holdout, preds, zero_division=0)
    cm = confusion_matrix(y_holdout, preds)
    
    print(f"  ROC-AUC:   {roc_auc:.4f}")
    print(f"  PR-AUC:    {pr_auc:.4f}")
    print(f"  Precision: {prec:.4f}")
    print(f"  Recall:    {rec:.4f}")
    print(f"  F1 Score:  {f1:.4f}")
    print("  Confusion Matrix:")
    print(f"    TN: {cm[0][0]:<5} FP: {cm[0][1] if cm.shape[1]>1 else 0}")
    print(f"    FN: {cm[1][0] if cm.shape[0]>1 else 0:<5} TP: {cm[1][1] if cm.shape == (2,2) else 0}")
    
    print("\n--- 5. SHAP Feature Importance Ranking ---")
    # Take a sample for SHAP to avoid extreme slow down
    sample_size = min(500, len(X_holdout))
    np.random.seed(42)
    idx = np.random.choice(len(X_holdout), sample_size, replace=False)
    X_sample = X_holdout[idx]
    
    explainer = shap.TreeExplainer(model)
    shap_values = explainer.shap_values(X_sample)
    
    mean_abs_shap = np.abs(shap_values).mean(axis=0)
    ranking = np.argsort(mean_abs_shap)[::-1]
    
    for rank, i in enumerate(ranking):
        name = feature_names[i]
        imp = mean_abs_shap[i]
        status = ""
        if imp < 1e-6:
            status = "(Dead Feature)"
        print(f"  {rank+1:2d}. {name:30} | SHAP: {imp:.4f} {status}")
        
    print("\n--- 6. Fusion vs NLP Baseline Benchmark ---")
    # NLP-only baseline: Use NLP_Phishing (index 6) + NLP_Fraud (index 7) max as probability
    idx_phish = feature_names.index("NLP_Phishing")
    idx_fraud = feature_names.index("NLP_Fraud")
    
    nlp_probs = np.maximum(X_holdout[:, idx_phish], X_holdout[:, idx_fraud])
    
    if len(np.unique(y_holdout)) > 1:
        nlp_roc_auc = roc_auc_score(y_holdout, nlp_probs)
        nlp_pr_auc = average_precision_score(y_holdout, nlp_probs)
    else:
        nlp_roc_auc = 0.0
        nlp_pr_auc = 0.0
        
    print(f"  Fusion ROC-AUC: {roc_auc:.4f}  vs  NLP-Only ROC-AUC: {nlp_roc_auc:.4f}")
    print(f"  Fusion PR-AUC:  {pr_auc:.4f}  vs  NLP-Only PR-AUC:  {nlp_pr_auc:.4f}")
    if roc_auc > nlp_roc_auc:
        print("  => FUSION ENGINE OUTPERFORMS NLP BASELINE")
    else:
        print("  => NLP BASELINE OUTPERFORMS/EQUALS FUSION ENGINE")
        
    print("=" * 60)

if __name__ == "__main__":
    main()
