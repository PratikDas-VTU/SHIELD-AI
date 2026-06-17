import os
import sys
import json
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score, roc_auc_score, average_precision_score
import xgboost as xgb

sys.path.append(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'src'))

def print_header(title):
    print(f"\n{'='*60}")
    print(f" {title}")
    print(f"{'='*60}")

def compute_metrics(y_true, y_prob, threshold):
    y_pred = (y_prob >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    if cm.shape == (2, 2):
        tn, fp, fn, tp = cm.ravel()
    else:
        tn, fp, fn, tp = 0, 0, 0, 0 # fallback
        
    precision = precision_score(y_true, y_pred, zero_division=0)
    recall = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    
    return tn, fp, fn, tp, precision, recall, f1

def run_audit():
    # Load features and config
    df_main = pd.read_csv("data/features.csv")
    df_holdout = pd.read_csv("data/holdout_features.csv")
    
    with open("models/feature_schema.json", "r") as f:
        schema = json.load(f)
    feature_cols = [item["name"] for item in sorted(schema, key=lambda x: x["index"])]
    
    with open("models/xgboost/model_config.json", "r") as f:
        config = json.load(f)
    
    malicious_threshold = config.get("malicious_threshold", 0.5)
    
    # Load Model
    model = xgb.XGBClassifier()
    model.load_model("models/xgboost/xgb_model.json")
    
    # 1. Full Holdout Confusion Matrix
    print_header("1. Full Holdout Confusion Matrix")
    X_holdout = df_holdout[feature_cols].values
    y_holdout = df_holdout["label"].values
    
    y_prob_holdout = model.predict_proba(X_holdout)[:, 1]
    tn, fp, fn, tp, _, _, _ = compute_metrics(y_holdout, y_prob_holdout, malicious_threshold)
    print(f"Threshold used: {malicious_threshold:.4f}")
    print(f"  True Negatives (TN): {tn}")
    print(f"  False Positives (FP): {fp}")
    print(f"  False Negatives (FN): {fn}")
    print(f"  True Positives (TP): {tp}")
    
    # 2. Threshold Sensitivity Analysis
    print_header("2. Threshold Sensitivity Analysis")
    thresholds = [0.2, 0.3, 0.4, 0.5, 0.6, 0.7]
    print(f"{'Threshold':<10} | {'Precision':<10} | {'Recall':<10} | {'F1 Score':<10}")
    print("-" * 50)
    for t in thresholds:
        _, _, _, _, prec, rec, f1 = compute_metrics(y_holdout, y_prob_holdout, t)
        print(f"{t:<10.1f} | {prec:<10.4f} | {rec:<10.4f} | {f1:<10.4f}")
        
    # Combine datasets for further analysis
    df_all = pd.concat([df_main, df_holdout], ignore_index=True)
    
    # 3. Cross-Dataset Validation
    print_header("3. Cross-Dataset Validation")
    datasets = df_all["source_dataset"].unique()
    
    if len(datasets) >= 2:
        for train_ds in datasets:
            for test_ds in datasets:
                if train_ds == test_ds:
                    continue
                
                print(f"Training on: {train_ds} | Testing on: {test_ds}")
                df_train = df_all[df_all["source_dataset"] == train_ds]
                df_test = df_all[df_all["source_dataset"] == test_ds]
                
                X_tr = df_train[feature_cols].values
                y_tr = df_train["label"].values
                X_te = df_test[feature_cols].values
                y_te = df_test["label"].values
                
                if len(np.unique(y_tr)) < 2:
                    print("  -> SKIPPED: Training dataset only contains 1 class.\n")
                    continue
                    
                # Train small model
                scale_pos_weight = (len(y_tr) - sum(y_tr)) / sum(y_tr) if sum(y_tr) > 0 else 1.0
                clf = xgb.XGBClassifier(
                    n_estimators=100, max_depth=4, learning_rate=0.1, 
                    scale_pos_weight=scale_pos_weight, eval_metric="logloss"
                )
                
                # We need validation data for early stopping to avoid warning. We'll just split train.
                from sklearn.model_selection import train_test_split
                if len(X_tr) > 10 and sum(y_tr) > 0 and (len(y_tr)-sum(y_tr)) > 0:
                    try:
                        X_tr_s, X_val_s, y_tr_s, y_val_s = train_test_split(X_tr, y_tr, test_size=0.2, random_state=42)
                        clf.fit(X_tr_s, y_tr_s, eval_set=[(X_val_s, y_val_s)], verbose=False)
                    except:
                        clf.fit(X_tr, y_tr, verbose=False)
                else:
                    clf.fit(X_tr, y_tr, verbose=False)
                    
                y_prob_te = clf.predict_proba(X_te)[:, 1]
                
                try:
                    roc = roc_auc_score(y_te, y_prob_te)
                    pr = average_precision_score(y_te, y_prob_te)
                except ValueError:
                    roc = 0.0
                    pr = 0.0
                print(f"  -> ROC-AUC: {roc:.4f} | PR-AUC: {pr:.4f}\n")
    else:
        print("Not enough diverse datasets found for cross-dataset validation.")
        
    # 4. Feature Coverage Separately
    print_header("4. Feature Coverage by Dataset")
    for ds in datasets:
        print(f"--- {ds} ---")
        df_ds = df_all[df_all["source_dataset"] == ds]
        print(f"  Size: {len(df_ds)}")
        for col in feature_cols:
            series = df_ds[col]
            cov = (series != 0.0).sum() / len(df_ds) * 100
            if cov > 0:
                print(f"  {col:<30} | {cov:>6.2f}%")
        print()
        
    # 5. Feature Dependency Report (Ablation)
    print_header("5. Feature Dependency Report (Ablation Study)")
    
    # Train baseline on all
    X_train = df_main[feature_cols].values
    y_train = df_main["label"].values
    
    scale_pos_weight = (len(y_train) - sum(y_train)) / sum(y_train) if sum(y_train) > 0 else 1.0
    
    def train_and_eval(X_tr, X_te, name):
        clf = xgb.XGBClassifier(
            n_estimators=100, max_depth=4, learning_rate=0.1, 
            scale_pos_weight=scale_pos_weight, eval_metric="logloss"
        )
        # 10% validation
        from sklearn.model_selection import train_test_split
        X_tr_s, X_val_s, y_tr_s, y_val_s = train_test_split(X_tr, y_train, test_size=0.1, random_state=42)
        clf.fit(X_tr_s, y_tr_s, eval_set=[(X_val_s, y_val_s)], verbose=False)
        y_prob = clf.predict_proba(X_te)[:, 1]
        try:
            roc = roc_auc_score(y_holdout, y_prob)
            pr = average_precision_score(y_holdout, y_prob)
        except ValueError:
            roc = 0.0; pr = 0.0
        print(f"  {name:<30} | ROC-AUC: {roc:.4f} | PR-AUC: {pr:.4f}")
        return roc
        
    baseline_roc = train_and_eval(X_train, X_holdout, "Baseline (All Features)")
    
    # Remove Baseline_Confidence (index 21)
    bc_idx = feature_cols.index("Baseline_Confidence")
    X_tr_no_bc = np.delete(X_train, bc_idx, axis=1)
    X_te_no_bc = np.delete(X_holdout, bc_idx, axis=1)
    train_and_eval(X_tr_no_bc, X_te_no_bc, "Without Baseline_Confidence")
    
    # Remove Num_URLs (index 9)
    nu_idx = feature_cols.index("Num_URLs")
    X_tr_no_nu = np.delete(X_train, nu_idx, axis=1)
    X_te_no_nu = np.delete(X_holdout, nu_idx, axis=1)
    train_and_eval(X_tr_no_nu, X_te_no_nu, "Without Num_URLs")
    
    # Remove all NLP features (indices 5, 6, 7)
    nlp_indices = [feature_cols.index("NLP_Ham"), feature_cols.index("NLP_Phishing"), feature_cols.index("NLP_Fraud")]
    X_tr_no_nlp = np.delete(X_train, nlp_indices, axis=1)
    X_te_no_nlp = np.delete(X_holdout, nlp_indices, axis=1)
    train_and_eval(X_tr_no_nlp, X_te_no_nlp, "Without All NLP Features")
    
    print("\nEnd of Generalization Audit.")

if __name__ == "__main__":
    run_audit()
