import os
import json
import logging
from pathlib import Path
import numpy as np
import pandas as pd
from typing import Tuple
import xgboost as xgb
from sklearn.metrics import precision_recall_curve, f1_score, roc_auc_score, average_precision_score

logger = logging.getLogger(__name__)

class XGBoostTrainer:
    def __init__(self):
        schema_path = "models/feature_schema.json"
        if os.path.exists(schema_path):
            with open(schema_path, "r") as f:
                schema = json.load(f)
            self.feature_names = [item["name"] for item in sorted(schema, key=lambda x: x["index"])]
        else:
            self.feature_names = [
                "Auth_SPF_Fail", "Auth_DKIM_Fail", "Brand_Mismatch",
                "TI_URL_Hit", "TI_IP_Score", "NLP_Ham", "NLP_Phishing",
                "NLP_Fraud", "Num_Attachments", "Num_URLs", "Auth_DMARC_Fail", "Sender_Age",
                "Graph_Trust", "Is_First_Seen", "Reply_Chain_Verified", "Days_Since_Last_Seen", "Freq_Score",
                "Time_Anomaly", "Volume_Anomaly", "Attachment_Anomaly", "Geo_Device_Anomaly", "Baseline_Confidence",
                "Has_Financial_Data", "Account_Change_Anomaly", "Beneficiary_Mismatch_Anomaly", "OCR_Fallback_Required", "Vendor_Financial_Confidence"
            ]

    def load_dataset(self, data_path: str) -> pd.DataFrame:
        if not os.path.exists(data_path):
            logger.warning(f"Dataset {data_path} not found. Returning empty dataframe.")
            return pd.DataFrame(columns=self.feature_names + ["label", "timestamp"])
        
        df = pd.read_csv(data_path)
        if "timestamp" not in df.columns:
            logger.warning("No timestamp column found. Adding sequential timestamps to preserve temporal integrity.")
            df["timestamp"] = range(len(df))
        return df

    def temporal_train_test_split(self, df: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        """ Strict Temporal Splitting: Oldest 70% Train, Next 15% Val, Newest 15% Test """
        df_sorted = df.sort_values('timestamp')
        n = len(df_sorted)
        
        train_end = int(n * 0.7)
        val_end = int(n * 0.85)
        
        train = df_sorted.iloc[:train_end]
        val = df_sorted.iloc[train_end:val_end]
        test = df_sorted.iloc[val_end:]
        
        if train['timestamp'].max() > test['timestamp'].min():
            logger.warning("Data leakage warning! Train set contains timestamps newer than Test set.")
            
        return (
            train[self.feature_names].values, train["label"].values,
            val[self.feature_names].values, val["label"].values,
            test[self.feature_names].values, test["label"].values
        )

    def optimize_thresholds(self, y_val, probs):
        precisions, recalls, thresholds = precision_recall_curve(y_val, probs)
        
        f1_scores = 2 * (precisions * recalls) / (precisions + recalls + 1e-9)
        best_f1_idx = np.argmax(f1_scores)
        suspicious_thresh = thresholds[best_f1_idx] if best_f1_idx < len(thresholds) else 0.5
        
        # High precision threshold for malicious
        high_prec_idx = np.where(precisions >= 0.95)[0]
        if len(high_prec_idx) > 0 and high_prec_idx[0] < len(thresholds):
            malicious_thresh = thresholds[high_prec_idx[0]]
        else:
            malicious_thresh = suspicious_thresh + (1.0 - suspicious_thresh) / 2.0
            
        # Ensure malicious is strictly greater than suspicious
        if malicious_thresh <= suspicious_thresh:
            malicious_thresh = suspicious_thresh + 0.1
            
        return float(suspicious_thresh), float(malicious_thresh)

    def train_model(self, dataset_path: str, output_dir: str):
        out_path = Path(output_dir)
        out_path.mkdir(exist_ok=True, parents=True)
        df = self.load_dataset(dataset_path)
        
        if df.empty:
            logger.error("Dataset empty. Cannot train.")
            return

        class_counts = df["label"].value_counts().to_dict()
        logger.info(f"Class Balance: {class_counts}")

        X_train, y_train, X_val, y_val, X_test, y_test = self.temporal_train_test_split(df)
        logger.info(f"Temporal Split complete. Train: {len(X_train)}, Val: {len(X_val)}, Test: {len(X_test)}")
        
        num_neg = np.sum(y_train == 0)
        num_pos = np.sum(y_train == 1)
        scale_pos_weight = num_neg / num_pos if num_pos > 0 else 1.0
        
        model = xgb.XGBClassifier(
            use_label_encoder=False,
            eval_metric='logloss',
            scale_pos_weight=scale_pos_weight,
            n_estimators=200,
            learning_rate=0.05,
            max_depth=6,
            subsample=0.8,
            colsample_bytree=0.8,
            early_stopping_rounds=15
        )
        
        logger.info("Training XGBoost model...")
        model.fit(
            X_train, y_train,
            eval_set=[(X_val, y_val)],
            verbose=False
        )
        
        logger.info("Evaluating on Validation Set for Threshold Optimization...")
        val_probs = model.predict_proba(X_val)[:, 1]
        suspicious_thresh, malicious_thresh = self.optimize_thresholds(y_val, val_probs)
        logger.info(f"Optimized Thresholds -> Suspicious: {suspicious_thresh:.4f}, Malicious: {malicious_thresh:.4f}")
        
        logger.info("Evaluating on Test Set...")
        test_probs = model.predict_proba(X_test)[:, 1]
        test_auc = roc_auc_score(y_test, test_probs) if len(np.unique(y_test)) > 1 else 0.0
        test_pr_auc = average_precision_score(y_test, test_probs) if len(np.unique(y_test)) > 1 else 0.0
        
        model_path = out_path / "xgb_model.json"
        config_path = out_path / "model_config.json"
        
        model.save_model(model_path)
        
        config = {
            "feature_names": self.feature_names,
            "thresholds": {
                "suspicious": suspicious_thresh,
                "malicious": malicious_thresh
            },
            "metrics": {
                "test_roc_auc": test_auc,
                "test_pr_auc": test_pr_auc
            }
        }
        
        with open(config_path, "w") as f:
            json.dump(config, f, indent=4)
            
        logger.info(f"Model saved to {model_path}")
        logger.info(f"Config saved to {config_path}")

if __name__ == "__main__":
    trainer = XGBoostTrainer()
    trainer.train_model("data/features.csv", "models/xgboost")
