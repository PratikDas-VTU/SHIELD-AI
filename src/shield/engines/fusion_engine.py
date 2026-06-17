import os
import json
import numpy as np
import logging
from typing import List, Any, Dict
from shield.core.models import Evidence, Verdict

logger = logging.getLogger(__name__)

class FusionEngine:
    def __init__(self, model_dir: str = "models/xgboost"):
        self.model_dir = model_dir
        
        # Load schema
        schema_path = "models/feature_schema.json"
        if os.path.exists(schema_path):
            with open(schema_path, "r") as f:
                schema = json.load(f)
            self.expected_dim = len(schema)
        else:
            self.expected_dim = 30
            
        config_path = os.path.join(model_dir, "model_config.json")
        model_path = os.path.join(model_dir, "xgb_model.json")
        
        try:
            with open(config_path, "r") as f:
                self.config = json.load(f)
            self.feature_names: List[str] = self.config.get("feature_names", [])

            import xgboost as xgb
            self.model = xgb.XGBClassifier()
            self.model.load_model(model_path)
            self.model_loaded = True
            logger.info("FusionEngine loaded XGBoost model and configuration successfully.")

            # Pre-load SHAP TreeExplainer (fast at inference time)
            try:
                import shap
                self.shap_explainer = shap.TreeExplainer(self.model)
                self.shap_available = True
                logger.info("FusionEngine SHAP TreeExplainer initialised.")
            except Exception as shap_err:
                logger.warning(f"SHAP not available: {shap_err}")
                self.shap_explainer = None
                self.shap_available = False
        except Exception as e:
            logger.warning(f"Failed to load XGBoost model or config: {e}")
            self.model_loaded = False
            self.shap_available = False
            self.shap_explainer = None
            self.feature_names = []
            self.config = {}
            
    def _validate_feature_vector(self, feature_vector: List[float]) -> np.ndarray:
        """ Validates vector length, handles NaNs natively, and enforces shape. """
        if len(feature_vector) != self.expected_dim:
            logger.error(f"Feature vector length mismatch. Expected {self.expected_dim}, got {len(feature_vector)}")
            if len(feature_vector) < self.expected_dim:
                feature_vector.extend([0.0] * (self.expected_dim - len(feature_vector)))
            else:
                feature_vector = feature_vector[:self.expected_dim]
                
        safe_vector = [0.0 if (v is None or np.isnan(v)) else float(v) for v in feature_vector]
        return np.array(safe_vector).reshape(1, -1)

    def analyze(self, feature_vector: List[float], evidence_list: List[Evidence]) -> Verdict:
        if not self.model_loaded:
            return Verdict(score=0.0, classification="Error", reason="XGBoost model not found")
            
        X_safe = self._validate_feature_vector(feature_vector)
        
        try:
            probs = self.model.predict_proba(X_safe)
            prediction_score = float(probs[0][1])
            
            thresholds = self.config.get("thresholds", {})
            suspicious_thresh = thresholds.get("suspicious", 0.5)
            malicious_thresh = thresholds.get("malicious", 0.9)
            
            if prediction_score >= malicious_thresh:
                classification = "Malicious"
            elif prediction_score >= suspicious_thresh:
                classification = "Suspicious"
            else:
                classification = "Clean"
                
            return Verdict(
                score=prediction_score,
                classification=classification,
                reason="XGBoost Fusion Inference"
            )
        except Exception as e:
            logger.error(f"Inference error: {e}")
            return Verdict(score=0.0, classification="Error", reason=str(e))

    def explain(self, feature_vector: List[float], top_n: int = 10) -> List[Dict[str, Any]]:
        """
        Returns a ranked list of SHAP feature contributions for the given vector.

        Each entry: {"name": <feature_name>, "value": <shap_value (float)>}
        Entries are sorted by absolute SHAP value descending (most impactful first).

        Falls back to a zero-sentinel list when SHAP or the model is unavailable
        so callers always receive a well-formed response.
        """
        if not self.model_loaded or not self.shap_available or not self.shap_explainer:
            names = self.feature_names or [f"feature_{i}" for i in range(self.expected_dim)]
            return [{"name": n, "value": 0.0} for n in names[:top_n]]

        try:
            X_safe = self._validate_feature_vector(list(feature_vector))
            shap_values = self.shap_explainer.shap_values(X_safe)

            # For binary XGBClassifier, shap_values is a 2-D array (1 x n_features).
            # Index [0] selects the single sample; take the positive-class values.
            if isinstance(shap_values, list):
                # Older SHAP returns [neg_class_arr, pos_class_arr]
                sv = shap_values[1][0] if len(shap_values) > 1 else shap_values[0][0]
            else:
                sv = shap_values[0]

            names = self.feature_names or [f"feature_{i}" for i in range(len(sv))]
            pairs = sorted(
                [{"name": names[i] if i < len(names) else f"feature_{i}",
                  "value": round(float(sv[i]), 6)} for i in range(len(sv))],
                key=lambda x: abs(x["value"]),
                reverse=True
            )
            return pairs[:top_n]
        except Exception as e:
            logger.error(f"SHAP explain failed: {e}")
            names = self.feature_names or [f"feature_{i}" for i in range(self.expected_dim)]
            return [{"name": n, "value": 0.0} for n in names[:top_n]]
