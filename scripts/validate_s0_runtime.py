import os
import sys
from pathlib import Path
import logging

logging.basicConfig(level=logging.INFO)
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from shield.engines.fusion_engine import FusionEngine
from shield.core.models import Evidence

def main():
    engine = FusionEngine()
    print("Expected Dim:", engine.expected_dim)
    print("Model Loaded:", engine.model_loaded)
    
    # Pass 30 features
    fv = [0.0] * 30
    fv[27] = 0.5 # QR_Risk
    fv[28] = 1.0 # Brand Conflict
    fv[29] = 0.8 # Link_Risk
    
    ev = []
    
    verdict = engine.analyze(fv, ev)
    print("Verdict:", verdict)
    
    shap_vals = engine.explain(fv, top_n=30)
    print("SHAP Explanations:", [s for s in shap_vals if s["value"] != 0])
    
    # Check specifically for the features we want:
    features_to_check = ["QR_Risk", "CrossModal_Brand_Conflict", "Link_Risk"]
    for f in features_to_check:
        val = next((s["value"] for s in shap_vals if s["name"] == f), None)
        print(f"SHAP for {f}: {val}")

if __name__ == "__main__":
    main()
