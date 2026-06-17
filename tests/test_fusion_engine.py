import pytest
from shield.engines.fusion_engine import FusionEngine

def test_fusion_engine_consistency():
    engine = FusionEngine()
    
    # NLP Phishing (idx 6) + TI URL (idx 3) -> High Consistency
    fv_high = [0.0] * 12
    fv_high[3] = 1.0
    fv_high[6] = 0.9
    assert engine._calculate_consistency(fv_high) == 1.0
    
    # TI URL (idx 3) + No NLP -> Medium Consistency
    fv_med = [0.0] * 12
    fv_med[3] = 1.0
    assert engine._calculate_consistency(fv_med) == 0.5
