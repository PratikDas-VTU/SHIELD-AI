import os
from typing import List, Optional
from shield.core.models import EmailDocument, Evidence, Verdict, AnalysisResult
from shield.engines.auth_engine import AuthEngine
from shield.engines.brand_engine import BrandEngine
from shield.engines.threat_intel_engine import ThreatIntelEngine
from shield.engines.nlp_engine import NLPEngine
from shield.engines.fusion_engine import FusionEngine
from shield.engines.relationship_engine import RelationshipEngine
from shield.engines.behavioral_engine import BehavioralEngine
from shield.engines.invoice_intelligence_engine import InvoiceIntelligenceEngine
from shield.engines.visual_engine import VisualEngine
from shield.engines.detonation_engine import DetonationEngine
try:
    from shield.core.telemetry import SENSOR_AVAILABILITY, FEATURE_COVERAGE_RATE, FEATURE_VARIANCE
    TELEMETRY_ENABLED = True
except ImportError:
    TELEMETRY_ENABLED = False

# B.3: Fusion mode — 'shadow' uses fallback as primary and XGBoost as shadow comparison.
# Set to 'active' once the retrained 30-feature model passes acceptance criteria.
FUSION_MODE = os.environ.get("SHIELD_FUSION_MODE", "shadow")
class Pipeline:
    def __init__(self):
        self.auth_engine = AuthEngine()
        self.brand_engine = BrandEngine()
        api_key = os.environ.get("ABUSEIPDB_API_KEY")
        self.ti_engine = ThreatIntelEngine(abuseipdb_api_key=api_key)
        self.nlp_engine = NLPEngine()
        self.fusion_engine = FusionEngine()
        self.rie_engine = RelationshipEngine()
        self.bie_engine = BehavioralEngine()
        self.iie_engine = InvoiceIntelligenceEngine()
        
        self.enable_qr_scan = os.environ.get("SHIELD_ENABLE_QR_SCAN", "true").lower() == "true"
        if self.enable_qr_scan:
            self.visual_engine = VisualEngine()
            
        self.detonation_engine = DetonationEngine()

    def run(self, doc: EmailDocument, filename: str, async_enrichment: dict = None) -> AnalysisResult:
        all_evidence: List[Evidence] = []
        feature_vector = [0.0] * 30

        # 1. Parsing Stats
        feature_vector[8] = float(doc.statistics.num_attachments)
        feature_vector[9] = float(doc.statistics.num_urls)

        # B.0.1 FIX: Pre-initialise visual_ev so features 27/28 are always safe to read,
        # regardless of whether SHIELD_ENABLE_QR_SCAN is true or false.
        visual_ev = Evidence(
            engine="VisualEngine",
            score=0.0,
            confidence=0.0,
            rationale=["QR scan disabled"],
            raw_metrics={"Has_QR_Code": 0.0, "Quishing_Anomaly": 0.0, "Brand_Conflict_Score": 0.0},
            sensor_available=False
        )

        # Phase 5A/B: Visual Engine (overwrites sentinel when scan is enabled)
        if self.enable_qr_scan:
            visual_ev = self.visual_engine.analyze(doc)
            all_evidence.append(visual_ev)

        # Phase 5C: Detonation Engine (Tier 1 Async Dispatch)
        det_ev = self.detonation_engine.analyze(doc)
        all_evidence.append(det_ev)
        
        # 2. Auth Engine
        auth_ev = self.auth_engine.analyze(doc)
        all_evidence.append(auth_ev)
        feature_vector[0] = 1.0 if doc.auth_results.spf in ['fail', 'softfail'] else 0.0
        feature_vector[1] = 1.0 if doc.auth_results.dkim == 'fail' else 0.0
        feature_vector[10] = 1.0 if doc.auth_results.dmarc == 'fail' else 0.0
        
        # 3. Brand Engine
        brand_ev = self.brand_engine.analyze(doc)
        if brand_ev.score > 0:
            all_evidence.append(brand_ev)
            feature_vector[2] = brand_ev.confidence
            
        # 4. Threat Intel (URL)
        ti_url_ev = self.ti_engine.analyze_fast(doc)
        if ti_url_ev.score > 0:
            all_evidence.append(ti_url_ev)
            feature_vector[3] = 1.0
            
        # 5. Gated Threat Intel (IP)
        if feature_vector[0] > 0 or feature_vector[1] > 0 or feature_vector[2] > 0 or feature_vector[3] > 0:
            ti_ip_ev = self.ti_engine.analyze_gated(doc)
            if ti_ip_ev:
                all_evidence.append(ti_ip_ev)
                feature_vector[4] = ti_ip_ev.score
                
        # 6. NLP Engine
        nlp_ev = self.nlp_engine.analyze(doc)
        all_evidence.append(nlp_ev)
        rationale_str = str(nlp_ev.rationale)
        if "Phishing" in rationale_str and nlp_ev.score > 0:
            feature_vector[6] = nlp_ev.score
        elif ("Fraud" in rationale_str or "BEC" in rationale_str) and nlp_ev.score > 0:
            feature_vector[7] = nlp_ev.score
        elif "Ham" in rationale_str:
            feature_vector[5] = nlp_ev.confidence if nlp_ev.confidence > 0 else 1.0
            
        # 6b. Sender Age (Feature 11) - Missing External Lookup
        feature_vector[11] = 0.0
                
        # 7. Phase 4A Relationship Engine
        rie_ev = self.rie_engine.analyze(doc)
        all_evidence.append(rie_ev)
        rm = rie_ev.raw_metrics
        feature_vector[12] = rm.get("trust_score", 0.0)
        feature_vector[13] = rm.get("is_first_seen", 1.0)
        feature_vector[14] = rm.get("reply_chain_verified", 0.0)
        feature_vector[15] = rm.get("days_since_last_seen", 0.0)
        feature_vector[16] = rm.get("freq_score", 0.0)

        # 8. Phase 4B Behavioral Intelligence Engine
        bie_ev = self.bie_engine.analyze(doc)
        all_evidence.append(bie_ev)
        brm = bie_ev.raw_metrics
        feature_vector[17] = brm.get("time_anomaly", 0.0)
        feature_vector[18] = brm.get("volume_anomaly", 0.0)
        feature_vector[19] = brm.get("attachment_anomaly", 0.0)
        feature_vector[20] = brm.get("geo_device_anomaly", 0.0)
        feature_vector[21] = brm.get("baseline_confidence", 0.0)

        # 9. Phase 4C Invoice Intelligence Engine (Pre-eval)
        iie_ev = self.iie_engine.analyze(doc, is_clean_verdict=False)
        all_evidence.append(iie_ev)
        irm = iie_ev.raw_metrics
        feature_vector[22] = irm.get("has_financial_data", 0.0)
        feature_vector[23] = irm.get("account_change_anomaly", 0.0)
        feature_vector[24] = irm.get("beneficiary_mismatch_anomaly", 0.0)
        feature_vector[25] = irm.get("ocr_fallback_required", 0.0)
        feature_vector[26] = irm.get("vendor_financial_confidence", 0.0)
        
        # Phase 5D: Hierarchical Macro-Features
        # 27: QR_Risk
        feature_vector[27] = visual_ev.raw_metrics.get("Quishing_Anomaly", 0.0) if self.enable_qr_scan else 0.0
        
        # 28: CrossModal_Brand_Conflict
        # As per design, directly maps Brand_Conflict_Score without Auth_SPF_Fail requirement
        feature_vector[28] = visual_ev.raw_metrics.get("Brand_Conflict_Score", 0.0) if self.enable_qr_scan else 0.0
        
        # 29: Link_Risk (Asynchronous Enrichment)
        if async_enrichment:
            # Map Detonation Worker results into the vector
            risk = async_enrichment.get("max_risk", 0.0)
            feature_vector[29] = float(risk)
        else:
            feature_vector[29] = 0.0
        
        # 10. Dual-path Fusion: fallback is primary during B.3 shadow window.
        fallback_verdict = self._fallback_compute_verdict(all_evidence)
        xgboost_verdict = self.fusion_engine.analyze(feature_vector, all_evidence)

        if FUSION_MODE == "active" and xgboost_verdict.classification != "Error":
            # Production path: XGBoost drives final verdict.
            verdict = xgboost_verdict
        else:
            # Shadow / stabilisation path: fallback drives final verdict;
            # XGBoost result is stored for comparison only.
            verdict = fallback_verdict
            if xgboost_verdict.classification == "Error":
                xgboost_verdict = Verdict(
                    score=0.0, classification="Error", reason="XGBoost inference failed"
                )

        # 11. Post-eval Learning Loop for Trust-Gated Baselines
        if verdict.classification == "Clean":
            self.iie_engine.analyze(doc, is_clean_verdict=True)
        
        
        if TELEMETRY_ENABLED:
            # Telemetry for Sensor Availability
            SENSOR_AVAILABILITY.labels(engine='visual').set(1 if self.enable_qr_scan and self.visual_engine.sensor_available else 0)
            
            # Telemetry for Feature Coverage & Variance
            populated_features = sum(1 for f in feature_vector if f > 0.0)
            coverage_rate = populated_features / len(feature_vector)
            FEATURE_COVERAGE_RATE.labels(feature_group='fusion_30').set(coverage_rate)
            
            FEATURE_VARIANCE.labels(feature_name='QR_Risk').observe(feature_vector[27])
            FEATURE_VARIANCE.labels(feature_name='CrossModal_Brand_Conflict').observe(feature_vector[28])
            FEATURE_VARIANCE.labels(feature_name='Link_Risk').observe(feature_vector[29])
            
        return AnalysisResult(
            file=filename,
            document_id=doc.id,
            evidence=all_evidence,
            verdict=verdict,
            feature_vector=feature_vector,
            fallback_verdict=fallback_verdict,
            xgboost_verdict=xgboost_verdict,
        )
        
    def _fallback_compute_verdict(self, evidence_list: List[Evidence]) -> Verdict:
        total_score = sum(e.score for e in evidence_list)
        if total_score >= 1.5:
            classification = "Malicious"
            reason = "Multiple high-confidence engines triggered (Fallback Rules)"
        elif total_score >= 0.5:
            classification = "Suspicious"
            reason = "One or more engines flagged anomalies (Fallback Rules)"
        else:
            classification = "Clean"
            reason = "Passed all checks (Fallback Rules)"
        return Verdict(score=min(1.0, total_score / 3.0), classification=classification, reason=reason)
