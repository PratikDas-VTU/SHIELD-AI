import os
import logging
from shield.core.models import EmailDocument, Evidence
try:
    from transformers import pipeline
except ImportError:
    pipeline = None

logger = logging.getLogger(__name__)

class NLPEngine:
    def __init__(self, model_dir: str = "models/shield_distilbert"):
        self.model_loaded = False
        try:
            # We check if the local safetensors model exists
            if pipeline and os.path.exists(model_dir):
                self.classifier = pipeline("text-classification", model=model_dir, top_k=1)
                self.model_loaded = True
                logger.info("Loaded local fine-tuned DistilBERT model.")
            elif pipeline:
                # Fallback to zero-shot if the custom model isn't built yet
                self.classifier = pipeline("zero-shot-classification", model="cross-encoder/nli-distilroberta-base")
                self.model_loaded = True
                logger.info("Local model not found. Loaded zero-shot fallback.")
                
        except Exception as e:
            logger.error(f"Failed to load NLP model: {e}")

    def analyze(self, doc: EmailDocument) -> Evidence:
        if not self.model_loaded:
            return Evidence(engine="NLPEngine", score=0.0, confidence=0.0, rationale=["NLP engine offline"])
            
        if not doc.body_text or len(doc.body_text.strip()) == 0:
            return Evidence(engine="NLPEngine", score=0.0, confidence=1.0, rationale=["Empty body text"])
            
        text_to_analyze = doc.body_text[:2000]
        
        try:
            # Check if using zero-shot pipeline
            if getattr(self.classifier, "task", "") == "zero-shot-classification":
                result = self.classifier(text_to_analyze, candidate_labels=["Ham", "Phishing", "Fraud"])
                top_label = result['labels'][0]
                top_score = result['scores'][0]
            else:
                result = self.classifier(text_to_analyze)
                if isinstance(result, list) and 'label' in result[0]:
                    top_label = result[0]['label']
                    top_score = result[0]['score']
                else:
                    top_label = result['labels'][0]
                    top_score = result['scores'][0]
            
            if top_label != "Ham" and top_score > 0.6:
                return Evidence(
                    engine="NLPEngine",
                    score=float(top_score),
                    confidence=0.9,
                    rationale=[f"Detected '{top_label}' intent (Confidence: {top_score*100:.1f}%)"]
                )
                
            return Evidence(
                engine="NLPEngine",
                score=0.0,
                confidence=1.0,
                rationale=["Text classified as Ham"]
            )
        except Exception as e:
            logger.error(f"NLP inference failed: {e}")
            return Evidence(engine="NLPEngine", score=0.0, confidence=0.0, rationale=["Inference failed"])
