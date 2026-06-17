import os
import json
import logging
from typing import List, Optional
from shield.core.models import EmailDocument, Evidence

logger = logging.getLogger(__name__)

# Try to import sensor dependencies
try:
    from PIL import Image
    import io
    import fitz  # PyMuPDF
    import cv2
    import numpy as np
    SENSOR_AVAILABLE = True
except Exception as e:
    SENSOR_AVAILABLE = False
    logger.warning(f"VisualEngine dependencies missing or DLLs failed to load. Running in degraded mode. Error: {e}")

class VisualEngine:
    def __init__(self, artifacts_dir: str = "artifacts"):
        self.artifacts_dir = artifacts_dir
        self.sensor_available = SENSOR_AVAILABLE
        if not os.path.exists(self.artifacts_dir):
            os.makedirs(self.artifacts_dir, exist_ok=True)
            
        self.url_shorteners = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "adf.ly"]
        self.trusted_domains = ["shield.local", "microsoft.com", "google.com", "apple.com"]
        self.known_malicious = ["evil.com", "phish.com", "attacker.com"]
        
        # Phase 5B: Brand Knowledge Base
        self.bkb = {
            "microsoft": {"domains": ["microsoft.com", "office.com"], "logo_paths": ["data/bkb/microsoft_logo.png"]},
            "docusign": {"domains": ["docusign.com", "docusign.net"], "logo_paths": ["data/bkb/docusign_logo.png"]}
        }
        self.reference_descriptors = {}
        
        if SENSOR_AVAILABLE:
            self.qr_detector = cv2.QRCodeDetector()
            self.orb = cv2.ORB_create(nfeatures=500)
            self.matcher = cv2.BFMatcher(cv2.NORM_HAMMING, crossCheck=False)
            self._init_bkb()

    def _init_bkb(self):
        for brand, info in self.bkb.items():
            self.reference_descriptors[brand] = []
            for path in info["logo_paths"]:
                if os.path.exists(path):
                    img = cv2.imread(path, cv2.IMREAD_GRAYSCALE)
                    if img is not None:
                        _, des = self.orb.detectAndCompute(img, None)
                        if des is not None:
                            self.reference_descriptors[brand].append(des)
        
    def _match_logo(self, img_data: bytes) -> Optional[str]:
        if not SENSOR_AVAILABLE or not self.reference_descriptors:
            return None
        
        try:
            nparr = np.frombuffer(img_data, np.uint8)
            img = cv2.imdecode(nparr, cv2.IMREAD_GRAYSCALE)
            if img is None: return None
            
            _, des = self.orb.detectAndCompute(img, None)
            if des is None: return None
            
            # Lowe's ratio test
            best_brand = None
            max_good_matches = 0
            
            for brand, ref_des_list in self.reference_descriptors.items():
                for ref_des in ref_des_list:
                    matches = self.matcher.knnMatch(des, ref_des, k=2)
                    good = []
                    for m_n in matches:
                        if len(m_n) == 2:
                            m, n = m_n
                            if m.distance < 0.75 * n.distance:
                                good.append(m)
                                
                    if len(good) > max_good_matches and len(good) > 15: # Threshold
                        max_good_matches = len(good)
                        best_brand = brand
            
            return best_brand
        except Exception as e:
            logger.debug(f"Failed to match logo: {e}")
            return None

    def _score_url(self, url: str) -> float:
        url_lower = url.lower()
        
        # Filter noise from QR codes that aren't URLs
        if not (url_lower.startswith("http://") or url_lower.startswith("https://") or url_lower.startswith("www.")):
            return 0.0
            
        if any(m in url_lower for m in self.known_malicious): return 1.0
        if any(s in url_lower for s in self.url_shorteners): return 0.8
        if any(t in url_lower for t in self.trusted_domains): return 0.1
        
        # Graded risk model for unknown domains
        suspicious_keywords = ["login", "verify", "secure", "update", "account", "invoice", "payment"]
        free_hosts = ["firebaseapp.com", "herokuapp.com", "netlify.app", "vercel.app", "weebly.com", "wixsite.com"]
        
        score = 0.2 # Baseline for unknown
        if any(f in url_lower for f in free_hosts): score += 0.4
        if any(k in url_lower for k in suspicious_keywords): score += 0.2
        if url_lower.startswith("http://"): score += 0.1
        
        return min(0.95, score)

    def _scan_image(self, img_data: bytes) -> List[str]:
        if not SENSOR_AVAILABLE:
            return []
            
        try:
            nparr = np.frombuffer(img_data, np.uint8)
            img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
            if img is not None:
                val, pts, st_code = self.qr_detector.detectAndDecode(img)
                if val:
                    return [val]
        except Exception as e:
            logger.debug(f"Failed to scan image: {e}")
        return []

    def _extract_images_from_pdf(self, pdf_path: str) -> List[bytes]:
        images = []
        if not SENSOR_AVAILABLE or not os.path.exists(pdf_path):
            return images
            
        try:
            doc = fitz.open(pdf_path)
            for page_index in range(len(doc)):
                page = doc[page_index]
                image_list = page.get_images(full=True)
                for img_index, img in enumerate(image_list):
                    xref = img[0]
                    base_image = doc.extract_image(xref)
                    image_bytes = base_image["image"]
                    images.append(image_bytes)
        except Exception as e:
            logger.debug(f"Failed to extract images from PDF: {e}")
            
        return images

    def analyze(self, doc: EmailDocument) -> Evidence:
        if not SENSOR_AVAILABLE:
            return Evidence(
                engine="VisualEngine",
                score=0.0,
                confidence=0.0,
                rationale=["Dependencies missing, sensor unavailable."],
                raw_metrics={"Has_QR_Code": 0.0, "Quishing_Anomaly": 0.0, "Brand_Conflict_Score": 0.0},
                sensor_available=False
            )
            
        qr_urls = []
        detected_brands = set()
        
        for attachment in doc.attachments:
            if not os.path.exists(attachment.filename):
                continue
                
            ext = attachment.filename.lower().split('.')[-1]
            images_to_scan = []
            
            if ext in ['png', 'jpg', 'jpeg', 'gif']:
                try:
                    with open(attachment.filename, 'rb') as f:
                        images_to_scan.append(f.read())
                except Exception:
                    pass
            elif ext == 'pdf':
                images_to_scan.extend(self._extract_images_from_pdf(attachment.filename))
                
            for img in images_to_scan:
                urls = self._scan_image(img)
                qr_urls.extend(urls)
                
                # Phase 5B: Logo Detection
                brand = self._match_logo(img)
                if brand:
                    detected_brands.add(brand)
                    
        has_qr = 1.0 if len(qr_urls) > 0 else 0.0
        quishing_anomaly = 0.0
        
        if has_qr > 0:
            scores = [self._score_url(u) for u in qr_urls]
            quishing_anomaly = max(scores) if scores else 0.0
            
            artifact_path = os.path.join(self.artifacts_dir, f"{doc.id}_qr.json")
            try:
                with open(artifact_path, "w") as f:
                    json.dump({"document_id": doc.id, "extracted_qrs": qr_urls, "anomaly_score": quishing_anomaly}, f)
            except Exception as e:
                pass

        # Calculate Brand Conflict
        brand_conflict = 0.0
        sender_domain = doc.sender_domain.lower() if doc.sender_domain else ""
        
        for brand in detected_brands:
            authorized_domains = self.bkb.get(brand, {}).get("domains", [])
            if sender_domain not in authorized_domains:
                brand_conflict = 1.0
                break
                
        if detected_brands:
            artifact_path = os.path.join(self.artifacts_dir, f"{doc.id}_visual.json")
            try:
                with open(artifact_path, "w") as f:
                    json.dump({"document_id": doc.id, "detected_brands": list(detected_brands), "conflict_score": brand_conflict}, f)
            except Exception:
                pass

        rationale = []
        if has_qr > 0:
            rationale.append(f"Found {len(qr_urls)} QR code(s).")
            rationale.append(f"Max URL anomaly score: {quishing_anomaly:.2f}")
        if detected_brands:
            rationale.append(f"Detected logos: {list(detected_brands)}")
            if brand_conflict > 0:
                rationale.append(f"Brand Conflict! Sender {sender_domain} is not authorized for {list(detected_brands)}.")

        final_score = max(quishing_anomaly, brand_conflict)

        return Evidence(
            engine="VisualEngine",
            score=final_score,
            confidence=0.9 if (has_qr > 0 or detected_brands) else 1.0,
            rationale=rationale,
            raw_metrics={"Has_QR_Code": has_qr, "Quishing_Anomaly": quishing_anomaly, "Brand_Conflict_Score": brand_conflict},
            sensor_available=True
        )
