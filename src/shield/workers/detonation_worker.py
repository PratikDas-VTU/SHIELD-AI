import os
import json
import logging
import time

try:
    import requests
    from bs4 import BeautifulSoup
    import numpy as np
    import cv2
    WORKER_AVAILABLE = True
except Exception as e:
    WORKER_AVAILABLE = False
    logging.warning(f"DetonationWorker dependencies missing. Error: {e}")

class DetonationWorker:
    def __init__(self, artifacts_dir: str = "artifacts", timeout: int = 5):
        self.artifacts_dir = artifacts_dir
        self.timeout = timeout
        if not os.path.exists(self.artifacts_dir):
            os.makedirs(self.artifacts_dir, exist_ok=True)
            
    def _create_mock_screenshot(self, url: str) -> np.ndarray:
        # Instead of launching heavy chromium to take a screenshot, we mock the screenshot
        # buffer for architecture validation.
        img = np.zeros((600, 800, 3), dtype=np.uint8)
        cv2.putText(img, f"Rendered: {url[:30]}", (50, 300), cv2.FONT_HERSHEY_SIMPLEX, 1, (255, 255, 255), 2)
        return img
        
    def _detect_credential_forms(self, html: str) -> bool:
        if not html:
            return False
        soup = BeautifulSoup(html, 'html.parser')
        password_inputs = soup.find_all('input', type='password')
        if password_inputs:
            return True
            
        login_keywords = ["login", "sign in", "password", "username", "authenticate"]
        text = soup.get_text().lower()
        if any(k in text for k in login_keywords):
            # Check if there is an input form alongside the keywords
            inputs = soup.find_all('input')
            if len(inputs) >= 2:
                return True
        return False

    def process_task(self, task: dict) -> dict:
        doc_id = task["document_id"]
        urls = task["urls"]
        
        results = []
        max_risk = 0.0
        
        if not WORKER_AVAILABLE:
            return {"document_id": doc_id, "error": "Worker Unavailable"}
            
        for url in urls:
            start_time = time.time()
            chain = []
            html = ""
            risk = 0.0
            error = None
            
            try:
                # Simulate redirect tracing using requests Session
                session = requests.Session()
                # Use a short timeout to prove timeout handling
                response = session.get(url, timeout=self.timeout, allow_redirects=True)
                
                # Extract chain
                if response.history:
                    for resp in response.history:
                        chain.append(resp.url)
                chain.append(response.url)
                
                html = response.text
                final_url = response.url
                
            except requests.Timeout:
                error = "timeout_result"
                chain.append(url)
                final_url = url
                risk = 0.5 # Suspicious
            except Exception as e:
                error = "unavailable_result"
                chain.append(url)
                final_url = url
                risk = 0.0 # Cannot determine
                
            latency = time.time() - start_time
            has_creds = False
            
            if not error:
                has_creds = self._detect_credential_forms(html)
                if has_creds:
                    risk = 0.9 if len(chain) > 1 else 0.6
                elif len(chain) > 2:
                    risk = 0.4
                    
            if risk > max_risk:
                max_risk = risk
                
            # Save artifacts
            screenshot_path = os.path.join(self.artifacts_dir, f"{doc_id}_screenshot.png")
            dom_path = os.path.join(self.artifacts_dir, f"{doc_id}_dom.html")
            
            try:
                img = self._create_mock_screenshot(final_url)
                cv2.imwrite(screenshot_path, img)
                with open(dom_path, "w", encoding="utf-8") as f:
                    f.write(html[:5000]) # save first 5k chars of DOM
            except Exception:
                pass
                
            results.append({
                "original_url": url,
                "final_url": final_url,
                "redirect_depth": len(chain) - 1,
                "redirect_chain": chain,
                "credential_form_detected": has_creds,
                "risk_score": risk,
                "latency_sec": latency,
                "error": error
            })
            
        # Write final detonation JSON artifact
        json_path = os.path.join(self.artifacts_dir, f"{doc_id}_detonation.json")
        try:
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump({"document_id": doc_id, "detonation_results": results, "max_risk": max_risk}, f, indent=2)
        except Exception:
            pass
            
        return {"document_id": doc_id, "results": results, "max_risk": max_risk}
