import os
import json
import logging
import time
import asyncio
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
import urllib.parse
import socket
import ipaddress

logger = logging.getLogger(__name__)

try:
    from playwright.async_api import async_playwright, TimeoutError as PlaywrightTimeoutError
    WORKER_AVAILABLE = True
except ImportError as e:
    WORKER_AVAILABLE = False
    logger.warning(f"Playwright dependencies missing. Error: {e}")

@dataclass
class DetonationJob:
    document_id: str
    urls: List[str]
    submitted_at: float = field(default_factory=time.time)

@dataclass
class DetonationResult:
    original_url: str
    final_url: str
    redirect_depth: int
    redirect_chain: List[str]
    credential_form_detected: bool
    risk_score: float
    latency_sec: float
    error: Optional[str] = None

class PlaywrightDetonationWorker:
    def __init__(self, artifacts_dir: str = "artifacts", timeout_sec: int = 15):
        self.artifacts_dir = artifacts_dir
        self.timeout_sec = timeout_sec
        if not os.path.exists(self.artifacts_dir):
            os.makedirs(self.artifacts_dir, exist_ok=True)
            
    async def _detect_credential_forms(self, page) -> tuple[bool, int, bool]:
        """
        Returns (has_creds, input_count, has_login_keywords)
        """
        try:
            # Check for password inputs
            has_password = await page.locator("input[type='password']").count() > 0
            
            # Count total inputs
            input_count = await page.locator("input").count()
            
            # Check text for login keywords
            body_text = await page.locator("body").inner_text()
            body_text = body_text.lower()
            login_keywords = ["login", "sign in", "password", "username", "authenticate"]
            has_login_keywords = any(k in body_text for k in login_keywords)
            
            has_creds = has_password or (input_count >= 2 and has_login_keywords)
            return has_creds, input_count, has_login_keywords
        except Exception as e:
            logger.debug(f"Credential detection failed: {e}")
            return False, 0, False

    async def _safe_route_handler(self, route):
        request = route.request
        parsed = urllib.parse.urlparse(request.url)
        
        if parsed.scheme not in ("http", "https"):
            logger.warning(f"Blocked non-http scheme: {request.url}")
            return await route.abort("blockedbyclient")
            
        # DNS Resolution and SSRF Check
        try:
            loop = asyncio.get_event_loop()
            addr_info = await loop.getaddrinfo(parsed.hostname, parsed.port or 80)
            
            # getaddrinfo returns a list of 5-tuples: (family, type, proto, canonname, sockaddr)
            # sockaddr is (IP, port) for IPv4, or (IP, port, flowinfo, scopeid) for IPv6
            for info in addr_info:
                ip_str = info[4][0]
                ip = ipaddress.ip_address(ip_str)
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or getattr(ip, "is_global", False) is False:
                    logger.warning(f"SSRF Block: {parsed.hostname} resolved to internal IP {ip_str}")
                    return await route.abort("blockedbyclient")
                    
        except socket.gaierror:
            # Domain doesn't exist or DNS failure
            return await route.abort("name_not_resolved")
        except Exception as e:
            logger.error(f"Route handler error: {e}")
            return await route.abort("failed")
            
        await route.continue_()

    async def _analyze_url(self, browser, url: str, doc_id: str) -> DetonationResult:
        start_time = time.time()
        context = await browser.new_context(
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            viewport={"width": 1280, "height": 800},
            ignore_https_errors=True
        )
        
        # Priority 2: Add Safety & SSRF Route Interceptor
        await context.route("**/*", self._safe_route_handler)
        
        page = await context.new_page()
        
        chain = []
        final_url = url
        error = None
        risk = 0.0
        has_creds = False
        
        try:
            # Navigate with timeout
            response = await page.goto(url, timeout=self.timeout_sec * 1000, wait_until="domcontentloaded")
            
            if response:
                # Build redirect chain
                req = response.request
                while req:
                    chain.insert(0, req.url)
                    req = req.redirected_from
                
                final_url = page.url
            else:
                chain.append(url)
                
            # Artifacts
            screenshot_path = os.path.join(self.artifacts_dir, f"{doc_id}_screenshot.png")
            dom_path = os.path.join(self.artifacts_dir, f"{doc_id}_dom.html")
            
            try:
                await page.screenshot(path=screenshot_path)
                content = await page.content()
                with open(dom_path, "w", encoding="utf-8") as f:
                    f.write(content[:5000])
            except Exception as e:
                logger.debug(f"Failed to save artifacts: {e}")

            # DOM Analysis
            has_creds, input_count, has_login_keywords = await self._detect_credential_forms(page)
            iframe_count = await page.locator("iframe").count()
            
            # Risk Scoring
            # Password input in JS-rendered DOM: +0.40
            if await page.locator("input[type='password']").count() > 0:
                risk += 0.40
            # Credential form (≥2 inputs + login keywords): +0.30
            elif input_count >= 2 and has_login_keywords:
                risk += 0.30
                
            depth = len(chain) - 1
            if depth > 4:
                risk += 0.35
            elif depth > 2:
                risk += 0.20
                
            # Cross-domain logic
            if "://" in url and "://" in final_url:
                init_domain = url.split("/")[2] if len(url.split("/")) > 2 else ""
                final_domain = final_url.split("/")[2] if len(final_url.split("/")) > 2 else ""
                if init_domain and final_domain and init_domain != final_domain:
                    risk += 0.15
                    
            shorteners = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd"]
            if any(s in url for s in shorteners):
                risk += 0.20
                
            if iframe_count > 1:
                risk += 0.15
                
            if final_url.startswith("http://"):
                risk += 0.10
                
            # Suspicious keyword density
            if has_login_keywords and not has_creds:
                risk += 0.10

            risk = min(1.0, risk)

        except PlaywrightTimeoutError:
            error = "timeout_result"
            risk = 0.5
            chain.append(url)
        except Exception as e:
            error = "unavailable_result"
            logger.debug(f"Error during detonation: {e}")
            risk = 0.0
            chain.append(url)
        finally:
            await context.close()
            
        latency = time.time() - start_time
        
        return DetonationResult(
            original_url=url,
            final_url=final_url,
            redirect_depth=max(0, len(chain)-1),
            redirect_chain=chain,
            credential_form_detected=has_creds,
            risk_score=risk,
            latency_sec=latency,
            error=error
        )

    async def process_task(self, job: DetonationJob) -> dict:
        results = []
        max_risk = 0.0
        
        if not WORKER_AVAILABLE:
            return {"document_id": job.document_id, "results": results, "max_risk": max_risk, "error": "Playwright Unavailable"}
            
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            try:
                for url in job.urls:
                    res = await self._analyze_url(browser, url, job.document_id)
                    results.append(res)
                    if res.risk_score > max_risk:
                        max_risk = res.risk_score
            finally:
                await browser.close()
                
        # Write JSON artifact
        json_path = os.path.join(self.artifacts_dir, f"{job.document_id}_detonation.json")
        try:
            res_dicts = [r.__dict__ for r in results]
            with open(json_path, "w", encoding="utf-8") as f:
                json.dump({"document_id": job.document_id, "detonation_results": res_dicts, "max_risk": max_risk}, f, indent=2)
        except Exception as e:
            logger.debug(f"Failed to save JSON artifact: {e}")
            
        return {"document_id": job.document_id, "results": [r.__dict__ for r in results], "max_risk": max_risk}
