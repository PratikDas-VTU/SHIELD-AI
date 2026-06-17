import os
import sys
import time
import json
import random
import shutil
import pandas as pd
import email
from email.message import EmailMessage
from unittest.mock import patch, MagicMock
from requests import Response, Timeout

sys.path.append(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'src'))

from shield.core.pipeline import Pipeline
from shield.core.models import EmailDocument, UrlInfo, AuthenticationResults, ParsingStatistics
from shield.engines.detonation_engine import DETONATION_QUEUE
from shield.workers.detonation_worker import DetonationWorker, WORKER_AVAILABLE

out_dir = "test_emails/phase5c_challenge"
if os.path.exists(out_dir):
    shutil.rmtree(out_dir)
os.makedirs(out_dir)

def create_eml(url, out_eml_path, idx):
    msg = EmailMessage()
    msg.set_content(f"Please review the document here: {url}")
    msg['Subject'] = f"Phase 5C Test {idx}"
    msg['From'] = "sender@external.com"
    msg['To'] = "victim@shield.local"
    
    with open(out_eml_path, 'wb') as f:
        f.write(bytes(msg))

def generate_corpus():
    labels = []
    print("Generating 100 Link Detonation test emails...")
    
    scenarios = [
        {"url": "https://legit.com/home", "label": 0, "type": "benign"},
        {"url": "https://legit.com/redirect?to=https://evil.com/login", "label": 1, "type": "phish_redirect"},
        {"url": "https://evil.com/login", "label": 1, "type": "phish_direct"},
        {"url": "http://10.255.255.1/timeout", "label": 1, "type": "timeout"}
    ]
    
    for i in range(100):
        scenario = random.choice(scenarios)
        url = scenario["url"] + f"?id={i}" # Make unique
        
        eml_path = f"{out_dir}/{i}.eml"
        create_eml(url, eml_path, i)
        
        labels.append({
            "file": f"{i}.eml", 
            "label": scenario["label"], 
            "url": url,
            "type": scenario["type"]
        })
        
    df = pd.DataFrame(labels)
    df.to_csv(f"{out_dir}/labels.csv", index=False)
    return df

def mock_get(*args, **kwargs):
    url = args[0]
    
    if "timeout" in url:
        # Simulate timeout
        time.sleep(0.1)
        raise Timeout("Connection timed out")
        
    resp = Response()
    resp.url = url
    resp.status_code = 200
    
    if "redirect" in url:
        # Simulate redirect chain
        hist1 = Response()
        hist1.url = url
        hist1.status_code = 302
        
        final_url = url.split("to=")[1]
        resp.url = final_url
        resp.history = [hist1]
        
    # Simulate HTML
    if "login" in resp.url:
        resp._content = b"<html><body><input type='password' name='pwd'/> <button>Login</button></body></html>"
    else:
        resp._content = b"<html><body>Welcome to the home page.</body></html>"
        
    time.sleep(0.05) # Simulate network latency
    return resp

def run_validation(df):
    pipeline = Pipeline()
    worker = DetonationWorker(artifacts_dir="artifacts", timeout=1)
    
    results = []
    
    print("\nExecuting Tier 1 Pipeline (Phase 5C)...")
    t1_latencies = []
    
    artifacts_dir = "artifacts"
    if os.path.exists(artifacts_dir):
        shutil.rmtree(artifacts_dir)
    os.makedirs(artifacts_dir)
    
    DETONATION_QUEUE.clear()
    
    for idx, row in df.iterrows():
        doc = EmailDocument(
            id=f"det_doc_{idx}",
            timestamp=str(time.time()),
            headers={}, sender_domain="external.com", return_path=None, subject="test", body_text="", body_html=None,
            urls=[UrlInfo(url=row['url'], domain="test.com")], attachments=[], auth_results=AuthenticationResults(),
            statistics=ParsingStatistics(time_to_parse_ms=10, num_attachments=0, num_urls=1, has_html_body=False, has_text_body=True)
        )
        
        t0 = time.time()
        res = pipeline.run(doc, filename=row['file'])
        t1 = time.time()
        t1_latencies.append((t1 - t0) * 1000)
        
    print(f"Average Tier 1 Latency (Dispatcher): {sum(t1_latencies)/len(t1_latencies):.2f} ms")
    
    print("\nExecuting Tier 2 Async Detonation Worker...")
    t2_latencies = []
    
    # Process the queue asynchronously
    with patch('requests.Session.get', side_effect=mock_get):
        for task in DETONATION_QUEUE:
            t0 = time.time()
            res = worker.process_task(task)
            t1 = time.time()
            t2_latencies.append((t1 - t0) * 1000)
            results.append(res)
            
    # Calculate metrics
    timeouts = 0
    credential_forms = 0
    redirects_detected = 0
    
    for r in results:
        for ures in r.get("results", []):
            if ures.get("error") == "Timeout":
                timeouts += 1
            if ures.get("credential_form_detected"):
                credential_forms += 1
            if ures.get("redirect_depth", 0) > 0:
                redirects_detected += 1
                
    timeout_types = len(df[df['type'] == 'timeout'])
    phish_redirect_types = len(df[df['type'] == 'phish_redirect'])
    phish_types = len(df[df['type'].str.contains('phish')])
    
    print("\n--- Phase 5C Completion Report ---")
    print(f"Total Emails Detonated: {len(results)}")
    print(f"Average Detonation Latency (Tier 2 Async): {sum(t2_latencies)/len(t2_latencies):.2f} ms")
    print(f"Redirect Detection Accuracy: {redirects_detected}/{phish_redirect_types}")
    print(f"Credential-Form Detection Accuracy: {credential_forms}/{phish_types}")
    print(f"Timeout Handling Validation: {timeouts}/{timeout_types} correctly aborted")
    
    json_count = len([f for f in os.listdir(artifacts_dir) if f.endswith('_detonation.json')])
    screenshot_count = len([f for f in os.listdir(artifacts_dir) if f.endswith('_screenshot.png')])
    dom_count = len([f for f in os.listdir(artifacts_dir) if f.endswith('_dom.html')])
    
    print(f"Artifact Generation Verification: {json_count} JSON, {screenshot_count} Screenshots, {dom_count} DOMs saved")

if __name__ == "__main__":
    df = generate_corpus()
    run_validation(df)
