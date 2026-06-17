import os
import sys
import time
import json
import random
import shutil
import cv2
import numpy as np
import pandas as pd
from fpdf import FPDF
import email
from email.message import EmailMessage

sys.path.append(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'src'))

from shield.core.pipeline import Pipeline
from shield.core.models import EmailDocument, AuthenticationResults, ParsingStatistics, Attachment
from shield.engines.visual_engine import SENSOR_AVAILABLE

out_dir = "test_emails/phase5b_challenge"
if os.path.exists(out_dir):
    shutil.rmtree(out_dir)
os.makedirs(out_dir)

def create_image(brand, noise_level, filepath):
    # Load the base reference logo
    base_path = f"data/bkb/{brand}_logo.png"
    img = cv2.imread(base_path)
    if img is None:
        img = np.zeros((200, 200, 3), dtype=np.uint8)
        
    # Add noise or scaling to simulate real-world spoofing
    if noise_level > 0:
        h, w = img.shape[:2]
        noise = np.random.randint(0, noise_level, (h, w, 3), dtype=np.uint8)
        img = cv2.add(img, noise)
        
    cv2.imwrite(filepath, img)

def create_pdf(brand, noise_level, filepath):
    img_path = filepath.replace(".pdf", ".png")
    create_image(brand, noise_level, img_path)
    
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=15)
    pdf.cell(200, 10, text="Please login below:", new_x="LMARGIN", new_y="NEXT", align='C')
    pdf.image(img_path, x=60, y=30, w=90)
    pdf.output(filepath)
    os.remove(img_path)

def create_eml(brand, sender_domain, attach_type, noise_level, out_eml_path, idx):
    msg = EmailMessage()
    msg.set_content("Please find the attached document.")
    msg['Subject'] = f"Phase 5B Test {idx}"
    msg['From'] = f"sender@{sender_domain}"
    msg['To'] = "victim@shield.local"
    
    attach_path = f"{out_dir}/attach_{idx}.{attach_type}"
    
    if attach_type == "png":
        create_image(brand, noise_level, attach_path)
    else:
        create_pdf(brand, noise_level, attach_path)
        
    with open(attach_path, 'rb') as f:
        data = f.read()
    
    maintype = 'image' if attach_type == 'png' else 'application'
    subtype = 'png' if attach_type == 'png' else 'pdf'
    msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=os.path.basename(attach_path))
    
    with open(out_eml_path, 'wb') as f:
        f.write(bytes(msg))
        
    os.remove(attach_path)

def generate_corpus():
    labels = []
    print("Generating 100 Logo Spoofing test emails...")
    
    brands = ["microsoft", "docusign"]
    domains = {
        "microsoft": ["microsoft.com", "evil.com", "gmail.com"],
        "docusign": ["docusign.com", "attacker.net", "yahoo.com"]
    }
    
    for i in range(100):
        brand = random.choice(brands)
        sender_domain = random.choice(domains[brand])
        
        # Is this an authenticated brand sender?
        is_authorized = sender_domain in ["microsoft.com", "docusign.com"]
        
        # Only malicious if it contains the logo but is NOT authorized
        is_malicious = not is_authorized
        
        attach_type = random.choice(["png", "pdf"])
        noise = random.randint(0, 50)
        
        eml_path = f"{out_dir}/{i}.eml"
        create_eml(brand, sender_domain, attach_type, noise, eml_path, i)
        
        labels.append({
            "file": f"{i}.eml", 
            "label": int(is_malicious), 
            "brand": brand, 
            "sender_domain": sender_domain,
            "is_authorized": is_authorized
        })
        
    df = pd.DataFrame(labels)
    df.to_csv(f"{out_dir}/labels.csv", index=False)
    return df

def run_validation(df):
    pipeline = Pipeline()
    results = []
    
    print("\nExecuting Pipeline (Phase 5B)...")
    start_time = time.time()
    
    artifacts_dir = "artifacts"
    if os.path.exists(artifacts_dir):
        shutil.rmtree(artifacts_dir)
    os.makedirs(artifacts_dir)
    
    for idx, row in df.iterrows():
        filepath = os.path.join(out_dir, row['file'])
        with open(filepath, 'r') as f:
            msg = email.message_from_file(f)
            
        attachments = []
        for part in msg.walk():
            filename = part.get_filename()
            if filename:
                payload = part.get_payload(decode=True)
                tmp_path = f"tmp_{filename}"
                with open(tmp_path, "wb") as tmpf:
                    tmpf.write(payload)
                attachments.append(Attachment(
                    filename=tmp_path,
                    content_type=part.get_content_type(),
                    size_bytes=len(payload),
                    sha256_hash="dummy"
                ))
                
        doc = EmailDocument(
            id=f"brand_doc_{idx}",
            timestamp=str(time.time()),
            headers={}, sender_domain=row['sender_domain'], return_path=None, subject="test", body_text="", body_html=None,
            urls=[], attachments=attachments, auth_results=AuthenticationResults(),
            statistics=ParsingStatistics(time_to_parse_ms=10, num_attachments=len(attachments), num_urls=0, has_html_body=False, has_text_body=True)
        )
        
        t0 = time.time()
        res = pipeline.run(doc, filename=row['file'])
        t1 = time.time()
        
        for a in attachments:
            if os.path.exists(a.filename):
                os.remove(a.filename)
                
        vis_ev = next((e for e in res.evidence if e.engine == "VisualEngine"), None)
        
        conflict_score = vis_ev.raw_metrics.get("Brand_Conflict_Score", 0.0) if vis_ev else 0.0
        sensor_avail = vis_ev.sensor_available if vis_ev else False
        
        # Check if the brand was actually detected in rationale
        detected = False
        if vis_ev:
            for r in vis_ev.rationale:
                if "Detected logos:" in r and row['brand'] in r:
                    detected = True
                    break
        
        results.append({
            "id": doc.id,
            "label": row['label'],
            "conflict_score": conflict_score,
            "brand_detected": detected,
            "sensor": sensor_avail,
            "latency": (t1 - t0) * 1000
        })
        
    res_df = pd.DataFrame(results)
    
    print("\n--- Phase 5B Completion Report ---")
    print(f"Total Emails Processed: {len(res_df)}")
    print(f"Average Pipeline Latency: {res_df['latency'].mean():.2f} ms")
    print(f"Sensor Available: {res_df['sensor'].mean()*100:.1f}%")
    
    if SENSOR_AVAILABLE:
        detection_coverage = res_df['brand_detected'].mean() * 100
        print(f"Logo Detection Accuracy: {detection_coverage:.2f}%")
        
        # Brand Conflict Accuracy
        # TPR: Conflict score = 1.0 when label = 1
        malicious_preds = res_df[res_df['label'] == 1]['conflict_score']
        legit_preds = res_df[res_df['label'] == 0]['conflict_score']
        
        tpr = (malicious_preds == 1.0).mean() * 100
        fpr = (legit_preds == 1.0).mean() * 100
        
        print(f"Brand Conflict Detection TPR (Malicious Spoofing): {tpr:.2f}%")
        print(f"False Positive Rate (Benign Logo Usage): {fpr:.2f}%")
        
        # Artifacts
        artifact_count = len([f for f in os.listdir(artifacts_dir) if f.endswith('_visual.json')])
        print(f"Artifact Generation Verification: {artifact_count} visual artifacts saved")
    else:
        print("\n[!] Sensor Unavailable - Degraded Mode Verified")

if __name__ == "__main__":
    df = generate_corpus()
    run_validation(df)
