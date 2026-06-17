import os
import sys
import time
import json
import random
import string
import shutil
import qrcode
import pandas as pd
from fpdf import FPDF
import email
from email.message import EmailMessage

sys.path.append(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'src'))

from shield.core.pipeline import Pipeline
from shield.core.models import EmailDocument, AuthenticationResults, ParsingStatistics, Attachment
from shield.engines.visual_engine import SENSOR_AVAILABLE

out_dir = "test_emails/phase5a_challenge"
if os.path.exists(out_dir):
    shutil.rmtree(out_dir)
os.makedirs(out_dir)

def create_qr_image(url: str, filepath: str):
    qr = qrcode.QRCode(version=1, box_size=10, border=4)
    qr.add_data(url)
    qr.make(fit=True)
    img = qr.make_image(fill='black', back_color='white')
    img.save(filepath)

def create_qr_pdf(url: str, filepath: str):
    img_path = filepath.replace(".pdf", ".png")
    create_qr_image(url, img_path)
    
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=15)
    pdf.cell(200, 10, text="Please scan this QR code:", new_x="LMARGIN", new_y="NEXT", align='C')
    pdf.image(img_path, x=60, y=30, w=90)
    pdf.output(filepath)
    os.remove(img_path)

def create_eml(scenario, is_malicious, attach_type, url, out_eml_path, idx):
    msg = EmailMessage()
    msg.set_content("Please find the attached document.")
    msg['Subject'] = f"Phase 5A Test {idx}"
    msg['From'] = "sender@example.com"
    msg['To'] = "victim@shield.local"
    
    attach_path = f"{out_dir}/attach_{idx}.{attach_type}"
    
    if attach_type == "png":
        create_qr_image(url, attach_path)
    else:
        create_qr_pdf(url, attach_path)
        
    with open(attach_path, 'rb') as f:
        data = f.read()
    
    maintype = 'image' if attach_type == 'png' else 'application'
    subtype = 'png' if attach_type == 'png' else 'pdf'
    msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=os.path.basename(attach_path))
    
    with open(out_eml_path, 'wb') as f:
        f.write(bytes(msg))
        
    os.remove(attach_path)

def generate_corpus():
    urls = {
        "legit": ["https://microsoft.com/login", "https://shield.local/docs"],
        "malicious": ["https://evil.com/phish", "https://bit.ly/12345"]
    }
    
    labels = []
    print("Generating 100 QR test emails...")
    for i in range(100):
        scenario = "malicious" if i < 50 else "legit"
        is_malicious = i < 50
        attach_type = random.choice(["png", "pdf"])
        url = random.choice(urls[scenario])
        
        eml_path = f"{out_dir}/{i}.eml"
        create_eml(scenario, is_malicious, attach_type, url, eml_path, i)
        labels.append({"file": f"{i}.eml", "label": int(is_malicious), "scenario": scenario, "attach_type": attach_type})
        
    df = pd.DataFrame(labels)
    df.to_csv(f"{out_dir}/labels.csv", index=False)
    return df

def run_validation(df):
    pipeline = Pipeline()
    results = []
    
    print("\nExecuting Pipeline (Phase 5A)...")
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
            id=f"qr_doc_{idx}",
            timestamp=str(time.time()),
            headers={}, sender_domain="example.com", return_path=None, subject="test", body_text="", body_html=None,
            urls=[], attachments=attachments, auth_results=AuthenticationResults(),
            statistics=ParsingStatistics(time_to_parse_ms=10, num_attachments=len(attachments), num_urls=0, has_html_body=False, has_text_body=True)
        )
        
        t0 = time.time()
        res = pipeline.run(doc, filename=row['file'])
        t1 = time.time()
        
        for a in attachments:
            if os.path.exists(a.filename):
                os.remove(a.filename)
                
        # Find Visual evidence
        vis_ev = next((e for e in res.evidence if e.engine == "VisualEngine"), None)
        
        has_qr = vis_ev.raw_metrics.get("Has_QR_Code", 0.0) if vis_ev else 0.0
        quish_score = vis_ev.raw_metrics.get("Quishing_Anomaly", 0.0) if vis_ev else 0.0
        sensor_avail = vis_ev.sensor_available if vis_ev else False
        
        results.append({
            "id": doc.id,
            "label": row['label'],
            "has_qr": has_qr,
            "quish_score": quish_score,
            "sensor": sensor_avail,
            "latency": (t1 - t0) * 1000
        })
        
    res_df = pd.DataFrame(results)
    
    print("\n--- Phase 5A Completion Report ---")
    print(f"Total Emails Processed: {len(res_df)}")
    print(f"Average Pipeline Latency: {res_df['latency'].mean():.2f} ms")
    print(f"Sensor Available: {res_df['sensor'].mean()*100:.1f}%")
    
    if SENSOR_AVAILABLE:
        qr_coverage = res_df['has_qr'].mean() * 100
        print(f"QR Detection Coverage: {qr_coverage:.2f}%")
        
        malicious_preds = res_df[res_df['label'] == 1]['quish_score']
        legit_preds = res_df[res_df['label'] == 0]['quish_score']
        
        print(f"Avg Quishing Score (Malicious QR): {malicious_preds.mean():.2f}")
        print(f"Avg Quishing Score (Benign QR): {legit_preds.mean():.2f}")
        print(f"False Positive Rate (Score > 0.5): {(legit_preds > 0.5).mean()*100:.2f}%\n")
        
        print("--- Threshold Sensitivity ---")
        for t in [0.2, 0.4, 0.6, 0.8]:
            fpr = (legit_preds > t).mean() * 100
            tpr = (malicious_preds > t).mean() * 100
            print(f"Threshold > {t:.1f} | TPR: {tpr:6.2f}% | FPR: {fpr:6.2f}%")
            
        artifact_count = len(os.listdir(artifacts_dir))
        print(f"\nArtifact Generation Verification: {artifact_count} / {len(res_df)} files saved")
    else:
        print("\n[!] Sensor Unavailable - Degraded Mode Verified")
        print("Fallback test passed: Pipeline completed successfully without crashing.")
        
if __name__ == "__main__":
    df = generate_corpus()
    run_validation(df)
