import requests
import time
import json
import os

BASE_URL = "http://localhost:8000"

scenarios = [
    {
        "document_id": "e2e_scenario_A_clean",
        "subject": "Weekly Newsletter",
        "sender_domain": "marketing.legit.com",
        "spf": "pass",
        "dkim": "pass",
        "body_text": "Here is your weekly marketing update.",
        "urls": ["http://marketing.legit.com/unsubscribe"]
    },
    {
        "document_id": "e2e_scenario_B_phish",
        "subject": "Action Required: Account Suspended",
        "sender_domain": "security-alert.com",
        "spf": "fail",
        "dkim": "fail",
        "body_text": "Your account is suspended. Click here to login: http://evil.com/login",
        "urls": ["http://evil.com/login"]
    },
    {
        "document_id": "e2e_scenario_C_bec",
        "subject": "URGENT: Wire Transfer",
        "sender_domain": "ceo-personal-email@gmail.com",
        "spf": "pass",
        "dkim": "pass",
        "body_text": "Please process a wire transfer immediately.",
        "urls": []
    },
    {
        "document_id": "e2e_scenario_D_qr",
        "subject": "Enable 2FA via QR Code",
        "sender_domain": "it-dept.com",
        "spf": "fail",
        "dkim": "fail",
        "body_text": "Scan the attached QR code.",
        "urls": []
    },
    {
        "document_id": "e2e_scenario_E_detonation",
        "subject": "Invoice Attached",
        "sender_domain": "vendor-invoices.com",
        "spf": "pass",
        "dkim": "pass",
        "body_text": "View your invoice here: http://tinyurl.com/invoice123",
        "urls": ["http://tinyurl.com/invoice123"]
    }
]

def run_campaign():
    print("Running SHIELD E2E Verification Campaign...")
    for s in scenarios:
        print(f"Sending {s['document_id']}...")
        r = requests.post(f"{BASE_URL}/api/v1/analyze/shadow", json=s)
        assert r.status_code == 202
        print(f"Accepted: {r.json()}")
        
    print("Waiting 10 seconds for async background workers to process...")
    time.sleep(10)
    
    print("Verifying persistence and extraction...")
    for s in scenarios:
        doc_id = s['document_id']
        r = requests.get(f"{BASE_URL}/api/v1/verdicts/{doc_id}")
        if r.status_code == 200:
            data = r.json()
            print(f"[{doc_id}] Verdict: {data['final_verdict']} | Score: {data['prediction_score']:.2f}")
        else:
            print(f"[{doc_id}] ERROR: {r.status_code} - {r.text}")

if __name__ == "__main__":
    run_campaign()
