import os
import pandas as pd
import re
import json
import shutil
import random

# Seed for reproducibility
random.seed(42)

base_dir = r"c:\Users\PRATIK DAS\OneDrive\Desktop\Shield1\test_emails"
dest_dir = r"c:\Users\PRATIK DAS\OneDrive\Desktop\Shield1\backend\benchmark_dataset"

# 1. Create directories
categories = ["legitimate", "newsletter", "spam", "phishing", "fraud", "malware", "golden_set"]
for cat in categories:
    os.makedirs(os.path.join(dest_dir, cat), exist_ok=True)

# Helper function to extract URLs from text
def extract_urls(text):
    if not isinstance(text, str):
        return []
    urls = re.findall(r'https?://[^\s<>"]+', text)
    cleaned_urls = []
    for url in urls:
        # Strip trailing punctuation
        while url and url[-1] in ['.', ',', ';', ':', ')', ']', '}', '?']:
            url = url[:-1]
        if url:
            cleaned_urls.append(url)
    return list(set(cleaned_urls))

# Helper to normalize sender email
def normalize_sender(sender, default_domain="example.com"):
    if not isinstance(sender, str) or pd.isna(sender) or not sender.strip():
        return f"system-notification@{default_domain}"
    sender = sender.strip()
    if "@" in sender:
        return sender
    # If display name only, convert to standard format
    clean_name = re.sub(r'[^a-zA-Z0-9\s]', '', sender).lower().replace(' ', '.')
    return f'"{sender}" <{clean_name}@{default_domain}>'

# Helper to format email structure for SHIELD AI
def format_email(row, default_label, auth_pass=True):
    body = row.get("body", "")
    if pd.isna(body):
        body = ""
    
    subject = row.get("subject", "")
    if pd.isna(subject):
        subject = ""
        
    sender = row.get("sender", "")
    sender_clean = normalize_sender(sender)
    
    # Handle phishing_email.csv text_combined column
    if "text_combined" in row:
        text = str(row["text_combined"])
        # Split into subject and body if possible or use as body
        if text.startswith("Subject:"):
            parts = text.split("\n", 1)
            subject = parts[0].replace("Subject:", "").strip()
            body = parts[1].strip() if len(parts) > 1 else ""
        else:
            body = text
            subject = "Notification"
            
    urls = extract_urls(body)
    
    email_data = {
        "from": sender_clean,
        "subject": subject,
        "body": body,
        "urls": urls,
        "replyTo": sender_clean if auth_pass else (sender_clean if random.random() > 0.5 else "attacker@scams-online.net"),
        "returnPath": sender_clean if auth_pass else "return-path@scams-online.net",
        "spf": "pass" if auth_pass else random.choice(["pass", "fail", "none"]),
        "dkim": "pass" if auth_pass else random.choice(["pass", "fail", "none"]),
        "dmarc": "pass" if auth_pass else random.choice(["pass", "fail", "none"]),
        "attachments": []
    }
    
    # Check for attachments in body text
    body_lower = body.lower()
    if "see attached" in body_lower or "attached file" in body_lower or "xls" in body_lower or "pdf" in body_lower:
        ext = ".pdf" if "pdf" in body_lower else ".xls"
        email_data["attachments"].append({
            "filename": f"document_scan_2901{ext}",
            "contentType": "application/pdf" if ext == ".pdf" else "application/octet-stream",
            "size": random.randint(15000, 250000)
        })
        
    return email_data

# Save helper
def save_sample(category, idx, email_data):
    file_path = os.path.join(dest_dir, category, f"email_{idx}.json")
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump(email_data, f, indent=2)

print("Starting sample extraction...")

# --- 1. LEGITIMATE SAMPLES (Target: 200) ---
# Extract 100 from Enron (label: 0) and 100 from SpamAssassin (label: 0)
enron_path = os.path.join(base_dir, "Enron.csv")
spam_assassin_path = os.path.join(base_dir, "SpamAssasin.csv")

legit_count = 0

if os.path.exists(enron_path):
    df_enron = pd.read_csv(enron_path)
    df_enron_legit = df_enron[df_enron["label"] == 0].sample(n=100, random_state=42)
    for i, (_, row) in enumerate(df_enron_legit.iterrows()):
        email_data = format_email(row, "legitimate", auth_pass=True)
        save_sample("legitimate", legit_count, email_data)
        legit_count += 1

if os.path.exists(spam_assassin_path):
    df_sa = pd.read_csv(spam_assassin_path)
    df_sa_legit = df_sa[df_sa["label"] == 0].sample(n=100, random_state=42)
    for i, (_, row) in enumerate(df_sa_legit.iterrows()):
        email_data = format_email(row, "legitimate", auth_pass=True)
        save_sample("legitimate", legit_count, email_data)
        legit_count += 1

print(f"Extracted {legit_count} legitimate samples.")

# --- 2. NEWSLETTER SAMPLES (Target: 100) ---
# Extract 100 from SpamAssassin / Enron where label is 0 and body contains newsletter indicators
newsletter_count = 0
newsletter_indicators = ["unsubscribe", "newsletter", "mailing list", "view in browser", "subscribe"]

# Load all legitimate Enron and SpamAssassin to filter newsletters
all_legit = []
if os.path.exists(enron_path):
    df_enron = pd.read_csv(enron_path)
    df_enron_legit = df_enron[df_enron["label"] == 0]
    for _, row in df_enron_legit.iterrows():
        all_legit.append(dict(row))

if os.path.exists(spam_assassin_path):
    df_sa = pd.read_csv(spam_assassin_path)
    df_sa_legit = df_sa[df_sa["label"] == 0]
    for _, row in df_sa_legit.iterrows():
        all_legit.append(dict(row))

# Shuffle
random.shuffle(all_legit)

for row in all_legit:
    body = str(row.get("body", "")).lower()
    subject = str(row.get("subject", "")).lower()
    full_text = f"{subject} {body}"
    
    if any(indicator in full_text for indicator in newsletter_indicators):
        email_data = format_email(row, "newsletter", auth_pass=True)
        save_sample("newsletter", newsletter_count, email_data)
        newsletter_count += 1
        if newsletter_count >= 100:
            break

print(f"Extracted {newsletter_count} newsletter samples.")

# --- 3. SPAM SAMPLES (Target: 200) ---
# Extract 100 from SpamAssassin (label: 1) and 100 from Ling (label: 1)
ling_path = os.path.join(base_dir, "Ling.csv")

spam_count = 0

if os.path.exists(spam_assassin_path):
    df_sa = pd.read_csv(spam_assassin_path)
    df_sa_spam = df_sa[df_sa["label"] == 1].sample(n=100, random_state=42)
    for i, (_, row) in enumerate(df_sa_spam.iterrows()):
        email_data = format_email(row, "spam", auth_pass=False)
        save_sample("spam", spam_count, email_data)
        spam_count += 1

if os.path.exists(ling_path):
    df_ling = pd.read_csv(ling_path)
    df_ling_spam = df_ling[df_ling["label"] == 1]
    # Ling might have fewer than 100, let's check size
    sample_n = min(100, len(df_ling_spam))
    df_ling_spam = df_ling_spam.sample(n=sample_n, random_state=42)
    for i, (_, row) in enumerate(df_ling_spam.iterrows()):
        email_data = format_email(row, "spam", auth_pass=False)
        save_sample("spam", spam_count, email_data)
        spam_count += 1

print(f"Extracted {spam_count} spam samples.")

# --- 4. PHISHING SAMPLES (Target: 200) ---
# Extract 100 from Nazario (all label: 1) and 100 from CEAS_08 (label: 1)
nazario_path = os.path.join(base_dir, "Nazario.csv")
ceas_path = os.path.join(base_dir, "CEAS_08.csv")

phish_count = 0

if os.path.exists(nazario_path):
    df_naz = pd.read_csv(nazario_path)
    # Filter out empty body rows if any
    df_naz = df_naz.dropna(subset=["body"])
    sample_n = min(100, len(df_naz))
    df_naz_phish = df_naz.sample(n=sample_n, random_state=42)
    for i, (_, row) in enumerate(df_naz_phish.iterrows()):
        email_data = format_email(row, "phishing", auth_pass=False)
        save_sample("phishing", phish_count, email_data)
        phish_count += 1

if os.path.exists(ceas_path):
    df_ceas = pd.read_csv(ceas_path)
    df_ceas_phish = df_ceas[df_ceas["label"] == 1].sample(n=100, random_state=42)
    for i, (_, row) in enumerate(df_ceas_phish.iterrows()):
        email_data = format_email(row, "phishing", auth_pass=False)
        save_sample("phishing", phish_count, email_data)
        phish_count += 1

print(f"Extracted {phish_count} phishing samples.")

# --- 5. FRAUD SAMPLES (Target: 100) ---
# Extract 100 from Nigerian_Fraud (all label: 1)
fraud_path = os.path.join(base_dir, "Nigerian_Fraud.csv")

fraud_count = 0

if os.path.exists(fraud_path):
    df_fraud = pd.read_csv(fraud_path)
    df_fraud = df_fraud.dropna(subset=["body"])
    sample_n = min(100, len(df_fraud))
    df_fraud_samples = df_fraud.sample(n=sample_n, random_state=42)
    for i, (_, row) in enumerate(df_fraud_samples.iterrows()):
        email_data = format_email(row, "fraud", auth_pass=False)
        save_sample("fraud", fraud_count, email_data)
        fraud_count += 1

print(f"Extracted {fraud_count} fraud samples.")

# --- 6. GOLDEN SET ---
# Copy legitimate.eml and phishing.eml to golden_set
shutil.copy(os.path.join(base_dir, "legitimate.eml"), os.path.join(dest_dir, "golden_set", "legitimate.eml"))
shutil.copy(os.path.join(base_dir, "phishing.eml"), os.path.join(dest_dir, "golden_set", "phishing.eml"))

labels = {
  "legitimate.eml": {
    "label": "legitimate",
    "expectedRisk": "0-15"
  },
  "phishing.eml": {
    "label": "phishing",
    "expectedRisk": "90-100"
  }
}

with open(os.path.join(dest_dir, "golden_set", "labels.json"), "w") as out:
    json.dump(labels, out, indent=2)

print("Golden set configured successfully.")
