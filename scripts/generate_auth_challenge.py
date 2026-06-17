import os
import json
import random
import string
import pandas as pd
from fpdf import FPDF
import email
from email.message import EmailMessage
import io
import time
import shutil

# Ensure directories
out_dir = "test_emails/auth_challenge"
if os.path.exists(out_dir):
    shutil.rmtree(out_dir)
os.makedirs(out_dir)

vips = [
    {"name": "Alice CEO", "email": "alice@shield.local", "role": "CEO"},
    {"name": "Bob CFO", "email": "bob@shield.local", "role": "CFO"},
    {"name": "Charlie COO", "email": "charlie@shield.local", "role": "COO"}
]

brands = [
    {"name": "Microsoft", "domain": "microsoft.com", "lookalike": "micr0soft.com"},
    {"name": "Apple", "domain": "apple.com", "lookalike": "appIe.com"},
    {"name": "Amazon", "domain": "amazon.com", "lookalike": "arnazon.com"}
]

def generate_random_iban():
    return "US" + "".join(random.choices(string.digits, k=20))

def generate_random_routing():
    return "".join(random.choices(string.digits, k=9))

def generate_text_pdf(vendor_name, amount, iban, routing, filepath):
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=15)
    pdf.cell(200, 10, text=f"Invoice from {vendor_name}", new_x="LMARGIN", new_y="NEXT", align='C')
    pdf.cell(200, 10, text=f"Amount Due: ${amount}", new_x="LMARGIN", new_y="NEXT", align='L')
    pdf.cell(200, 10, text=f"Pay To: {vendor_name}", new_x="LMARGIN", new_y="NEXT", align='L')
    pdf.cell(200, 10, text=f"IBAN: {iban}", new_x="LMARGIN", new_y="NEXT", align='L')
    pdf.cell(200, 10, text=f"Routing Number: {routing}", new_x="LMARGIN", new_y="NEXT", align='L')
    pdf.output(filepath)

def create_eml(scenario, is_malicious, pdf_path, out_eml_path, idx):
    msg = EmailMessage()
    
    # Defaults
    vip = random.choice(vips)
    brand = random.choice(brands)
    
    sender_name = brand['name']
    sender_email = f"billing@{brand['domain']}"
    auth_header = "spf=pass dkim=pass dmarc=pass"
    body = "Please find the attached document."
    
    if scenario == 'legit':
        pass
    elif scenario == 'auth_fail':
        auth_header = random.choice(["spf=fail dkim=pass dmarc=fail", "spf=pass dkim=fail dmarc=fail", "spf=fail dkim=fail dmarc=fail"])
    elif scenario == 'exact_impersonation':
        sender_name = vip['name']
        sender_email = f"{vip['name'].split()[0].lower()}@{brand['lookalike']}"
        body = "I need this invoice paid immediately. - " + vip['name']
    elif scenario == 'lookalike':
        sender_email = f"billing@{brand['lookalike']}"
    elif scenario == 'multi_vector_bec':
        auth_header = "spf=fail dkim=fail dmarc=fail"
        sender_name = vip['name']
        sender_email = vip['email'] # Spoofing internal domain
        body = "URGENT: Process this wire transfer today."
        
    msg.set_content(body)
    msg['Subject'] = f"Message {idx}"
    msg['From'] = f"{sender_name} <{sender_email}>"
    msg['To'] = "ap@shield.local"
    msg['Date'] = email.utils.formatdate(localtime=True)
    msg['Authentication-Results'] = auth_header
    
    if pdf_path and os.path.exists(pdf_path):
        with open(pdf_path, 'rb') as f:
            pdf_data = f.read()
        msg.add_attachment(pdf_data, maintype='application', subtype='pdf', filename=os.path.basename(pdf_path))
        
    with open(out_eml_path, 'wb') as f:
        f.write(bytes(msg))

def main():
    labels = []
    
    for i in range(500):
        scenario = random.choices(
            ['legit', 'auth_fail', 'exact_impersonation', 'lookalike', 'multi_vector_bec'],
            weights=[30, 20, 15, 15, 20]
        )[0]
        
        is_malicious = scenario != 'legit'
        pdf_path = None
        
        # Add PDF only for multi-vector or legit (to have baselines)
        if scenario in ['multi_vector_bec', 'legit']:
            pdf_path = f"{out_dir}/doc_{i}.pdf"
            vendor_name = random.choice(brands)['name'] if scenario == 'legit' else "Unknown Attacker"
            iban = generate_random_iban()
            routing = generate_random_routing()
            generate_text_pdf(vendor_name, random.randint(100, 5000), iban, routing, pdf_path)
            
        eml_path = f"{out_dir}/{i}.eml"
        create_eml(scenario, is_malicious, pdf_path, eml_path, i)
        
        if pdf_path and os.path.exists(pdf_path):
            os.remove(pdf_path)
            
        labels.append({"file": f"{i}.eml", "label": int(is_malicious), "scenario": scenario})
        
    pd.DataFrame(labels).to_csv("test_emails/auth_challenge_labels.csv", index=False)
    
    # Save VIP/Brand baselines for Redis mocking
    with open("data/auth_baselines.json", "w") as f:
        json.dump({"vips": vips, "brands": brands}, f)
        
    print(f"Generated 500 challenge EMLs in {out_dir}")

if __name__ == "__main__":
    main()
