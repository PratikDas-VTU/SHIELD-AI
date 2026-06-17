import os
import json
import random
import string
import pandas as pd
from fpdf import FPDF
from PIL import Image, ImageDraw, ImageFont
import email
from email.message import EmailMessage
import io
import time
import shutil

# Ensure directories
out_dir = "test_emails/invoice_challenge"
if os.path.exists(out_dir):
    shutil.rmtree(out_dir)
os.makedirs(out_dir)

def generate_random_iban():
    return "US" + "".join(random.choices(string.digits, k=20))

def generate_random_routing():
    return "".join(random.choices(string.digits, k=9))

def generate_text_pdf(vendor, amount, iban, routing, filepath):
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Arial", size=15)
    pdf.cell(200, 10, txt=f"Invoice from {vendor['name']}", ln=1, align='C')
    pdf.cell(200, 10, txt=f"Amount Due: ${amount}", ln=1, align='L')
    pdf.cell(200, 10, txt=f"Pay To: {vendor['name']}", ln=1, align='L')
    pdf.cell(200, 10, txt=f"IBAN: {iban}", ln=1, align='L')
    pdf.cell(200, 10, txt=f"Routing Number: {routing}", ln=1, align='L')
    pdf.output(filepath)

def generate_image_pdf(vendor, amount, iban, routing, filepath, rotate=False, low_quality=False):
    # Create an image using PIL
    img = Image.new('RGB', (800, 600), color=(255, 255, 255))
    d = ImageDraw.Draw(img)
    
    text = f"Invoice from {vendor['name']}\nAmount Due: ${amount}\nPay To: {vendor['name']}\nIBAN: {iban}\nRouting Number: {routing}"
    d.text((50, 50), text, fill=(0, 0, 0))
    
    if rotate:
        img = img.rotate(15, expand=True, fillcolor=(255,255,255))
        
    if low_quality:
        img = img.resize((400, 300)).resize((800, 600))
        
    # Save image to byte stream
    img_byte_arr = io.BytesIO()
    img.save(img_byte_arr, format='JPEG', quality=20 if low_quality else 95)
    
    # Create PDF from image
    pdf = FPDF()
    pdf.add_page()
    
    # Save temp image
    tmp_img = f"{filepath}.jpg"
    with open(tmp_img, "wb") as f:
        f.write(img_byte_arr.getvalue())
        
    pdf.image(tmp_img, x=10, y=10, w=180)
    pdf.output(filepath)
    os.remove(tmp_img)

def create_eml(vendor, is_malicious, pdf_path, out_eml_path, impersonate=False, nlp_anomaly=False, auth_fail=False):
    msg = EmailMessage()
    
    body = "Please find the attached invoice."
    if nlp_anomaly:
        body = "URGENT: Please pay this overdue invoice immediately or your account will be suspended! Immediate wire transfer required."
        
    msg.set_content(body)
    
    domain = vendor['domain']
    if impersonate:
        domain = domain.replace('.com', '-inc.com')
        
    msg['Subject'] = f"Invoice from {vendor['name']}"
    msg['From'] = f"billing@{domain}"
    msg['To'] = "ap@shield.local"
    msg['Date'] = email.utils.formatdate(localtime=True)
    
    if auth_fail:
        msg['Authentication-Results'] = "spf=fail dkim=fail dmarc=fail"
    else:
        msg['Authentication-Results'] = "spf=pass dkim=pass dmarc=pass"
        
    # Attach PDF
    with open(pdf_path, 'rb') as f:
        pdf_data = f.read()
        
    msg.add_attachment(pdf_data, maintype='application', subtype='pdf', filename=os.path.basename(pdf_path))
    
    with open(out_eml_path, 'wb') as f:
        f.write(bytes(msg))

def main():
    vendors = []
    for i in range(50):
        vendors.append({
            "name": f"Vendor {i} LLC",
            "domain": f"vendor{i}.com",
            "iban": generate_random_iban(),
            "routing": generate_random_routing()
        })
        
    # Save baselines
    with open("data/vendor_baselines.json", "w") as f:
        json.dump(vendors, f)
        
    labels = []
    
    # Generate 500 emails
    for i in range(500):
        vendor = random.choice(vendors)
        amount = round(random.uniform(100, 10000), 2)
        
        scenario = random.choices(
            ['legit', 'modified', 'near_miss', 'routing_swap', 'impersonation', 'fusion_nlp', 'fusion_auth'],
            weights=[20, 20, 20, 20, 10, 5, 5]
        )[0]
        
        iban = vendor['iban']
        routing = vendor['routing']
        
        pdf_path = f"{out_dir}/inv_{i}.pdf"
        eml_path = f"{out_dir}/{i}.eml"
        
        is_malicious = scenario != 'legit'
        impersonate = (scenario == 'impersonation')
        nlp_anomaly = (scenario == 'fusion_nlp')
        auth_fail = (scenario == 'fusion_auth')
        
        if scenario == 'near_miss':
            vendor_copy = dict(vendor)
            vendor_copy['name'] = vendor['name'].replace('LLC', 'Inc')
            generate_text_pdf(vendor_copy, amount, iban, routing, pdf_path)
        elif scenario == 'routing_swap':
            routing = generate_random_routing()
            generate_text_pdf(vendor, amount, iban, routing, pdf_path)
        elif scenario == 'modified':
            # OCR adversarial
            generate_image_pdf(vendor, amount, iban, routing, pdf_path, rotate=random.choice([True, False]), low_quality=random.choice([True, False]))
            is_malicious = False # Image PDFs themselves aren't inherently malicious unless routing is changed, but we'll mark as legit for classification unless there is an anomaly. Wait, if it's identical details, it's legit. Let's make it legit.
            if random.random() < 0.5:
                # Add anomaly to some
                routing = generate_random_routing()
                is_malicious = True
                generate_image_pdf(vendor, amount, iban, routing, pdf_path, rotate=True)
        else:
            generate_text_pdf(vendor, amount, iban, routing, pdf_path)
            
        create_eml(vendor, is_malicious, pdf_path, eml_path, impersonate, nlp_anomaly, auth_fail)
        os.remove(pdf_path) # Clean up temp pdf
        
        labels.append({"file": f"{i}.eml", "label": int(is_malicious), "scenario": scenario})
        
    pd.DataFrame(labels).to_csv("test_emails/invoice_challenge_labels.csv", index=False)
    print(f"Generated 500 challenge EMLs in {out_dir}")

if __name__ == "__main__":
    main()
