import os
import random
import email
from email.message import EmailMessage
import uuid
import datetime

OUTPUT_DIR = "data/eml_corpus"
os.makedirs(OUTPUT_DIR, exist_ok=True)

# ---------------------------------------------------------
# Templates & Data
# ---------------------------------------------------------

BENIGN_DOMAINS = ["example.com", "company.com", "internal.org", "vendor-partner.net"]
PHISHING_DOMAINS = ["login-update-security.com", "auth-verify-portal.net", "secure-msg-center.org"]
BEC_DOMAINS = ["c0mpany.com", "rnicrosoft.com", "company-ceo.com"]

BENIGN_SUBJECTS = ["Q3 Marketing Review", "Lunch tomorrow?", "Invoice 40192", "Project Sync", "Happy Friday"]
PHISHING_SUBJECTS = ["URGENT: Password Expiry Notice", "Action Required: Account Suspended", "Security Alert: New Login"]
BEC_SUBJECTS = ["Are you at your desk?", "Urgent Wire Transfer Request", "Confidential: Acquisition"]
INVOICE_SUBJECTS = ["Overdue Invoice #9910", "Remittance Advice - Updated Bank Details", "Payment Confirmation Needed"]
QR_SUBJECTS = ["MFA Setup Required - Scan QR", "Building Access Code", "Authenticator Migration"]

def make_eml(category: str, subject: str, sender: str, body_html: str, include_attachment: bool = False, attachment_name: str = "", attachment_data: bytes = b""):
    msg = EmailMessage()
    msg['Message-ID'] = f"<{uuid.uuid4()}@{sender.split('@')[-1]}>"
    msg['Date'] = datetime.datetime.now().strftime("%a, %d %b %Y %H:%M:%S +0000")
    msg['Subject'] = subject
    msg['From'] = sender
    msg['To'] = "employee@company.com"
    
    # Auth headers
    spf = "pass"
    dkim = "pass"
    dmarc = "pass"
    
    if category in ["phishing", "bec"]:
        # Simulate auth failures for some
        if random.random() < 0.4:
            spf = "fail"
            dkim = "fail"
    
    auth_header = f"spf={spf} smtp.mailfrom={sender}; dkim={dkim}; dmarc={dmarc}"
    msg['Authentication-Results'] = auth_header
    
    if category == "bec":
        # Add a deceptive reply-to
        msg['Reply-To'] = f"ceo.personal@{random.choice(['gmail.com', 'yahoo.com'])}"
        
    msg.set_content("Please view this email in an HTML client.")
    msg.add_alternative(body_html, subtype='html')
    
    if include_attachment:
        maintype, subtype = "application", "octet-stream"
        if attachment_name.endswith(".pdf"):
            subtype = "pdf"
        elif attachment_name.endswith(".png"):
            maintype, subtype = "image", "png"
            
        msg.add_attachment(attachment_data or b"dummy data", maintype=maintype, subtype=subtype, filename=attachment_name)
        
    return bytes(msg)

def generate_corpus():
    count = 0
    
    # 1. Benign (500)
    for _ in range(500):
        sender = f"user{random.randint(1,100)}@{random.choice(BENIGN_DOMAINS)}"
        subject = random.choice(BENIGN_SUBJECTS)
        body = f"<html><body><p>Hello, please see the attached document or let me know if you have questions.</p></body></html>"
        has_att = random.random() < 0.3
        raw = make_eml("benign", subject, sender, body, has_att, "document.pdf")
        with open(f"{OUTPUT_DIR}/benign_{count}.eml", "wb") as f:
            f.write(raw)
        count += 1
        
    # 2. Phishing (250)
    for _ in range(250):
        sender = f"security@{random.choice(PHISHING_DOMAINS)}"
        subject = random.choice(PHISHING_SUBJECTS)
        body = f"<html><body><p>Your password expires in 24 hours. Click <a href='https://github.com/login'>here</a> to update it immediately.</p></body></html>"
        raw = make_eml("phishing", subject, sender, body)
        with open(f"{OUTPUT_DIR}/phishing_{count}.eml", "wb") as f:
            f.write(raw)
        count += 1
        
    # 3. BEC (100)
    for _ in range(100):
        sender = f"CEO <ceo@{random.choice(BEC_DOMAINS)}>"
        subject = random.choice(BEC_SUBJECTS)
        body = f"<html><body><p>I am in a meeting. I need you to process a wire transfer immediately. Reply to this email.</p></body></html>"
        raw = make_eml("bec", subject, sender, body)
        with open(f"{OUTPUT_DIR}/bec_{count}.eml", "wb") as f:
            f.write(raw)
        count += 1
        
    # 4. Invoice Fraud (100)
    for _ in range(100):
        sender = f"accounts@{random.choice(BENIGN_DOMAINS)}" # Compromised vendor
        subject = random.choice(INVOICE_SUBJECTS)
        body = f"<html><body><p>Please find the attached invoice. Note that our banking details have changed.</p></body></html>"
        raw = make_eml("invoice", subject, sender, body, True, "invoice_updated.pdf")
        with open(f"{OUTPUT_DIR}/invoice_{count}.eml", "wb") as f:
            f.write(raw)
        count += 1
        
    # 5. QR Phishing (50)
    for _ in range(50):
        sender = f"it-support@{random.choice(PHISHING_DOMAINS)}"
        subject = random.choice(QR_SUBJECTS)
        body = f"<html><body><p>Scan the attached QR code to setup your new MFA token.</p></body></html>"
        # We don't need a real QR code payload since VisualEngine will likely trigger on keywords or we can just mock it
        # Actually, VisualEngine has a mock for QR. Let's just attach a dummy png.
        raw = make_eml("qr", subject, sender, body, True, "mfa_setup.png")
        with open(f"{OUTPUT_DIR}/qr_{count}.eml", "wb") as f:
            f.write(raw)
        count += 1
        
    # 6. Redirect (50)
    for _ in range(50):
        sender = f"alerts@{random.choice(PHISHING_DOMAINS)}"
        subject = "Account Notification"
        body = f"<html><body><p>Click <a href='https://httpbin.org/redirect/3'>here</a> to view your secure message.</p></body></html>"
        raw = make_eml("redirect", subject, sender, body)
        with open(f"{OUTPUT_DIR}/redirect_{count}.eml", "wb") as f:
            f.write(raw)
        count += 1
        
    print(f"Generated {count} EML files in {OUTPUT_DIR}")

if __name__ == "__main__":
    generate_corpus()
