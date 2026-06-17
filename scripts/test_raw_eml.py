import requests
import hashlib

BASE_URL = "http://localhost:8000"

raw_eml = b"""From: attacker@evil.com
To: victim@company.com
Subject: Urgent: Invoice Attached
Date: Mon, 16 Jun 2026 10:00:00 -0000
Content-Type: multipart/mixed; boundary="boundary-string"

--boundary-string
Content-Type: text/plain; charset="utf-8"

Please find the attached invoice. It is extremely urgent.
Login here to view details: http://evil.com/login

--boundary-string
Content-Type: application/pdf; name="invoice.pdf"
Content-Disposition: attachment; filename="invoice.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjcKCjEgMCBvYmogICUgZW50cnkgcG9pbnQKPDwKICAvVHlwZSAvQ2F0YWxvZwog
IC9QYWdlcyAyIDAgUgo+PgplbmRvYmoKCjIgMCBvYmoKPDwKICAvVHlwZSAvUGFnZXMKICAv
TWVkaWFCb3ggWyAwIDAgMjAwIDIwMCBdCiAgL0NvdW50IDEKICAvS2lkcyBbIDMgMCBSIF0K
Pj4KZW5kb2JqCgozIDAgb2JqCjw8CiAgL1R5cGUgL1BhZ2UKICAvUGFyZW50IDIgMCBSCiAg
L1Jlc291cmNlcyA8PAogICAgL0ZvbnQgPDwKICAgICAgL0YxIDQgMCBSCgkJPj4KICA+Pgog
IC9Db250ZW50cyA1IDAgUgo+PgplbmRvYmoKCjQgMCBvYmoKPDwKICAvVHlwZSAvRm9udAog
IC9TdWJ0eXBlIC9UeXBlMQogIC9CYXNlRm9udCAvVGltZXMtUm9tYW4KPj4KZW5kb2JqCgo1
IDAgb2JqCjw8IC9MZW5ndGggNDQgPj4Kc3RyZWFtCkJUCjcwIDUwIFRECi9GMSAxMiBUZgo8
SGVsbG8sIHdvcmxkIT4gVGoKRVQKZW5kc3RyZWFtCmVuZG9iagoKeHJlZgowIDYKMDAwMDAw
MDAwMCA2NTUzNSBmIAowMDAwMDAwMDEwIDAwMDAwIG4gCjAwMDAwMDAwNjggMDAwMDAgbiAK
MDAwMDAwMDExNyAwMDAwMCBuIAowMDAwMDAwMjU5IDAwMDAwIG4gCjAwMDAwMDAzNDkgMDAw
MDAgbiAKdHJhaWxlcgo8PAogIC9TaXplIDYKICAvUm9vdCAxIDAgUgo+PgpzdGFydHhyZWYK
NDQ0CiUlRU9GCg==
--boundary-string--
"""

def test_eml_upload():
    doc_id = hashlib.sha256(raw_eml).hexdigest()[:12]
    print(f"Uploading EML bytes ({len(raw_eml)} bytes)...")
    r = requests.post(
        f"{BASE_URL}/api/v1/analyze/eml", 
        data=raw_eml,
        headers={"Content-Type": "message/rfc822"}
    )
    print(f"Response: {r.status_code} - {r.text}")
    
if __name__ == "__main__":
    test_eml_upload()
