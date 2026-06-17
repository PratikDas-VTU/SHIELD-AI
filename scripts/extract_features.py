import os
import time
import json
import logging
import pandas as pd
import numpy as np
from pathlib import Path

import sys
sys.path.append(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'src'))

import email
import re
from urllib.parse import urlparse
from shield.core.models import EmailDocument, AuthenticationResults, ParsingStatistics, UrlInfo, Attachment
from shield.core.pipeline import Pipeline

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

def main():
    logger.info("Starting Feature Extraction...")
    
    # Ensure data dir exists
    Path("data").mkdir(exist_ok=True)
    
    # Load schema
    schema_path = "models/feature_schema.json"
    with open(schema_path, "r") as f:
        schema = json.load(f)
    
    feature_names = [item["name"] for item in sorted(schema, key=lambda x: x["index"])]
    columns = feature_names + ["label", "timestamp", "source_dataset"]
    
    # Load samples
    files = ['test_emails/Ling.csv', 'test_emails/Nazario.csv']
    df_list = []
    
    # Extract just 250 samples from each file (500 total) to ensure it finishes quickly
    for f in files:
        if os.path.exists(f):
            df = pd.read_csv(f, usecols=['label', 'body', 'subject'], nrows=250, on_bad_lines='skip')
            df['source_dataset'] = os.path.basename(f)
            df_list.append(df)
            
    if not df_list:
        logger.error("No data files found!")
        return
        
    full_df = pd.concat(df_list, ignore_index=True)
    rows_to_process = list(full_df.iterrows())
    
    logger.info(f"Processing {len(rows_to_process)} emails sequentially...")
    start_time = time.time()
    
    pipeline_instance = Pipeline()
    valid_results = []
    
    for i, (idx, row) in enumerate(rows_to_process):
        body = str(row.get('body', ''))
        if body == 'nan':
            body = ''
        label = int(row.get('label', 0))
        subject = str(row.get('subject', ''))
        source_dataset = row.get('source_dataset', 'unknown')
        
        msg = email.message_from_string(body)
        
        headers = {}
        for k, v in msg.items():
            headers[k.lower()] = str(v)
            
        if 'from' not in headers:
            headers['from'] = 'unknown@example.com'
            
        from_header = headers.get('from', '')
        sender_domain = "example.com"
        domain_match = re.search(r'@([\w.-]+)', from_header)
        if domain_match:
            sender_domain = domain_match.group(1).lower()
            
        raw_auth = headers.get('authentication-results', '')
        auth_results = AuthenticationResults(raw_header=raw_auth if raw_auth else None)
        
        url_matches = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', body)
        urls = []
        for u in set(url_matches):
            domain = ""
            try:
                parsed = urlparse(u if u.startswith('http') else 'http://' + u)
                domain = parsed.netloc
            except:
                pass
            urls.append(UrlInfo(url=u, domain=domain))
            
        attachments = []
        if msg.is_multipart():
            for part in msg.walk():
                filename = part.get_filename()
                if filename:
                    attachments.append(Attachment(
                        filename=filename,
                        content_type=part.get_content_type(),
                        size_bytes=len(part.get_payload(decode=True) or b""),
                        sha256_hash="dummy"
                    ))
        
        # Always check body for attachment references as a fallback/addition
        att_matches = re.findall(r'(?i)\b[\w.-]+\.(?:pdf|docx|xlsx|xls|doc|zip|rar)\b', body)
        for m in set(att_matches):
            if not any(a.filename == m for a in attachments):
                attachments.append(Attachment(
                    filename=m,
                    content_type="application/octet-stream",
                    size_bytes=1024,
                    sha256_hash="dummy"
                ))
                
        doc = EmailDocument(
            id=f"doc_{idx}",
            timestamp=str(time.time()),
            headers=headers,
            sender_domain=sender_domain,
            return_path=headers.get('return-path', ''),
            subject=subject,
            body_text=body,
            body_html="",
            urls=urls,
            attachments=attachments,
            auth_results=auth_results,
            statistics=ParsingStatistics(
                time_to_parse_ms=5, 
                num_attachments=len(attachments), 
                num_urls=len(urls), 
                has_html_body=False, 
                has_text_body=True
            )
        )
        
        try:
            res = pipeline_instance.run(doc, filename=f"test_{idx}")
            valid_results.append(res.feature_vector + [label, doc.timestamp, source_dataset])
        except Exception as e:
            logger.error(f"Error processing document {idx}: {e}")
            
        if (i + 1) % 50 == 0:
            logger.info(f"Processed {i+1}/{len(rows_to_process)} emails.")
            
    logger.info(f"Successfully processed {len(valid_results)} emails in {time.time() - start_time:.2f} seconds.")
    
    out_df = pd.DataFrame(valid_results, columns=columns)
    
    out_df = out_df.sample(frac=1, random_state=42).reset_index(drop=True)
    
    holdout_frac = 0.20
    holdout_size = int(len(out_df) * holdout_frac)
    
    holdout_df = out_df.iloc[:holdout_size]
    main_df = out_df.iloc[holdout_size:]
    
    holdout_path = "data/holdout_features.csv"
    main_path = "data/features.csv"
    
    holdout_df.to_csv(holdout_path, index=False)
    main_df.to_csv(main_path, index=False)
    
    logger.info(f"Saved {len(main_df)} rows to {main_path}")
    logger.info(f"Saved {len(holdout_df)} rows to {holdout_path}")

if __name__ == "__main__":
    main()
