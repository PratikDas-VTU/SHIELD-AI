import os
import pandas as pd
import email
import re

def analyze_dataset(file_path):
    print(f"Analyzing {file_path}...")
    try:
        # Just sample up to 1000 rows to get the vibe
        df = pd.read_csv(file_path, nrows=1000, on_bad_lines='skip')
    except Exception as e:
        print(f"  Failed to read: {e}")
        return
        
    size = len(df)
    columns = list(df.columns)
    print(f"  Columns: {columns}")
    
    label_dist = {}
    if 'label' in df.columns:
        label_dist = df['label'].value_counts().to_dict()
    elif 'Class' in df.columns:
        label_dist = df['Class'].value_counts().to_dict()
        
    print(f"  Label Dist: {label_dist}")
    
    # Check for headers, URLs, attachments
    has_headers = 0
    has_urls = 0
    has_attachments = 0
    
    # Try to find the text column
    text_col = None
    for col in ['body', 'text', 'message', 'text_combined']:
        if col in df.columns:
            text_col = col
            break
            
    if text_col:
        for idx, row in df.iterrows():
            text = str(row[text_col])
            msg = email.message_from_string(text)
            
            # If msg has multiple items in keys(), it has headers
            if len(msg.keys()) > 3:
                has_headers += 1
                
            if re.search(r'https?://[^\s<>"]+|www\.[^\s<>"]+', text):
                has_urls += 1
                
            if msg.is_multipart() or re.search(r'(?i)\b[\w.-]+\.(?:pdf|docx|xlsx|xls|doc|zip|rar)\b', text):
                has_attachments += 1
                
    print(f"  Has Headers (est): {has_headers}/{size}")
    print(f"  Has URLs (est): {has_urls}/{size}")
    print(f"  Has Attachments (est): {has_attachments}/{size}")
    print()

def main():
    directory = 'test_emails'
    for f in os.listdir(directory):
        if f.endswith('.csv'):
            analyze_dataset(os.path.join(directory, f))

if __name__ == "__main__":
    main()
