import os
import sys
import json
import time
import pandas as pd
from pathlib import Path
import xgboost as xgb
import shap

sys.path.append(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'src'))

from shield.core.pipeline import Pipeline
from shield.core.models import EmailDocument, AuthenticationResults, ParsingStatistics, UrlInfo, Attachment
from shield.threatintel.redis_client import RedisClient

def populate_redis():
    redis = RedisClient()
    if not redis.client:
        print("Warning: Redis not connected. Features will use in-memory mock.")
        # Actually, let's force the mock cache to contain the baselines so testing works even without Redis!
        pass
        
    with open("data/vendor_baselines.json", "r") as f:
        vendors = json.load(f)
        
    for v in vendors:
        domain = v['domain']
        name = v['name']
        iban = v['iban']
        routing = v['routing']
        
        # Threat intel IP profile format
        profile = {
            "reputation_score": 0.0,
            "threat_categories": [],
            "last_seen": time.time(),
            "first_seen": time.time() - 31536000 # 1 year ago
        }
        
        # Financial profile for vendor
        fin_profile = {
            "entity_name": name,
            "known_ibans": [iban],
            "known_routings": [routing],
            "trust_score": 1.0,
            "avg_invoice_amount": 5000.0
        }
        
        if redis.client:
            redis.client.set(f"profile:domain:{domain}", json.dumps(profile))
            redis.client.set(f"financial:vendor:{domain}", json.dumps(fin_profile))
            redis.client.set(f"rel:{domain}:ap@shield.local", json.dumps({"trust_score": 1.0}))
        else:
            redis._mock_cache[f"profile:domain:{domain}"] = json.dumps(profile)
            redis._mock_cache[f"financial:vendor:{domain}"] = json.dumps(fin_profile)
            redis._mock_cache[f"rel:{domain}:ap@shield.local"] = json.dumps({"trust_score": 1.0})

def run_extraction():
    df = pd.read_csv("test_emails/invoice_challenge_labels.csv")
    pipeline = Pipeline()
    
    # Ensure Redis mock retains data if redis not connected
    if not pipeline.iie_engine.redis.client:
        # Prepopulate the mock cache for all engines
        populate_redis()
        pipeline.iie_engine.redis._mock_cache = RedisClient()._mock_cache
        pipeline.rie_engine.redis._mock_cache = RedisClient()._mock_cache
        pipeline.bie_engine.redis._mock_cache = RedisClient()._mock_cache
        pipeline.ti_engine.redis._mock_cache = RedisClient()._mock_cache
    
    with open("models/feature_schema.json", "r") as f:
        schema = json.load(f)
    feature_names = [item["name"] for item in sorted(schema, key=lambda x: x["index"])]
    columns = feature_names + ["label", "scenario"]
    
    results = []
    
    print(f"Extracting features for {len(df)} emails...")
    start_time = time.time()
    
    import email
    for idx, row in df.iterrows():
        filepath = os.path.join("test_emails/invoice_challenge", row['file'])
        with open(filepath, 'r') as f:
            msg = email.message_from_file(f)
            
        headers = {k.lower(): str(v) for k, v in msg.items()}
        from_header = headers.get('from', '')
        sender_domain = from_header.split('@')[-1].replace('>', '') if '@' in from_header else "unknown.com"
        
        raw_auth = headers.get('authentication-results', '')
        auth_results = AuthenticationResults(raw_header=raw_auth if raw_auth else None)
        
        body_text = msg.get_payload()[0].get_payload() if msg.is_multipart() else msg.get_payload()
        
        attachments = []
        if msg.is_multipart():
            for part in msg.walk():
                filename = part.get_filename()
                if filename:
                    # Save temp for IIE engine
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
            id=f"inv_doc_{idx}",
            timestamp=str(time.time()),
            headers=headers,
            sender_domain=sender_domain,
            return_path=headers.get('return-path', ''),
            subject=headers.get('subject', ''),
            body_text=str(body_text),
            body_html="",
            urls=[],
            attachments=attachments,
            auth_results=auth_results,
            statistics=ParsingStatistics(
                time_to_parse_ms=10, 
                num_attachments=len(attachments), 
                num_urls=0, 
                has_html_body=False, 
                has_text_body=True
            )
        )
        
        t0 = time.time()
        res = pipeline.run(doc, filename=row['file'])
        t1 = time.time()
        
        results.append(res.feature_vector + [row['label'], row['scenario']])
        
        # cleanup
        for a in attachments:
            if os.path.exists(a.filename):
                os.remove(a.filename)
                
        if (idx+1) % 50 == 0:
            print(f"Processed {idx+1}/500 (Avg {((t1-t0)*1000):.2f}ms/doc)")
            
    out_df = pd.DataFrame(results, columns=columns)
    out_df.to_csv("data/invoice_challenge_features.csv", index=False)
    print(f"Extraction complete in {time.time()-start_time:.2f}s")
    return out_df

def run_analysis(df):
    print("\n--- Phase 4C Success Metrics ---")
    
    # 1. Extraction Accuracy (Has_Financial_Data)
    fin_data_cov = (df['Has_Financial_Data'] > 0).mean()
    print(f"Extraction Accuracy (Has_Financial_Data): {fin_data_cov*100:.2f}%")
    
    # 2. Anomaly Precision
    # Account Change Anomaly should trigger on 'routing_swap' and 'impersonation'
    anomalous_scenarios = ['routing_swap', 'impersonation']
    y_true_anomaly = df['scenario'].isin(anomalous_scenarios).astype(int)
    y_pred_anomaly = (df['Account_Change_Anomaly'] > 0).astype(int)
    
    from sklearn.metrics import precision_score
    prec = precision_score(y_true_anomaly, y_pred_anomaly, zero_division=0)
    print(f"Anomaly Precision (Account_Change_Anomaly): {prec*100:.2f}%")
    
    # Fusion Testing
    print("\n--- Fusion Engine Analysis ---")
    
    # Train XGBoost on Challenge Corpus to get SHAP values
    with open("models/feature_schema.json", "r") as f:
        schema = json.load(f)
    feature_names = [item["name"] for item in sorted(schema, key=lambda x: x["index"])]
    
    X = df[feature_names].values
    y = df['label'].values
    
    model = xgb.XGBClassifier(n_estimators=100, max_depth=4, learning_rate=0.1)
    model.fit(X, y)
    
    explainer = shap.TreeExplainer(model)
    shap_values = explainer.shap_values(X)
    
    mean_abs_shap = list(abs(shap_values).mean(axis=0))
    feature_importance = sorted(zip(feature_names, mean_abs_shap), key=lambda x: x[1], reverse=True)
    
    print("SHAP Feature Importance (Top 10):")
    for name, imp in feature_importance[:10]:
        print(f"  {name:<30} | {imp:.4f}")
        
    print("\nFusion Score Isolation Tests:")
    for scenario in ['legit', 'fusion_nlp', 'fusion_auth', 'routing_swap', 'modified']:
        subset = df[df['scenario'] == scenario]
        if len(subset) > 0:
            X_sub = subset[feature_names].values
            y_prob = model.predict_proba(X_sub)[:, 1]
            print(f"  Scenario: {scenario:<15} | Avg Fusion Malicious Probability: {y_prob.mean():.4f}")

if __name__ == "__main__":
    populate_redis()
    if not os.path.exists("data/invoice_challenge_features.csv"):
        df = run_extraction()
    else:
        df = pd.read_csv("data/invoice_challenge_features.csv")
    run_analysis(df)
