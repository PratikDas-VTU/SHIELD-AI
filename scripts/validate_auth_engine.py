import os
import sys
import json
import time
import pandas as pd
import xgboost as xgb
import shap

sys.path.append(os.path.join(os.path.dirname(os.path.dirname(__file__)), 'src'))

from shield.core.pipeline import Pipeline
from shield.core.models import EmailDocument, AuthenticationResults, ParsingStatistics, Attachment
from shield.threatintel.redis_client import RedisClient

def populate_redis():
    redis = RedisClient()
        
    with open("data/auth_baselines.json", "r") as f:
        data = json.load(f)
        vips = data["vips"]
        brands = data["brands"]
        
    for brand in brands:
        domain = brand['domain']
        profile = {
            "reputation_score": 0.0,
            "threat_categories": [],
            "last_seen": time.time(),
            "first_seen": time.time() - 31536000 # 1 year ago
        }
        if redis.client:
            redis.client.set(f"profile:domain:{domain}", json.dumps(profile))
            redis.client.set(f"rel:{domain}:ap@shield.local", json.dumps({"trust_score": 1.0}))
        else:
            redis._mock_cache[f"profile:domain:{domain}"] = json.dumps(profile)
            redis._mock_cache[f"rel:{domain}:ap@shield.local"] = json.dumps({"trust_score": 1.0})
            
    for vip in vips:
        if redis.client:
            redis.client.set(f"vip:name:{vip['name']}", json.dumps(vip))
        else:
            redis._mock_cache[f"vip:name:{vip['name']}"] = json.dumps(vip)

def run_extraction():
    df = pd.read_csv("test_emails/auth_challenge_labels.csv")
    pipeline = Pipeline()
    
    # Ensure Redis mock retains data
    if not pipeline.ti_engine.redis.client:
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
        filepath = os.path.join("test_emails/auth_challenge", row['file'])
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
                    payload = part.get_payload(decode=True)
                    tmp_path = f"tmp_auth_{filename}"
                    with open(tmp_path, "wb") as tmpf:
                        tmpf.write(payload)
                        
                    attachments.append(Attachment(
                        filename=tmp_path,
                        content_type=part.get_content_type(),
                        size_bytes=len(payload),
                        sha256_hash="dummy"
                    ))
                    
        doc = EmailDocument(
            id=f"auth_doc_{idx}",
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
    out_df.to_csv("data/auth_challenge_features.csv", index=False)
    print(f"Extraction complete in {time.time()-start_time:.2f}s")
    return out_df

def run_analysis(df):
    print("\n--- Campaign 6 Success Metrics ---")
    
    # Coverage
    auth_fail_cov = (df[['Auth_SPF_Fail', 'Auth_DKIM_Fail', 'Auth_DMARC_Fail']].max(axis=1) > 0).mean()
    brand_cov = (df['Brand_Mismatch'] > 0).mean()
    print(f"Auth Failure Feature Coverage: {auth_fail_cov*100:.2f}%")
    print(f"Brand Mismatch Feature Coverage: {brand_cov*100:.2f}%")
    
    # Train XGBoost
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
    
    print("\n--- SHAP Feature Importance (Top 10) ---")
    for name, imp in feature_importance[:10]:
        print(f"  {name:<30} | {imp:.4f}")
        
    print("\n--- Fusion Score Isolation Tests ---")
    for scenario in df['scenario'].unique():
        subset = df[df['scenario'] == scenario]
        if len(subset) > 0:
            X_sub = subset[feature_names].values
            y_prob = model.predict_proba(X_sub)[:, 1]
            print(f"  Scenario: {scenario:<20} | Avg Malicious Prob: {y_prob.mean():.4f}")

if __name__ == "__main__":
    populate_redis()
    if not os.path.exists("data/auth_challenge_features.csv"):
        df = run_extraction()
    else:
        df = pd.read_csv("data/auth_challenge_features.csv")
    run_analysis(df)
