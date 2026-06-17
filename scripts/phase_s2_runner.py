import os
import sys
import time
import glob
import subprocess
import requests
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CORPUS_DIR = os.path.join(ROOT, "data", "eml_corpus")
DB_PATH = os.path.join(ROOT, "shield_shadow.db")

def submit_eml(filepath):
    url = "http://localhost:8000/api/v1/analyze/eml"
    try:
        with open(filepath, "rb") as f:
            headers = {
                "Content-Type": "message/rfc822",
                "X-API-Key": "system-shadow-key"
            }
            resp = requests.post(url, data=f.read(), headers=headers, timeout=10)
            return resp.status_code in [200, 202]
    except Exception as e:
        print(f"Error submitting {filepath}: {e}")
        return False

def run_campaign():
    # 0. Clean DB
    print("Clearing shadow_verdicts and queue...")
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.execute("DELETE FROM shadow_verdicts")
        conn.execute("DELETE FROM queue")
        conn.commit()
        conn.close()
    except Exception as e:
        pass

    # 1. Start gateway
    print("Starting shadow_gateway...")
    env = os.environ.copy()
    env["PYTHONPATH"] = os.path.join(ROOT, "src")
    env["SHIELD_DETONATION_WORKERS"] = "15"
    env["SHIELD_FUSION_MODE"] = "shadow"
    env["SHIELD_ENABLE_QR_SCAN"] = "true"
    env["SHIELD_QUEUE_BACKEND"] = "sqlite"
    
    gateway_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "shield.api.shadow_gateway:app", "--host", "127.0.0.1", "--port", "8000"],
        env=env,
        cwd=ROOT
    )
    
    # Wait for boot
    time.sleep(5)
    
    emls = glob.glob(f"{CORPUS_DIR}/*.eml")
    if not emls:
        print("No EMLs found!")
        gateway_proc.terminate()
        return
        
    print(f"Submitting {len(emls)} EMLs...")
    success_count = 0
    t0 = time.time()
    
    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(submit_eml, emls))
        
    success_count = sum(results)
    print(f"Submitted {success_count}/{len(emls)} successfully in {time.time()-t0:.2f}s")
    
    # Wait for detonation to finish
    print("Waiting for detonation queue to clear...")
    while True:
        try:
            health = requests.get("http://localhost:8000/api/v1/health", timeout=5).json()
            queue_depth = health.get("detonation_queue_depth", 0)
            print(f"Queue depth: {queue_depth}")
            if queue_depth == 0:
                # Give it a couple seconds to process DB writes
                time.sleep(3)
                break
            time.sleep(5)
        except Exception as e:
            print("Health check failed:", e)
            time.sleep(5)
            
    # Check DB to ensure enriched
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM shadow_verdicts WHERE detonation_completed_at IS NOT NULL")
        enriched = c.fetchone()[0]
        print(f"Enriched verdicts in DB: {enriched}/{len(emls)}")
        conn.close()
    except Exception as e:
        print("DB check failed:", e)
        
    # Shutdown
    print("Shutting down gateway...")
    gateway_proc.terminate()
    gateway_proc.wait()
    print("Campaign execution complete.")

if __name__ == "__main__":
    run_campaign()
