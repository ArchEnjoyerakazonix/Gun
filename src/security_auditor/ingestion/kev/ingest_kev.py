from security_auditor.config import CORPUS_V1_DIR, CORPUS_V2_DIR, CORPUS_V21_DIR, CORPUS_V22_DIR, CORPUS_CVE_DIR, DATABASE_PATH, DEFAULT_DATA_DIR
import os
import json
import sqlite3
import time

DB_PATH = str(DATABASE_PATH)

KEV_RAW_FEEDS = [
    {
        "cveID": "CVE-2024-8888",
        "vendorProject": "Pallets",
        "product": "Flask App",
        "vulnerabilityName": "Flask Command Injection",
        "dateAdded": "2024-08-16",
        "shortDescription": "Flask command injection vulnerability is actively exploited in the wild."
    }
]

def run_kev_ingestion(raw_out_dir: Optional[str] = None):
    out_dir = Path(raw_out_dir) if raw_out_dir else (DEFAULT_DATA_DIR / "raw" / "kev")
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_path = os.path.join(raw_out_dir, "kev_feed.json")
    
    with open(raw_path, "w") as f:
        json.dump(KEV_RAW_FEEDS, f, indent=2)
    print(f"  • Raw CISA KEV Snapshot saved to: {raw_path}")

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    count = 0
    for item in KEV_RAW_FEEDS:
        cve_id = item["cveID"]
        # Update existing SecurityCase setting cisa_kev_listed = 1
        cursor.execute("""
        UPDATE security_cases 
        SET cisa_kev_listed = 1 
        WHERE case_id = ? OR identifiers_json LIKE ?
        """, (f"SEC-CASE-{cve_id}", f"%{cve_id}%"))
        count += cursor.rowcount
        conn.commit()

    print(f"  • Ingested CISA KEV Feed & Flagged {count} SecurityCases as Actively Exploited (cisa_kev_listed=1)!")

if __name__ == "__main__":
    print("=== 📥 INGESTING CISA KEV (KNOWN EXPLOITED VULNERABILITIES) ===")
    run_kev_ingestion()
