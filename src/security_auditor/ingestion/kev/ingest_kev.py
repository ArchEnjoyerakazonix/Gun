from pathlib import Path
from typing import Optional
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

def run_kev_ingestion(raw_out_dir: Optional[str] = None, *, sample_db: Optional[str] = None):
    """Import bundled demo data only into an explicitly chosen sample database."""
    if not sample_db or Path(sample_db).expanduser().resolve() == Path(DATABASE_PATH).expanduser().resolve():
        raise ValueError("Sample ingestion requires an explicit sample_db separate from the production database")
    out_dir = Path(raw_out_dir) if raw_out_dir else (Path(sample_db).expanduser().parent / "gun-sample-data" / "kev")
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_path = out_dir / "kev_feed.json"
    
    with open(raw_path, "w") as f:
        json.dump(KEV_RAW_FEEDS, f, indent=2)
    print(f"  • Sample CISA KEV snapshot saved to: {raw_path}")

    from security_auditor.normalization.normalize_advisory import init_normalized_security_db
    conn = init_normalized_security_db(sample_db)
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

    conn.close()
    print(f"  • Processed sample CISA KEV data; flagged {count} sample SecurityCases as actively exploited (cisa_kev_listed=1)!")

if __name__ == "__main__":
    print("=== 📥 IMPORTING SAMPLE CISA KEV DATA ===")
    import argparse
    parser = argparse.ArgumentParser(description="Import bundled sample data into an isolated database; this does not fetch a live feed.")
    parser.add_argument("--sample-db", required=True, help="Path to a separate sample SQLite database")
    parser.add_argument("--output-dir", help="Directory for the sample snapshot")
    args = parser.parse_args()
    run_kev_ingestion(args.output_dir, sample_db=args.sample_db)
