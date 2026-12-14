from pathlib import Path
from typing import Optional
from security_auditor.config import CORPUS_V1_DIR, CORPUS_V2_DIR, CORPUS_V21_DIR, CORPUS_V22_DIR, CORPUS_CVE_DIR, DATABASE_PATH, DEFAULT_DATA_DIR
import os
import json
import time
from security_auditor.normalization.normalize_advisory import SecurityCase, EvidenceStatus, init_normalized_security_db

GHSA_RAW_FEEDS = [
    {
        "id": "GHSA-py-cmd-001",
        "cve_id": "CVE-2024-8888",
        "summary": "OS Command Injection in Flask via request.args",
        "severity": "CRITICAL",
        "cwes": ["CWE-78"],
        "package": {"ecosystem": "pip", "name": "flask"}
    }
]

def run_ghsa_ingestion(raw_out_dir: Optional[str] = None, *, sample_db: Optional[str] = None):
    """Import bundled demo data only into an explicitly chosen sample database."""
    if not sample_db or Path(sample_db).expanduser().resolve() == Path(DATABASE_PATH).expanduser().resolve():
        raise ValueError("Sample ingestion requires an explicit sample_db separate from the production database")
    out_dir = Path(raw_out_dir) if raw_out_dir else (Path(sample_db).expanduser().parent / "gun-sample-data" / "ghsa")
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_path = out_dir / "ghsa_sample.json"
    
    with open(raw_path, "w") as f:
        json.dump(GHSA_RAW_FEEDS, f, indent=2)
    print(f"  • Sample GHSA snapshot saved to: {raw_path}")

    conn = init_normalized_security_db(sample_db)
    count = 0
    for item in GHSA_RAW_FEEDS:
        cid = item["cve_id"]
        ghsa_id = item["id"]
        sc = SecurityCase(
            case_id=f"SEC-CASE-{cid}", # Deduplicates with NVD!
            identifiers={"cve": cid, "ghsa": ghsa_id, "cwe": item["cwes"]},
            severity=item["severity"],
            cisa_kev_listed=False,
            evidence_status=EvidenceStatus.INFERRED,
            affected_ecosystems=["python"],
            affected_packages=[item["package"]["name"]],
            vulnerable_revisions=[],
            fixed_revisions=[],
            sources=[{"kind": "source", "language": "python", "symbol": "flask.Request.args", "confidence": 0.99}],
            sinks=[{"kind": "sink", "language": "python", "symbol": "os.system", "confidence": 0.99}],
            security_diffs=[],
            provenance={"source": "SAMPLE_GHSA", "ingested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ")}
        )
        sc.save_to_db(conn)
        count += 1
    conn.close()
    print(f"  • Imported sample {count} GHSA entries into the sample database!")

if __name__ == "__main__":
    print("=== 📥 IMPORTING SAMPLE GHSA ADVISORIES ===")
    import argparse
    parser = argparse.ArgumentParser(description="Import bundled sample data into an isolated database; this does not fetch a live feed.")
    parser.add_argument("--sample-db", required=True, help="Path to a separate sample SQLite database")
    parser.add_argument("--output-dir", help="Directory for the sample snapshot")
    args = parser.parse_args()
    run_ghsa_ingestion(args.output_dir, sample_db=args.sample_db)
