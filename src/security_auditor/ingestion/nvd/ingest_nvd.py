from pathlib import Path
from typing import Optional
from security_auditor.config import CORPUS_V1_DIR, CORPUS_V2_DIR, CORPUS_V21_DIR, CORPUS_V22_DIR, CORPUS_CVE_DIR, DATABASE_PATH, DEFAULT_DATA_DIR
import os
import json
import time
from security_auditor.normalization.normalize_advisory import SecurityCase, EvidenceStatus, init_normalized_security_db

NVD_RAW_FEEDS = [
    {
        "cve_id": "CVE-2024-8888",
        "descriptions": [{"lang": "en", "value": "Command injection vulnerability in Flask utility app."}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
        "weaknesses": [{"description": [{"value": "CWE-78"}]}],
        "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:flask:flask:<2.0.1"}]}]}]
    },
    {
        "cve_id": "CVE-2024-9999",
        "descriptions": [{"lang": "en", "value": "Classic buffer overflow in LevelDB string copy utility."}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}}]},
        "weaknesses": [{"description": [{"value": "CWE-120"}]}],
        "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:leveldb:leveldb:<1.23"}]}]}]
    }
]

def run_nvd_ingestion(raw_out_dir: Optional[str] = None, *, sample_db: Optional[str] = None):
    """Import bundled demo data only into an explicitly chosen sample database."""
    if not sample_db or Path(sample_db).expanduser().resolve() == Path(DATABASE_PATH).expanduser().resolve():
        raise ValueError("Sample ingestion requires an explicit sample_db separate from the production database")
    out_dir = Path(raw_out_dir) if raw_out_dir else (Path(sample_db).expanduser().parent / "gun-sample-data" / "nvd")
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_path = out_dir / "nvd_sample.json"
    
    with open(raw_path, "w") as f:
        json.dump(NVD_RAW_FEEDS, f, indent=2)
    print(f"  • Sample NVD snapshot saved to: {raw_path}")

    conn = init_normalized_security_db(sample_db)
    count = 0
    for item in NVD_RAW_FEEDS:
        cid = item["cve_id"]
        cwe = item["weaknesses"][0]["description"][0]["value"]
        sc = SecurityCase(
            case_id=f"SEC-CASE-{cid}",
            identifiers={"cve": cid, "ghsa": "", "cwe": [cwe]},
            severity="HIGH",
            cisa_kev_listed=False,
            evidence_status=EvidenceStatus.INFERRED,
            affected_ecosystems=["python" if cwe == "CWE-78" else "cpp"],
            affected_packages=["flask" if cwe == "CWE-78" else "leveldb"],
            vulnerable_revisions=[],
            fixed_revisions=[],
            sources=[{"kind": "source", "language": "python", "symbol": "request.args", "confidence": 0.99}],
            sinks=[{"kind": "sink", "language": "python", "symbol": "os.system", "confidence": 0.99}],
            security_diffs=[],
            provenance={"source": "SAMPLE_NVD", "ingested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ")}
        )
        sc.save_to_db(conn)
        count += 1
    conn.close()
    print(f"  • Imported sample {count} NVD entries into the sample database!")

if __name__ == "__main__":
    print("=== 📥 IMPORTING SAMPLE NVD CVE DATA ===")
    import argparse
    parser = argparse.ArgumentParser(description="Import bundled sample data into an isolated database; this does not fetch a live feed.")
    parser.add_argument("--sample-db", required=True, help="Path to a separate sample SQLite database")
    parser.add_argument("--output-dir", help="Directory for the sample snapshot")
    args = parser.parse_args()
    run_nvd_ingestion(args.output_dir, sample_db=args.sample_db)
