from pathlib import Path
from typing import Optional
from security_auditor.config import CORPUS_V1_DIR, CORPUS_V2_DIR, CORPUS_V21_DIR, CORPUS_V22_DIR, CORPUS_CVE_DIR, DATABASE_PATH, DEFAULT_DATA_DIR
import os
import json
import time
from security_auditor.normalization.normalize_advisory import SecurityCase, EvidenceStatus, init_normalized_security_db

OSV_RAW_FEEDS = [
    {
        "id": "OSV-2024-8888",
        "aliases": ["CVE-2024-8888"],
        "summary": "OS Command injection in Flask",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "flask"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.1"}]}]}]
    }
]

def run_osv_ingestion(raw_out_dir: Optional[str] = None, *, sample_db: Optional[str] = None):
    """Import bundled demo data only into an explicitly chosen sample database."""
    if not sample_db or Path(sample_db).expanduser().resolve() == Path(DATABASE_PATH).expanduser().resolve():
        raise ValueError("Sample ingestion requires an explicit sample_db separate from the production database")
    out_dir = Path(raw_out_dir) if raw_out_dir else (Path(sample_db).expanduser().parent / "gun-sample-data" / "osv")
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_path = out_dir / "osv_sample.json"
    
    with open(raw_path, "w") as f:
        json.dump(OSV_RAW_FEEDS, f, indent=2)
    print(f"  • Sample OSV snapshot saved to: {raw_path}")

    conn = init_normalized_security_db(sample_db)
    count = 0
    for item in OSV_RAW_FEEDS:
        cve_alias = item["aliases"][0]
        sc = SecurityCase(
            case_id=f"SEC-CASE-{cve_alias}", # Merges with existing SecurityCase!
            identifiers={"cve": cve_alias, "ghsa": "GHSA-py-cmd-001", "cwe": ["CWE-78"]},
            severity="HIGH",
            cisa_kev_listed=False,
            evidence_status=EvidenceStatus.INFERRED,
            affected_ecosystems=["python"],
            affected_packages=["flask"],
            vulnerable_revisions=[{"repo": "flask", "commit": "abc1234", "branch": "main"}],
            fixed_revisions=[{"repo": "flask", "commit": "def5678", "branch": "main"}],
            sources=[{"kind": "source", "language": "python", "symbol": "flask.Request.args", "confidence": 0.99}],
            sinks=[{"kind": "sink", "language": "python", "symbol": "os.system", "confidence": 0.99}],
            security_diffs=[],
            provenance={"source": "SAMPLE_OSV", "ingested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ")}
        )
        sc.save_to_db(conn)
        count += 1
    conn.close()
    print(f"  • Imported sample {count} OSV entries into the sample database!")

if __name__ == "__main__":
    print("=== 📥 IMPORTING SAMPLE OSV ADVISORIES ===")
    import argparse
    parser = argparse.ArgumentParser(description="Import bundled sample data into an isolated database; this does not fetch a live feed.")
    parser.add_argument("--sample-db", required=True, help="Path to a separate sample SQLite database")
    parser.add_argument("--output-dir", help="Directory for the sample snapshot")
    args = parser.parse_args()
    run_osv_ingestion(args.output_dir, sample_db=args.sample_db)
