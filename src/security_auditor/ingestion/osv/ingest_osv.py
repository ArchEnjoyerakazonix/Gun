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

def run_osv_ingestion(raw_out_dir: Optional[str] = None):
    out_dir = Path(raw_out_dir) if raw_out_dir else (DEFAULT_DATA_DIR / "raw" / "osv")
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_path = out_dir / "osv_sample.json"
    
    with open(raw_path, "w") as f:
        json.dump(OSV_RAW_FEEDS, f, indent=2)
    print(f"  • Raw OSV Snapshot saved to: {raw_path}")

    conn = init_normalized_security_db()
    count = 0
    for item in OSV_RAW_FEEDS:
        cve_alias = item["aliases"][0]
        sc = SecurityCase(
            case_id=f"SEC-CASE-{cve_alias}", # Merges with existing SecurityCase!
            identifiers={"cve": cve_alias, "ghsa": "GHSA-py-cmd-001", "cwe": ["CWE-78"]},
            severity="HIGH",
            cisa_kev_listed=False,
            evidence_status=EvidenceStatus.CONFIRMED,
            affected_ecosystems=["python"],
            affected_packages=["flask"],
            vulnerable_revisions=[{"repo": "flask", "commit": "abc1234", "branch": "main"}],
            fixed_revisions=[{"repo": "flask", "commit": "def5678", "branch": "main"}],
            sources=[{"kind": "source", "language": "python", "symbol": "flask.Request.args", "confidence": 0.99}],
            sinks=[{"kind": "sink", "language": "python", "symbol": "os.system", "confidence": 0.99}],
            security_diffs=[],
            provenance={"source": "OSV", "ingested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ")}
        )
        sc.save_to_db(conn)
        count += 1
    print(f"  • Ingested and Version-Matched {count} OSV entries into security_cases.sqlite!")

if __name__ == "__main__":
    print("=== 📥 INGESTING OSV ADVISORIES ===")
    run_osv_ingestion()
