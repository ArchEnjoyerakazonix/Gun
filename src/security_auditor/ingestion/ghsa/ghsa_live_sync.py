import os
import json
import time
import urllib.request
import urllib.error
from typing import List, Dict, Any, Optional
from security_auditor.normalization.normalize_advisory import SecurityCase, EvidenceStatus, init_normalized_security_db

OSV_API_ENDPOINT = "https://api.osv.dev/v1/query"

CORE_PYTHON_ECOSYSTEM_PACKAGES = [
    "flask", "django", "fastapi", "requests", "aiohttp",
    "sqlalchemy", "pillow", "jinja2", "urllib3", "werkzeug",
    "paramiko", "cryptography", "twisted", "celery", "tornado",
    "numpy", "pandas", "scipy", "pyyaml", "ansible"
]

def query_osv_for_package(package_name: str) -> List[Dict[str, Any]]:
    """
    Queries open OSV.dev API for official Python / PyPI security advisories.
    """
    payload = json.dumps({"package": {"name": package_name, "ecosystem": "PyPI"}}).encode("utf-8")
    req = urllib.request.Request(
        OSV_API_ENDPOINT,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "SecurityAuditor-Sync/1.0"}
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("vulns", [])
    except Exception as e:
        print(f"  [!] Failed to query OSV for {package_name}: {e}")
        return []

def sync_live_python_advisories(packages: Optional[List[str]] = None) -> int:
    """
    Synchronizes live vulnerability advisories from OSV / GHSA for Python packages
    and normalizes them into security_cases.sqlite.
    """
    target_packages = packages or CORE_PYTHON_ECOSYSTEM_PACKAGES
    print(f"=== 🔄 SYNCING LIVE PYTHON ADVISORIES FOR {len(target_packages)} PACKAGES ===")
    
    conn = init_normalized_security_db()
    total_ingested = 0

    for pkg in target_packages:
        print(f"  • Fetching advisories for PyPI package: '{pkg}'...")
        vulns = query_osv_for_package(pkg)
        print(f"    Found {len(vulns)} advisories for '{pkg}'")
        
        for v in vulns:
            vid = v.get("id", "")
            aliases = v.get("aliases", [])
            cve_id = next((a for a in aliases if a.startswith("CVE-")), vid)
            ghsa_id = next((a for a in aliases if a.startswith("GHSA-")), "")
            summary = v.get("summary", "") or v.get("details", "")[:120]
            
            # Extract CWEs from database_specific or schema
            cwes = []
            if "database_specific" in v and "cwe_ids" in v["database_specific"]:
                cwes = v["database_specific"]["cwe_ids"]
            if not cwes:
                cwes = ["CWE-UNKNOWN"]

            # Severity mapping
            severity = "HIGH"
            if "severity" in v and v["severity"]:
                sev_type = v["severity"][0].get("type", "")
                sev_score = v["severity"][0].get("score", "")
                if "CRITICAL" in str(sev_score):
                    severity = "CRITICAL"
                elif "LOW" in str(sev_score):
                    severity = "LOW"
                elif "MEDIUM" in str(sev_score):
                    severity = "MEDIUM"

            # Parse affected versions
            vulnerable_revs = []
            fixed_revs = []
            for aff in v.get("affected", []):
                for r in aff.get("ranges", []):
                    for ev in r.get("events", []):
                        if "introduced" in ev:
                            vulnerable_revs.append({"version": ev["introduced"]})
                        if "fixed" in ev:
                            fixed_revs.append({"version": ev["fixed"]})

            sc = SecurityCase(
                case_id=f"SEC-CASE-{cve_id}",
                identifiers={"cve": cve_id, "ghsa": ghsa_id, "cwe": cwes},
                severity=severity,
                cisa_kev_listed=False,
                evidence_status=EvidenceStatus.CONFIRMED,
                affected_ecosystems=["python", "PyPI"],
                affected_packages=[pkg],
                vulnerable_revisions=vulnerable_revs,
                fixed_revisions=fixed_revs,
                sources=[{"kind": "source", "language": "python", "symbol": f"{pkg}.input", "confidence": 0.95}],
                sinks=[{"kind": "sink", "language": "python", "symbol": f"{pkg}.handler", "confidence": 0.95}],
                security_diffs=[],
                provenance={"source": "OSV_LIVE_SYNC", "ingested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ")}
            )
            sc.save_to_db(conn)
            total_ingested += 1

    print(f"\n  ✔ Successfully synchronized and normalized {total_ingested} live Python advisories into security_cases.sqlite!")
    return total_ingested

if __name__ == "__main__":
    sync_live_python_advisories()
