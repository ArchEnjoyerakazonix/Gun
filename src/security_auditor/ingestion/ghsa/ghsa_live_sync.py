import os
import json
import time
import sys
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

class OSVSyncError(RuntimeError):
    """The advisory service could not be queried or returned invalid data."""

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
            vulns = data.get("vulns", [])
            if not isinstance(vulns, list):
                raise ValueError("OSV vulns must be a list")
            if any(not isinstance(v, dict) or not isinstance(v.get("id"), str)
                   or not v["id"] or not isinstance(v.get("aliases", []), list)
                   for v in vulns):
                raise ValueError("OSV advisory has an invalid ID or aliases")
            return vulns
    except Exception as e:
        raise OSVSyncError(f"Failed to query OSV for {package_name}: {e}") from e

def sync_live_python_advisories(packages: Optional[List[str]] = None) -> int:
    """
    Synchronizes live vulnerability advisories from OSV / GHSA for Python packages
    and normalizes them into security_cases.sqlite.
    """
    target_packages = CORE_PYTHON_ECOSYSTEM_PACKAGES if packages is None else packages
    print(f"=== 🔄 SYNCING LIVE PYTHON ADVISORIES FOR {len(target_packages)} PACKAGES ===")
    
    # Fetch every requested package before touching the database. A failed
    # request must not be reported as an empty, successful synchronization.
    fetched = []
    for pkg in target_packages:
        print(f"  • Fetching advisories for PyPI package: '{pkg}'...")
        vulns = query_osv_for_package(pkg)
        print(f"    Found {len(vulns)} advisories for '{pkg}'")
        fetched.append((pkg, vulns))

    conn = init_normalized_security_db()
    total_ingested = 0
    for pkg, vulns in fetched:
        for v in vulns:
            vid = v.get("id", "")
            aliases = v.get("aliases", [])
            cve_id = next((a for a in aliases if a.startswith("CVE-")), "")
            ghsa_id = next((a for a in aliases if a.startswith("GHSA-")), "")
            if vid.startswith("CVE-") and not cve_id:
                cve_id = vid
            if vid.startswith("GHSA-") and not ghsa_id:
                ghsa_id = vid
            case_id = f"SEC-CASE-{cve_id or vid}"
            # OSV can return the same advisory from multiple databases. Do not
            # overwrite an existing case (including manually curated evidence).
            if conn.execute("SELECT 1 FROM security_cases WHERE case_id = ?", (case_id,)).fetchone():
                continue
            # Extract CWEs from database_specific or schema
            cwes = []
            if "database_specific" in v and "cwe_ids" in v["database_specific"]:
                cwes = v["database_specific"]["cwe_ids"]
            if not cwes:
                cwes = ["CWE-UNKNOWN"]

            # Severity mapping
            severity = str(v.get("database_specific", {}).get("severity", "UNKNOWN")).upper()
            if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                severity = "UNKNOWN"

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
                case_id=case_id,
                identifiers={"cve": cve_id, "ghsa": ghsa_id, "cwe": cwes},
                severity=severity,
                cisa_kev_listed=False,
                evidence_status=EvidenceStatus.CONFIRMED,
                affected_ecosystems=["python", "PyPI"],
                affected_packages=[pkg],
                vulnerable_revisions=vulnerable_revs,
                fixed_revisions=fixed_revs,
                # OSV advisories do not establish taint endpoints in the scanned code.
                sources=[],
                sinks=[],
                security_diffs=[],
                provenance={"source": "OSV_LIVE_SYNC", "ingested_at": time.strftime("%Y-%m-%dT%H:%M:%SZ")}
            )
            sc.save_to_db(conn)
            total_ingested += 1

    conn.close()
    print(f"\n  ✔ Imported {total_ingested} new live Python advisories into security_cases.sqlite!")
    return total_ingested

if __name__ == "__main__":
    try:
        sync_live_python_advisories()
    except OSVSyncError as exc:
        print(f"OSV synchronization failed: {exc}", file=sys.stderr)
        sys.exit(1)
