#!/usr/bin/env python3
"""
verify_cve_claims.py
Ground-truth NVD Verification Gate for CVE Claims
"""

import argparse
import json
import sys
import time
import urllib.request
import urllib.error

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

def fetch_cve(cve_id: str, api_key: str | None) -> dict | None:
    url = f"{NVD_BASE}?cveId={cve_id}"
    req = urllib.request.Request(url)
    req.add_header("User-Agent", "SecurityAuditorVerifier/1.0")
    if api_key:
        req.add_header("apiKey", api_key)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        print(f"  [API ERROR] {cve_id}: {e}", file=sys.stderr)
        return None

    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return None
    return vulns[0].get("cve", {})

def extract_description(cve_obj: dict) -> str:
    for d in cve_obj.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""

def extract_cwe_ids(cve_obj: dict) -> list[str]:
    cwes = []
    for weakness in cve_obj.get("weaknesses", []):
        for desc in weakness.get("description", []):
            val = desc.get("value", "")
            if val.startswith("CWE-"):
                cwes.append(val)
    return sorted(set(cwes))

def verify_claim(claim: dict, api_key: str | None) -> dict:
    cve_id = claim["cve_id"]
    claimed_cwe = claim.get("claimed_cwe", "").strip().upper()
    claimed_keywords = [k.lower() for k in claim.get("claimed_keywords", [])]

    cve_obj = fetch_cve(cve_id, api_key)
    if cve_obj is None:
        return {
            "cve_id": cve_id,
            "verdict": "NOT_FOUND",
            "detail": "CVE not returned by NVD",
        }

    real_desc = extract_description(cve_obj)
    real_cwes = extract_cwe_ids(cve_obj)

    cwe_match = (not claimed_cwe) or (claimed_cwe in real_cwes)

    if claimed_keywords:
        hits = [kw for kw in claimed_keywords if kw in real_desc.lower()]
        keyword_match = len(hits) > 0
    else:
        keyword_match = True
        hits = []

    if cwe_match and keyword_match:
        verdict = "VERIFIED"
    elif not cwe_match and not keyword_match:
        verdict = "FABRICATED_LIKELY"
    elif not cwe_match:
        verdict = "CWE_MISMATCH"
    else:
        verdict = "DESCRIPTION_MISMATCH"

    return {
        "cve_id": cve_id,
        "verdict": verdict,
        "claimed_cwe": claimed_cwe or "(none claimed)",
        "real_cwes": real_cwes or "(none listed in NVD)",
        "claimed_keywords_found": hits,
        "real_description": real_desc,
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("claims_file", help="Path to JSON file with CVE claims")
    parser.add_argument("--api-key", default=None, help="NVD API key")
    parser.add_argument("--sources-dir", required=True, help="Previously downloaded pre-fix source directories")
    args = parser.parse_args()

    with open(args.claims_file) as f:
        claims = json.load(f)

    results = []
    for i, claim in enumerate(claims):
        print(f"Checking {claim['cve_id']} ({i+1}/{len(claims)})...")
        results.append(verify_claim(claim, args.api_key))
        if not args.api_key and i < len(claims) - 1:
            time.sleep(2)

    print("\n" + "=" * 100)
    print(f"{'CVE ID':<20} {'Verdict':<20} {'Claimed CWE':<15} {'Real CWE(s)':<25}")
    print("=" * 100)
    bad = 0
    for r in results:
        if r["verdict"] != "VERIFIED":
            bad += 1
        real_cwes = r.get("real_cwes", "?")
        real_cwes_str = ",".join(real_cwes) if isinstance(real_cwes, list) else real_cwes
        print(f"{r['cve_id']:<20} {r['verdict']:<20} {r.get('claimed_cwe','?'):<15} {real_cwes_str:<25}")

    print("=" * 100)

    for r in results:
        if r["verdict"] != "VERIFIED":
            print(f"\n--- {r['cve_id']} [{r['verdict']}] ---")
            print(f"Claimed CWE   : {r.get('claimed_cwe')}")
            print(f"Real CWE(s)   : {r.get('real_cwes')}")
            print(f"Real description (NVD): {r.get('real_description', '')[:400]}")

    # Also verify that our engine successfully detects each claimed CVE in verified_sources
    print("\n" + "=" * 100)
    print("=== 🔬 CLAIMS <-> DETECTION GATE (RUNNING ENGINE ON VERIFIED PRE-FIX SOURCES) ===")
    print("=" * 100)
    from security_auditor.taint.engine import InterproceduralTaintEngine
    import os
    engine = InterproceduralTaintEngine(assume_params_tainted=True)
    base_sources = os.path.abspath(args.sources_dir)

    det_failures = 0
    for claim in claims:
        cve_id = claim["cve_id"]
        expected_cwe = claim["claimed_cwe"]
        cve_dir = os.path.join(base_sources, cve_id)
        if os.path.exists(cve_dir):
            findings = engine.analyze_python_repository(cve_dir)
            detected_cwes = [f.cwe for f in findings]
            is_detected = expected_cwe in detected_cwes
            status = "✅ PASS" if is_detected else "❌ FAIL"
            if not is_detected:
                det_failures += 1
            print(f"[{status}] {cve_id:<20} Expected: {expected_cwe:<10} Detected: {detected_cwes}")
        else:
            det_failures += 1
            print(f"[❌ FAIL] {cve_id:<20} verified_sources directory not found (fail closed)")

    print("=" * 100)
    if bad > 0 or det_failures > 0:
        print(f"\nBLOCKED: {bad} NVD claim failures, {det_failures} Detection gate failures.")
        sys.exit(1)
    else:
        print("\nMetadata and detection gates passed. Review source provenance and licenses before citing.")
        sys.exit(0)

if __name__ == "__main__":
    main()
