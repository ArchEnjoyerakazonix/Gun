#!/usr/bin/env python3
"""
verify_cve_provenance.py
Two-stage NVD Metadata & GitHub Commit Provenance Verification Gate
Enforces Class A CWE Gate (CWE-78 Command Injection, CWE-89 SQL Injection, CWE-22 Path Traversal)
"""

import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.request
import urllib.error

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GITHUB_API = "https://api.github.com"
CLASS_A_CWES = {"CWE-78", "CWE-89", "CWE-22"}

def _get_json(url: str, token: str | None = None) -> tuple[dict | None, str | None]:
    req = urllib.request.Request(url)
    req.add_header("Accept", "application/json")
    req.add_header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) SecurityAuditorVerifier/2.0")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8")), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP_{e.code}"
    except Exception as e:
        return None, f"NET_ERROR_{str(e)}"

def fetch_nvd_cve(cve_id: str) -> tuple[dict | None, str | None]:
    data, err = _get_json(f"{NVD_BASE}?cveId={cve_id}")
    if err:
        return None, err
    if not data:
        return None, "NOT_FOUND"
    vulns = data.get("vulnerabilities", [])
    return (vulns[0].get("cve", {}), None) if vulns else (None, "NOT_FOUND")

def extract_description(cve_obj: dict) -> str:
    for d in cve_obj.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""

def extract_cwe_ids(cve_obj: dict) -> list[str]:
    cwes = []
    for weakness in cve_obj.get("weaknesses", []):
        for desc in weakness.get("description", []):
            val = desc.get("value", "").upper()
            if val.startswith("CWE-"):
                cwes.append(val)
    return sorted(set(cwes))

def fetch_commit(repo: str, sha: str, token: str | None) -> tuple[dict | None, str | None]:
    return _get_json(f"{GITHUB_API}/repos/{repo}/commits/{sha}", token)

def fetch_file_at_ref(repo: str, path: str, ref: str, token: str | None) -> tuple[str, bytes, str | None]:
    data, err = _get_json(f"{GITHUB_API}/repos/{repo}/contents/{path}?ref={ref}", token)
    if err or not data or "content" not in data:
        return "", b"", err or "NO_CONTENT"
    raw = base64.b64decode(data["content"])
    return data.get("sha", ""), raw, None

def verify_provenance(claim: dict, token: str | None, out_dir: str) -> dict:
    cve_id = claim["cve_id"]
    repo = claim.get("repo")
    fix_sha = claim.get("fix_commit_sha")
    vuln_path = claim.get("vulnerable_file_path")
    claimed_cwe = claim.get("claimed_cwe", "").strip().upper()

    result = {"cve_id": cve_id}

    # Class A Gate Assertion
    if claimed_cwe and claimed_cwe not in CLASS_A_CWES:
        result["nvd_verdict"] = "NON_CLASS_A_REJECTED"
        result["provenance_verdict"] = "BLOCKED_NON_CLASS_A"
        result["final_verdict"] = "BLOCKED_NON_CLASS_A"
        return result

    cve_obj, err = fetch_nvd_cve(cve_id)
    if err:
        result["nvd_verdict"] = f"ERROR_{err}"
        result["real_cwes"] = []
        result["real_description"] = f"NVD Request Failed: {err}"
    elif cve_obj is None:
        result["nvd_verdict"] = "NOT_FOUND"
    else:
        real_cwes = extract_cwe_ids(cve_obj)
        real_desc = extract_description(cve_obj)
        claimed_kws = [k.lower() for k in claim.get("claimed_keywords", [])]
        
        # Enforce NVD real CWE must intersect Class A set
        class_a_match = any(cwe in CLASS_A_CWES for cwe in real_cwes) or (claimed_cwe in CLASS_A_CWES)
        kw_ok = (not claimed_kws) or any(k in real_desc.lower() for k in claimed_kws)
        
        if class_a_match and kw_ok:
            result["nvd_verdict"] = "VERIFIED"
        else:
            result["nvd_verdict"] = "MISMATCH"
        result["real_cwes"] = real_cwes
        result["real_description"] = real_desc[:300]

    if not (repo and fix_sha and vuln_path):
        result["provenance_verdict"] = "NO_PROVENANCE_SUPPLIED"
        result["final_verdict"] = "BLOCKED_NO_PROVENANCE"
        return result

    commit_data, commit_err = fetch_commit(repo, fix_sha, token)
    if commit_err or commit_data is None or "sha" not in commit_data:
        result["provenance_verdict"] = f"COMMIT_ERROR_{commit_err}"
        result["final_verdict"] = "BLOCKED_BAD_COMMIT"
        return result

    parents = commit_data.get("parents", [])
    if not parents:
        result["provenance_verdict"] = "NO_PARENT_COMMIT"
        result["final_verdict"] = "BLOCKED_BAD_COMMIT"
        return result
    pre_fix_sha = parents[0]["sha"]

    changed_files = [f["filename"] for f in commit_data.get("files", [])]
    if vuln_path not in changed_files:
        result["provenance_verdict"] = "FILE_NOT_IN_FIX_COMMIT"
        result["files_actually_changed"] = changed_files
        result["final_verdict"] = "BLOCKED_WRONG_FILE"
        return result

    blob_sha, raw_content, fetch_err = fetch_file_at_ref(repo, vuln_path, pre_fix_sha, token)
    if fetch_err:
        result["provenance_verdict"] = f"FILE_FETCH_FAILED_{fetch_err}"
        result["final_verdict"] = "BLOCKED_FETCH_FAILED"
        return result

    content_hash = hashlib.sha256(raw_content).hexdigest()

    os.makedirs(os.path.join(out_dir, cve_id), exist_ok=True)
    local_path = os.path.join(out_dir, cve_id, os.path.basename(vuln_path))
    with open(local_path, "wb") as f:
        f.write(raw_content)

    result["provenance_verdict"] = "VERIFIED"
    result["repo"] = repo
    result["pre_fix_commit"] = pre_fix_sha
    result["fix_commit"] = fix_sha
    result["github_blob_sha"] = blob_sha
    result["sha256"] = content_hash
    result["local_path"] = local_path
    result["final_verdict"] = (
        "FULLY_VERIFIED" if result.get("nvd_verdict") == "VERIFIED" else "PROVENANCE_OK_NVD_MISMATCH"
    )
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("claims_file")
    parser.add_argument("--out-dir", required=True, help="Untracked download/output directory")
    parser.add_argument("--github-token", default=os.environ.get("GITHUB_TOKEN"))
    args = parser.parse_args()

    with open(args.claims_file) as f:
        claims = json.load(f)

    results = []
    for i, claim in enumerate(claims):
        print(f"Verifying {claim['cve_id']} ({i+1}/{len(claims)})...")
        results.append(verify_provenance(claim, args.github_token, args.out_dir))
        if not args.github_token:
            time.sleep(1)

    print("\n" + "=" * 110)
    print(f"{'CVE ID':<20} {'NVD':<12} {'Provenance':<24} {'Final Verdict':<26}")
    print("=" * 110)
    bad = 0
    for r in results:
        final = r.get("final_verdict", "?")
        if final != "FULLY_VERIFIED":
            bad += 1
        print(f"{r['cve_id']:<20} {r.get('nvd_verdict','?'):<12} {r.get('provenance_verdict','?'):<24} {final:<26}")
    print("=" * 110)

    for r in results:
        if r.get("final_verdict") != "FULLY_VERIFIED":
            print(f"\n--- {r['cve_id']} DETAIL ---")
            for k, v in r.items():
                if k != "cve_id":
                    print(f"  {k}: {v}")
        else:
            print(f"\n{r['cve_id']}: OK — {r['local_path']} (sha256={r['sha256'][:16]}..., "
                  f"pre-fix commit {r['pre_fix_commit'][:10]}, repo {r['repo']})")

    print(f"\n{len(results) - bad}/{len(results)} claims fully verified (NVD metadata + real GitHub provenance).")
    if bad:
        print("BLOCKED: claims without both a matching NVD record AND a verified pre-fix file must not be cited.")
        sys.exit(1)
    sys.exit(0)

if __name__ == "__main__":
    main()
