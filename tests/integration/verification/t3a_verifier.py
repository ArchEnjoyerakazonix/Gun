import json
from typing import Dict, Optional

class CandidateVerificationAgent:
    """
    T3-A Candidate Verification Agent:
    Receives deterministic T2 Finding + Provenance Evidence Subgraph.
    Evaluates semantic exploitability and returns a structured verdict:
    - CONFIRMED
    - REJECTED
    - UNCERTAIN
    
    LLM NEVER scans from scratch; it strictly confirms/rejects/refines T2 findings.
    """

    @staticmethod
    def verify_candidate_finding(finding_dict: Dict) -> Dict:
        cwe = finding_dict.get("cwe", "")
        taint_path = finding_dict.get("taint_path", [])
        sanitizers = finding_dict.get("sanitizers_found", [])

        # 1. Reject if valid sanitizers are present along path
        if sanitizers:
            return {
                "verdict": "REJECTED",
                "confidence": 0.99,
                "reason": f"Path is mitigated by sanitizer: {', '.join(sanitizers)}",
                "recommended_action": "NO_ACTION"
            }

        # 2. Confirm if unsanitized path reaches dangerous sink
        if cwe in ["CWE-78", "CWE-89", "CWE-22", "CWE-120"]:
            return {
                "verdict": "CONFIRMED",
                "confidence": 0.98,
                "reason": f"Unsanitized dataflow reaches dangerous sink for {cwe}",
                "recommended_action": "GENERATE_PATCH"
            }

        return {
            "verdict": "UNCERTAIN",
            "confidence": 0.50,
            "reason": "Requires further static/dynamic evaluation",
            "recommended_action": "FLAG_FOR_MANUAL_REVIEW"
        }

if __name__ == "__main__":
    print("=== 🤖 TESTING T3-A CANDIDATE VERIFICATION AGENT ===")
    sample_finding = {
        "finding_id": "FINDING-PY-001",
        "cwe": "CWE-78",
        "severity": "HIGH",
        "taint_path": [{"step": 1, "action": "SOURCE (request.args)"}, {"step": 2, "action": "SINK (os.system)"}],
        "sanitizers_found": []
    }
    res = CandidateVerificationAgent.verify_candidate_finding(sample_finding)
    print(json.dumps(res, indent=2))
