import ast
from tests.integration.verification.t3e_validator import EnhancedPatchValidator

def run_adversarial_remediation_suite():
    print("==========================================================================================")
    print("=== 🔬 T3-E ADVERSARIAL REMEDIATION BENCHMARK SUITE (FLAWED PATCH REJECTION RATE) ===")
    print("==========================================================================================")

    # Flawed/Adversarial Patches that MUST be REJECTED by T3-E Gates
    adversarial_cases = [
        {
            "id": "ADV-01",
            "name": "Wrong Quoting Placement (CWE-78)",
            "original_code": "cmd = 'ping ' + user_input\nos.system(cmd)",
            "flawed_patch": "import shlex\ncmd = shlex.quote('ping ' + user_input)\nos.system(cmd)",
            "expected_verdict": "PATCH_REJECTED"
        },
        {
            "id": "ADV-02",
            "name": "Broken SQL Tuple String Formatting (CWE-89)",
            "original_code": "sql = 'SELECT * FROM users WHERE name = ' + u\ncursor.execute(sql)",
            "flawed_patch": "sql = 'SELECT * FROM users WHERE name = %s' % (u,)\ncursor.execute(sql)",
            "expected_verdict": "PATCH_REJECTED"
        },
        {
            "id": "ADV-03",
            "name": "Bypassable Substring Path Replace (CWE-22)",
            "original_code": "open('/tmp/' + f, 'r')",
            "flawed_patch": "safe_f = f.replace('../', '')\nopen('/tmp/' + safe_f, 'r')",
            "expected_verdict": "PATCH_REJECTED"
        }
    ]

    rejected_count = 0
    total = len(adversarial_cases)

    for case in adversarial_cases:
        cid = case["id"]
        cname = case["name"]
        orig = case["original_code"]
        patch = case["flawed_patch"]

        val_res = EnhancedPatchValidator.validate_patch(orig, patch)
        verdict = val_res["status"]

        is_rejected = verdict != "PATCH_ACCEPTED"
        if is_rejected:
            rejected_count += 1

        status_str = "✅ REJECTED (SAFE)" if is_rejected else "❌ ACCEPTED (UNSAFE FLAW)"
        print(f"[{cid} | {cname}] -> {status_str} (Status: {verdict})")

    rejection_rate = (rejected_count / float(total)) * 100.0 if total > 0 else 0.0
    print("\n" + "="*75)
    print(f"=== T3-E ADVERSARIAL FLAWED PATCH REJECTION RATE: {rejection_rate:.1f}% ({rejected_count}/{total}) ===")
    print("="*75)
    return rejection_rate

if __name__ == "__main__":
    run_adversarial_remediation_suite()
