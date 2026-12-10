"""Deprecated: Legacy T3 Safety Gate Wrapper.

Delegates directly to `security_auditor.remediation.pipeline.PatchVerificationPipeline` (E1-E5).
"""

from typing import Dict, Any
from security_auditor.remediation.pipeline import PatchVerificationPipeline, PASS, FAIL
from security_auditor.analysis.engine import CrossModuleTaintEngine


class SafetyGateValidator:
    """Legacy interface delegating to PatchVerificationPipeline (E1-E5)."""

    _pipeline = PatchVerificationPipeline(
        engine_factory=lambda: CrossModuleTaintEngine(assume_params_tainted=True)
    )

    @classmethod
    def evaluate_patch_safety(cls, original_code: str, patched_code: str, repo_dir: str = "", cwe: str = "CWE-78") -> Dict[str, Any]:
        report = cls._pipeline.verify(original_code, patched_code, cwe=cwe, repo_dir=repo_dir or None)
        if report.accepted:
            return {
                "status": "PATCH_ACCEPTED",
                "reason": "Passed all E1-E5 safety gates",
                "safe_to_apply": True
            }
        
        reason = "Patch rejected by verification pipeline"
        for result in report.layer_results:
            if result.outcome == FAIL:
                reason = result.details
                break

        return {
            "status": "PATCH_REJECTED",
            "reason": reason,
            "safe_to_apply": False
        }
