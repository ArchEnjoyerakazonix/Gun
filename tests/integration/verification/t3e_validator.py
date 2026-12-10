"""Deprecated: Legacy T3-E Validator Wrapper.

Delegates directly to `security_auditor.remediation.pipeline.PatchVerificationPipeline` (E1-E5)
to eliminate redundant and contradictory validation logic.
"""

from typing import Dict, Any
from security_auditor.remediation.pipeline import PatchVerificationPipeline, PASS, FAIL, SKIP
from security_auditor.analysis.engine import CrossModuleTaintEngine


class EnhancedPatchValidator:
    """Legacy interface delegating to PatchVerificationPipeline (E1-E5)."""

    _pipeline = PatchVerificationPipeline(
        engine_factory=lambda: CrossModuleTaintEngine(assume_params_tainted=True)
    )

    @classmethod
    def validate_patch(cls, original_code: str, patched_code: str, cwe: str = "CWE-78") -> Dict[str, Any]:
        report = cls._pipeline.verify(original_code, patched_code, cwe=cwe)
        if report.accepted:
            return {
                "status": "PATCH_ACCEPTED",
                "layer": "E1_E5_PIPELINE",
                "details": {
                    "e1_syntax": "PASSED",
                    "e2_ast_integrity": "PASSED",
                    "e3_sast_rescan": "ZERO_VULNERABILITIES",
                    "e4_tests": "PASSED_OR_SKIPPED",
                    "e5_differential": "BENIGN_EQUIVALENT_AND_ATTACK_NEUTRALIZED"
                }
            }
        
        # Find first failing layer
        failing_layer = "E1_SYNTAX"
        reason = "Patch rejected by verification pipeline"
        for result in report.layer_results:
            if result.outcome == FAIL:
                failing_layer = result.layer.name
                reason = result.details
                break
                
        return {
            "status": "PATCH_REJECTED",
            "layer": failing_layer,
            "reason": reason
        }
