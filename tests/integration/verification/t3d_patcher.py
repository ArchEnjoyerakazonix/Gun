"""Deprecated: Legacy T3-D Patcher Wrapper.

Delegates directly to `security_auditor.remediation.transforms.AstSurgeryPatcher`
to eliminate contradictory patch logic.
"""

from typing import Dict
from security_auditor.remediation.transforms import AstSurgeryPatcher


class PatchProposalEngine:
    """Legacy interface delegating to AstSurgeryPatcher."""
    
    _patcher = AstSurgeryPatcher()

    @classmethod
    def propose_patch(cls, cwe: str, original_code: str, symbol_name: str = "") -> Dict[str, str]:
        proposal = cls._patcher.propose(original_code, cwe=cwe)
        if proposal.is_actionable:
            patched_code = cls._patcher.apply(original_code, proposal)
            diff = proposal.diff or f"Applied {proposal.strategy}"
            return {
                "strategy": proposal.strategy,
                "patched_code": patched_code,
                "diff": diff
            }
        return {
            "strategy": "NO_OP",
            "patched_code": original_code,
            "diff": ""
        }
