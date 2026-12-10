"""T3.5 remediation: AST surgery plus fail-closed E1-E5 patch verification.

Typical use:

    from security_auditor.remediation import (AstSurgeryPatcher,
                                             PatchVerificationPipeline)

    patcher = AstSurgeryPatcher()
    proposal = patcher.propose(source, "CWE-89", line=12)
    if proposal.is_actionable:
        patched = patcher.apply(source, proposal)
        report = PatchVerificationPipeline().verify(
            source, patched, "CWE-89", 12,
            benign_probes=[{"function": "lookup", "args": ["42"]}],
            attack_probes=[{"function": "lookup", "args": ["1 OR 1=1--"]}])
        if report.accepted:
            ...  # safe to write to disk / open a pull request
"""

from .backend import (HAS_LIBCST, LibCSTBackend, SourceEdit, SpliceBackend,
                      SurgeryError, backend_report, get_backend, node_source,
                      render)
from .pipeline import (E1, E2, E3, E4, E5, FAIL, PASS, SKIP, LayerResult,
                       PatchVerificationPipeline, VerificationReport)
from .transforms import (STRATEGY_NONE, STRATEGY_PATH, STRATEGY_SHELL,
                         STRATEGY_SQL, AstSurgeryPatcher, PatchProposal,
                         Segment, decompose, find_sink_call)

__all__ = [
    "AstSurgeryPatcher", "PatchProposal", "Segment", "decompose",
    "find_sink_call", "STRATEGY_SQL", "STRATEGY_SHELL", "STRATEGY_PATH",
    "STRATEGY_NONE",
    "PatchVerificationPipeline", "VerificationReport", "LayerResult",
    "E1", "E2", "E3", "E4", "E5", "PASS", "FAIL", "SKIP",
    "SourceEdit", "SpliceBackend", "LibCSTBackend", "SurgeryError",
    "get_backend", "backend_report", "node_source", "render", "HAS_LIBCST",
]
