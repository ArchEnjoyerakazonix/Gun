import time
from typing import Optional
from .contracts import (
    EvidenceStatus,
    HarnessRequest,
    HarnessResult,
    TargetSpec,
    MarkerSpec,
    ResourceLimits,
    SafetyPolicy,
    Artifact
)
from .backends import SandboxBackend, FakeBackend, ContainerBackend

class DynamicExploitHarness:
    """
    Orchestrates policy verification, target execution, and proof validation.
    """
    def __init__(self, backend: Optional[SandboxBackend] = None):
        self.backend = backend or ContainerBackend()

    def run(self, request: HarnessRequest) -> HarnessResult:
        # 1. Evaluate safety policy
        allowed, rejection_reason = request.policy.evaluate(request.target, request.limits)
        if not allowed:
            return HarnessResult(
                status=EvidenceStatus.POLICY_REJECTED,
                stdout_excerpt="",
                stderr_excerpt=rejection_reason or "Policy rejected",
                exit_code=-1,
                execution_time_ms=0.0,
                confirmed_marker=False,
                reason=f"Policy rejection: {rejection_reason}"
            )

        # 2. Validate basic target arguments
        if not request.target.command_args or len(request.target.command_args) == 0:
            return HarnessResult(
                status=EvidenceStatus.POLICY_REJECTED,
                stdout_excerpt="",
                stderr_excerpt="Command args cannot be empty",
                exit_code=-1,
                execution_time_ms=0.0,
                confirmed_marker=False,
                reason="Invalid request: empty command arguments"
            )

        # 3. Dispatch to backend
        return self.backend.execute(request)
