"""Deny-by-default policy for dynamic exploit execution."""

from __future__ import annotations

from dataclasses import dataclass
from typing import FrozenSet

from .contracts import HarnessRequest


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str
    capabilities: FrozenSet[str] = frozenset()


@dataclass(frozen=True)
class SafetyPolicy:
    require_container: bool = True
    allow_network: bool = False
    allow_file_write: bool = False
    require_pinned_image: bool = True
    max_timeout_seconds: int = 60

    def evaluate(self, request: HarnessRequest, backend_name: str, backend_isolated: bool) -> PolicyDecision:
        try:
            request.validate()
        except ValueError as exc:
            return PolicyDecision(False, f"invalid request: {exc}")
        if self.require_container and backend_name != "container":
            return PolicyDecision(False, "container backend is required")
        if not backend_isolated:
            return PolicyDecision(False, "backend does not provide isolation")
        if self.require_pinned_image and not request.target.image_digest.startswith("sha256:"):
            return PolicyDecision(False, "target image is not pinned by digest")
        if request.limits.wall_timeout_seconds > self.max_timeout_seconds:
            return PolicyDecision(False, "requested timeout exceeds policy")
        if "network" in request.capabilities and not self.allow_network:
            return PolicyDecision(False, "network capability is denied")
        if "approved_file_write" in request.capabilities and not self.allow_file_write:
            return PolicyDecision(False, "file write capability is denied")
        return PolicyDecision(True, "request satisfies deny-by-default policy")
