from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional
import hashlib
import time

class EvidenceStatus(Enum):
    DYNAMICALLY_CONFIRMED = "DYNAMICALLY_CONFIRMED"
    INCONCLUSIVE = "INCONCLUSIVE"
    POLICY_REJECTED = "POLICY_REJECTED"
    EXECUTION_ERROR = "EXECUTION_ERROR"

@dataclass
class ResourceLimits:
    timeout_seconds: int = 5
    max_memory_mb: int = 256
    max_output_bytes: int = 10000

@dataclass
class MarkerSpec:
    nonce: str
    expected_output_marker: Optional[str] = None
    exit_code: Optional[int] = None

@dataclass
class TargetSpec:
    target_path: str
    command_args: List[str]
    environment: Dict[str, str] = field(default_factory=dict)
    container_image: str = "python:3.11-slim"
    read_only_mount: bool = True

@dataclass
class SafetyPolicy:
    allow_container_execution: bool = True
    allow_network: bool = False
    allow_filesystem_write: bool = False
    enforce_pinned_image: bool = True
    max_timeout_allowed: int = 30

    def evaluate(self, target: TargetSpec, limits: ResourceLimits) -> tuple[bool, Optional[str]]:
        if not self.allow_container_execution:
            return False, "Container execution is disabled by policy"
        if limits.timeout_seconds > self.max_timeout_allowed:
            return False, f"Timeout {limits.timeout_seconds}s exceeds max allowed {self.max_timeout_allowed}s"
        if not target.read_only_mount and not self.allow_filesystem_write:
            return False, "Target requires write access but policy denies filesystem writes"
        return True, None

@dataclass
class HarnessRequest:
    target: TargetSpec
    marker: MarkerSpec
    limits: ResourceLimits = field(default_factory=ResourceLimits)
    policy: SafetyPolicy = field(default_factory=SafetyPolicy)

@dataclass
class Artifact:
    name: str
    content: str
    sha256: str = ""

    def __post_init__(self):
        if not self.sha256 and self.content:
            self.sha256 = hashlib.sha256(self.content.encode('utf-8')).hexdigest()

@dataclass
class HarnessResult:
    status: EvidenceStatus
    stdout_excerpt: str
    stderr_excerpt: str
    exit_code: int
    execution_time_ms: float
    confirmed_marker: bool
    reason: str
    artifacts: List[Artifact] = field(default_factory=list)
