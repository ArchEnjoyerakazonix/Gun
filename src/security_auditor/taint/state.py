from dataclasses import dataclass, field
from typing import Optional, Set, Dict, Any
from security_auditor.taint.ir import TaintNode

@dataclass
class VariableState:
    """
    Per-variable taint state tracking:
    - source_node: Original TaintNode where taint entered
    - sanitized_for_cwes: Set of CWEs for which this variable has been sanitized
    """
    source_node: Optional[TaintNode]
    sanitized_for_cwes: Set[str] = field(default_factory=set)

    def is_sanitized_for(self, cwe: str) -> bool:
        return cwe in self.sanitized_for_cwes

    def is_tainted(self) -> bool:
        return self.source_node is not None

    def copy(self) -> 'VariableState':
        return VariableState(
            source_node=self.source_node,
            sanitized_for_cwes=set(self.sanitized_for_cwes)
        )
