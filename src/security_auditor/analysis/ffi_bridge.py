"""Cross-Language FFI Bridge Contract and Dispatcher.

Defines schemas:
- gun.ffi_boundary.v1: Outbound taint descriptors from Python AST to native bindings.
- gun.ffi_result.v1: Inbound verified reachability and taint propagation results from C++ AST.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

from security_auditor.analysis.values import TaintMark


@dataclass(frozen=True)
class FFIBoundaryCall:
    """Outbound FFI descriptor from Python callers to native C++ extensions."""

    binding_id: str
    module_name: str
    function_name: str
    python_file: str
    python_line: int
    tainted_param_indices: Tuple[int, ...]
    taint_marks: Tuple[TaintMark, ...] = ()
    sanitized_cwes: FrozenSet[str] = frozenset()
    schema_version: str = "gun.ffi_boundary.v1"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema_version,
            "binding_id": self.binding_id,
            "module_name": self.module_name,
            "function_name": self.function_name,
            "python_file": self.python_file,
            "python_line": self.python_line,
            "tainted_param_indices": list(self.tainted_param_indices),
            "taint_marks": [m.describe() for m in self.taint_marks],
            "sanitized_cwes": sorted(self.sanitized_cwes),
        }


@dataclass(frozen=True)
class FFICallStep:
    """A single propagation step within native C++ code."""

    step_no: int
    file_path: str
    line_no: int
    node_type: str  # "PARAM", "ASSIGN", "CALL", "SINK"
    symbol_name: str
    code_snippet: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "step": self.step_no,
            "file": self.file_path,
            "line": self.line_no,
            "type": self.node_type,
            "symbol": self.symbol_name,
            "snippet": self.code_snippet,
        }


@dataclass(frozen=True)
class FFIResult:
    """Verified inbound result from native C++ analysis back to the caller."""

    binding_id: str
    cwe: str
    severity: str
    cpp_file: str
    cpp_line: int
    sink_symbol: str
    sink_code: str
    target_parameter: str
    cpp_trace: Tuple[FFICallStep, ...] = ()
    is_reachable: bool = False
    return_is_tainted: bool = False
    schema_version: str = "gun.ffi_result.v1"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema_version,
            "binding_id": self.binding_id,
            "cwe": self.cwe,
            "severity": self.severity,
            "cpp_file": self.cpp_file,
            "cpp_line": self.cpp_line,
            "sink_symbol": self.sink_symbol,
            "sink_code": self.sink_code,
            "target_parameter": self.target_parameter,
            "cpp_trace": [step.to_dict() for step in self.cpp_trace],
            "is_reachable": self.is_reachable,
            "return_is_tainted": self.return_is_tainted,
        }
