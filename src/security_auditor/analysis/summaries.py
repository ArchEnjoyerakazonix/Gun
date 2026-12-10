"""Structured Function Summaries for interprocedural analysis.

Records:
1. Return value models conditioned on actual call-site arguments (parameter flows,
   conditional returns, constant returns).
2. Heap / Parameter mutations (field-level writes to arguments or receiver).
3. Global and Persistent storage side effects.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, FrozenSet, List, Optional, Set, Tuple

from security_auditor.analysis.values import BOTTOM, TaintFact, Value

if TYPE_CHECKING:
    from security_auditor.analysis.index import FunctionInfo


@dataclass(frozen=True)
class ParamCondition:
    """Condition on a parameter value for conditional return branches."""
    param_index: int
    expected_value: str  # Stringified constant value (e.g. "raw", "safe", "True", "False")


@dataclass(frozen=True)
class ReturnPath:
    """A single return path in a function."""
    source_param: Optional[int] = None  # None if constant/independent
    constant_value: Optional[Value] = None
    conditions: Tuple[ParamCondition, ...] = ()
    sanitized_cwes: FrozenSet[str] = frozenset()

    def evaluate(self, positional_args: List[Value],
                 const_args: Dict[int, str]) -> Optional[Value]:
        """Evaluate this return path against the caller's actual arguments."""
        for cond in self.conditions:
            actual = const_args.get(cond.param_index)
            if actual is not None and actual != cond.expected_value:
                # Condition violated by concrete argument -> path pruned
                return None
        if self.source_param is not None:
            if 0 <= self.source_param < len(positional_args):
                arg_val = positional_args[self.source_param]
                if self.sanitized_cwes:
                    return arg_val.sanitize(self.sanitized_cwes)
                return arg_val
            return BOTTOM
        return self.constant_value or BOTTOM


@dataclass
class FunctionSummary:
    """Structured summary of a function's return values and side effects."""

    fqn: str
    return_paths: List[ReturnPath] = field(default_factory=list)
    fallback_return: Value = BOTTOM
    param_mutations: Dict[int, Dict[str, Any]] = field(default_factory=dict)
    receiver_mutations: Dict[str, Any] = field(default_factory=dict)
    global_writes: Dict[Tuple[str, str], Value] = field(default_factory=dict)
    persist_writes: Dict[Tuple[str, str], Value] = field(default_factory=dict)
    is_pure: bool = True

    def compute_return(self, positional_args: List[Value],
                       const_args: Dict[int, str]) -> Value:
        """Compute caller-specific return value based on actual arguments."""
        if not self.return_paths:
            return self.fallback_return
        out = BOTTOM
        matched_any = False
        for path in self.return_paths:
            res = path.evaluate(positional_args, const_args)
            if res is not None:
                out = out.join(res)
                matched_any = True
        if not matched_any:
            return self.fallback_return
        return out


def extract_function_summary(info: FunctionInfo) -> FunctionSummary:
    """Extract a structured summary directly from the AST of a FunctionInfo."""
    summary = FunctionSummary(fqn=info.fqn)
    if info.is_module or info.node is None:
        return summary

    # Parameter indices follow the CALLER's positional convention: ``self``/``cls``
    # is excluded, because every index produced here is later compared against the
    # caller's positional argument list. Including ``self`` shifted method
    # parameters by one, so ``positional[idx]`` was out of range and the tainted
    # return value of every method was silently dropped.
    params = list(info.caller_param_names)
    param_indices = {name: i for i, name in enumerate(params)}
    self_names = {"self", "cls"}
    if info.self_name:
        self_names.add(info.self_name)

    def _param_in_expr(expr: ast.expr) -> Optional[int]:
        if isinstance(expr, ast.Name):
            return param_indices.get(expr.id)
        for node in ast.walk(expr):
            if isinstance(node, ast.Name) and node.id in param_indices:
                return param_indices[node.id]
        return None

    def _extract_conditions(test_node: ast.expr) -> List[Tuple[ParamCondition, bool]]:
        """Returns list of (ParamCondition, is_positive)."""
        conds = []
        if isinstance(test_node, ast.Compare) and len(test_node.ops) == 1 and len(test_node.comparators) == 1:
            left = test_node.left
            op = test_node.ops[0]
            right = test_node.comparators[0]
            param_idx = None
            const_val = None
            if isinstance(left, ast.Name) and left.id in param_indices and isinstance(right, ast.Constant):
                param_idx = param_indices[left.id]
                const_val = str(right.value)
            elif isinstance(right, ast.Name) and right.id in param_indices and isinstance(left, ast.Constant):
                param_idx = param_indices[right.id]
                const_val = str(left.value)
            if param_idx is not None and const_val is not None and isinstance(op, (ast.Eq, ast.Is)):
                conds.append((ParamCondition(param_idx, const_val), True))
        return conds

    def _walk_stmts(stmts: List[ast.stmt], current_conds: List[ParamCondition]) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.If):
                extracted = _extract_conditions(stmt.test)
                then_conds = list(current_conds)
                for cond, is_pos in extracted:
                    if is_pos:
                        then_conds.append(cond)
                _walk_stmts(stmt.body, then_conds)
                if stmt.orelse:
                    _walk_stmts(stmt.orelse, list(current_conds))
            elif isinstance(stmt, ast.Return):
                if stmt.value is None:
                    summary.return_paths.append(ReturnPath(
                        source_param=None,
                        constant_value=BOTTOM,
                        conditions=tuple(current_conds)
                    ))
                elif isinstance(stmt.value, ast.Constant):
                    summary.return_paths.append(ReturnPath(
                        source_param=None,
                        constant_value=BOTTOM,
                        conditions=tuple(current_conds)
                    ))
                else:
                    p_idx = _param_in_expr(stmt.value)
                    summary.return_paths.append(ReturnPath(
                        source_param=p_idx,
                        constant_value=BOTTOM if p_idx is None else None,
                        conditions=tuple(current_conds)
                    ))
            elif isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Attribute):
                        attr = target.attr
                        val_param = _param_in_expr(stmt.value)
                        if isinstance(target.value, ast.Name):
                            if target.value.id in self_names:
                                summary.receiver_mutations[attr] = val_param
                                summary.is_pure = False
                            elif target.value.id in param_indices:
                                p_i = param_indices[target.value.id]
                                summary.param_mutations.setdefault(p_i, {})[attr] = val_param
                                summary.is_pure = False

    body = getattr(info.node, "body", []) or []
    _walk_stmts(body, [])
    return summary
