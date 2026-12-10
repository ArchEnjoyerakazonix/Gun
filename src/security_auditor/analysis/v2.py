"""Hardened building blocks used by the GUN v2 analysis pipeline."""

from __future__ import annotations

import ast
import hashlib
import weakref
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Mapping


class IterativeTarjanSCCSolver:
    """Tarjan SCC solver using explicit DFS frames with pre-materialized adjacency lists."""

    def __init__(self, call_graph: Dict[str, Set[str]]):
        self.call_graph = call_graph
        self.reverse_graph = self._build_reverse_graph()
        # Pre-materialize sorted adjacency lists to ensure O(V+E) traversal without repeated sorting in loop
        self._sorted_adj: Dict[str, List[str]] = {
            node: sorted(callees) for node, callees in self.call_graph.items()
        }
        self.sccs: List[List[str]] = []
        self.node_to_scc: Dict[str, int] = {}
        self._compute_sccs_iterative()

    def _build_reverse_graph(self) -> Dict[str, Set[str]]:
        reverse = defaultdict(set)
        for caller, callees in self.call_graph.items():
            for callee in callees:
                reverse[callee].add(caller)
        return reverse

    def _compute_sccs_iterative(self) -> None:
        index = 0
        indices: Dict[str, int] = {}
        lowlink: Dict[str, int] = {}
        on_stack: Set[str] = set()
        tarjan_stack: List[str] = []
        nodes = sorted(set(self.call_graph) | set(self.reverse_graph))

        for root in nodes:
            if root in indices:
                continue
            dfs: List[Tuple[str, Any]] = [(root, iter(self._sorted_adj.get(root, ())))]
            indices[root] = lowlink[root] = index
            index += 1
            tarjan_stack.append(root)
            on_stack.add(root)

            while dfs:
                node, iterator = dfs[-1]
                try:
                    callee = next(iterator)
                except StopIteration:
                    dfs.pop()
                    if dfs:
                        parent = dfs[-1][0]
                        lowlink[parent] = min(lowlink[parent], lowlink[node])
                    if lowlink[node] == indices[node]:
                        component = []
                        while True:
                            item = tarjan_stack.pop()
                            on_stack.remove(item)
                            component.append(item)
                            if item == node:
                                break
                        component_id = len(self.sccs)
                        self.sccs.append(component)
                        for item in component:
                            self.node_to_scc[item] = component_id
                    continue

                if callee not in indices:
                    indices[callee] = lowlink[callee] = index
                    index += 1
                    tarjan_stack.append(callee)
                    on_stack.add(callee)
                    dfs.append((callee, iter(self._sorted_adj.get(callee, ()))))
                elif callee in on_stack:
                    lowlink[node] = min(lowlink[node], indices[callee])


@dataclass(frozen=True)
class SafeDefaultRule:
    param_name: str
    positional_idx: Optional[int]
    safe_default_value: Any
    dangerous_values: Tuple[Any, ...]
    is_safe_when_missing: bool = True


SAFE_DEFAULT_REGISTRY: Dict[str, SafeDefaultRule] = {
    "numpy.load": SafeDefaultRule("allow_pickle", 2, False, (True, 1)),
    "transformers.AutoTokenizer.from_pretrained": SafeDefaultRule(
        "trust_remote_code", None, False, (True, 1)),
    "torch.load": SafeDefaultRule(
        "weights_only", None, True, (False, 0), is_safe_when_missing=False),
}


from enum import Enum


class SensitivityResult(str, Enum):
    SAFE = "SAFE"
    DANGEROUS = "DANGEROUS"
    UNKNOWN_CONFIGURATION = "UNKNOWN_CONFIGURATION"


class HardenedParameterSensitivityValidator:
    @staticmethod
    def check_sensitivity(
        call_node: ast.Call,
        qualified_name: str,
        is_arg_tainted_fn: Callable[[ast.AST], bool] = lambda _: False,
    ) -> SensitivityResult:
        rule = SAFE_DEFAULT_REGISTRY.get(qualified_name)
        if rule is None:
            return SensitivityResult.DANGEROUS

        has_star_args = any(isinstance(arg, ast.Starred) for arg in call_node.args)
        has_star_kwargs = False

        # 1. Проверяем явные и распаковываемые keywords
        for keyword in call_node.keywords:
            if keyword.arg == rule.param_name:
                if is_arg_tainted_fn(keyword.value) or not isinstance(keyword.value, ast.Constant):
                    return SensitivityResult.DANGEROUS
                if keyword.value.value in rule.dangerous_values:
                    return SensitivityResult.DANGEROUS
                if keyword.value.value == rule.safe_default_value:
                    return SensitivityResult.SAFE
            elif keyword.arg is None:
                # Распаковка **dict (literal или динамическая)
                if isinstance(keyword.value, ast.Dict):
                    for k, v in zip(keyword.value.keys, keyword.value.values):
                        if isinstance(k, ast.Constant) and k.value == rule.param_name:
                            if is_arg_tainted_fn(v) or not isinstance(v, ast.Constant):
                                return SensitivityResult.DANGEROUS
                            if v.value in rule.dangerous_values:
                                return SensitivityResult.DANGEROUS
                            if v.value == rule.safe_default_value:
                                return SensitivityResult.SAFE
                else:
                    has_star_kwargs = True

        # 2. Проверяем явные позиционные аргументы
        if rule.positional_idx is not None and len(call_node.args) > rule.positional_idx:
            value = call_node.args[rule.positional_idx]
            if not isinstance(value, ast.Starred):
                if is_arg_tainted_fn(value) or not isinstance(value, ast.Constant):
                    return SensitivityResult.DANGEROUS
                if value.value in rule.dangerous_values:
                    return SensitivityResult.DANGEROUS
                if value.value == rule.safe_default_value:
                    return SensitivityResult.SAFE

        # 3. Если присутствуют неразрешённые *args или **kwargs — конфигурация неизвестна
        if has_star_args or has_star_kwargs:
            return SensitivityResult.UNKNOWN_CONFIGURATION

        # 4. Параметр отсутствует и нет динамической распаковки
        if rule.is_safe_when_missing:
            return SensitivityResult.SAFE
        return SensitivityResult.DANGEROUS

    @classmethod
    def is_sink_actually_dangerous(
        cls,
        call_node: ast.Call,
        qualified_name: str,
        is_arg_tainted_fn: Callable[[ast.AST], bool] = lambda _: False,
    ) -> bool:
        res = cls.check_sensitivity(call_node, qualified_name, is_arg_tainted_fn)
        # Fail-closed: both DANGEROUS and UNKNOWN_CONFIGURATION are treated as needing audit
        return res in (SensitivityResult.DANGEROUS, SensitivityResult.UNKNOWN_CONFIGURATION)


class HardenedASTTestClassifier(ast.NodeVisitor):
    def __init__(self):
        self.assert_count = 0
        self.test_imports = False
        self.test_class_inherited = False
        self.test_fn_defs = 0

    def visit_Import(self, node: ast.Import) -> None:
        self.test_imports |= any(
            alias.name in ("unittest", "pytest", "mock", "unittest.mock")
            for alias in node.names)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self.test_imports |= bool(
            node.module and any(name in node.module for name in ("unittest", "pytest", "mock")))
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.test_class_inherited |= any(
            "TestCase" in getattr(base, "attr", getattr(base, "id", ""))
            for base in node.bases)
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if node.name.startswith("test_") or node.name.endswith("_test"):
            self.test_fn_defs += 1
        self.generic_visit(node)

    def visit_Assert(self, node: ast.Assert) -> None:
        self.assert_count += 1
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = getattr(node.func, "attr", getattr(node.func, "id", ""))
        self.assert_count += int(str(name).startswith("assert"))
        self.generic_visit(node)

    def is_test(self, tree: ast.AST, file_path: str = "") -> bool:
        self.visit(tree)
        is_test_path = bool(
            file_path and any(part in file_path for part in ("/test_", "_test.py", "/tests/", "/testing/", "/test/"))
        )

        # Если файл в тестовой директории/имеет тестовое имя
        if is_test_path:
            if self.test_class_inherited or self.test_fn_defs >= 1 or self.assert_count >= 1:
                return True

        # Если путь не указан или production-путь: требуем строгой комбинации
        if self.test_class_inherited and (self.test_imports or is_test_path):
            return True
        if self.test_imports and self.test_fn_defs >= 2 and self.assert_count >= 5:
            return True
        if self.assert_count >= 12 and self.test_fn_defs >= 3:
            return True
        return False


@dataclass(frozen=True)
class PathStep:
    location: str
    symbol: str
    kind: str


class HardenedCompactTaintDAGNode:
    _pool: weakref.WeakValueDictionary[Tuple[PathStep, Optional[str]], HardenedCompactTaintDAGNode] = weakref.WeakValueDictionary()

    def __init__(self, step: PathStep, parent: Optional[HardenedCompactTaintDAGNode] = None):
        self.step = step
        self.parent = parent
        parent_hash = parent.node_hash if parent else ""
        raw = f"{step.location}:{step.symbol}:{step.kind}:{parent_hash}"
        # Full 256-bit SHA-256 identity
        self.node_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @classmethod
    def create(cls, step: PathStep, parent: Optional[HardenedCompactTaintDAGNode] = None) -> HardenedCompactTaintDAGNode:
        parent_hash = parent.node_hash if parent else ""
        key = (step, parent_hash)
        cached = cls._pool.get(key)
        # Structural collision verification: ensure both step and parent match exactly
        if cached is not None and cached.step == step and cached.parent == parent:
            return cached
        node = cls(step, parent)
        cls._pool[key] = node
        return node

    def to_flat_path(self) -> List[Dict[str, str]]:
        result = []
        current = self
        while current:
            result.append({
                "location": current.step.location,
                "symbol": current.step.symbol,
                "kind": current.step.kind,
                "node_hash": current.node_hash
            })
            current = current.parent
        return list(reversed(result))
