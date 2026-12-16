"""T6.0 cross-module, field-sensitive taint engine.

Algorithm: staged chaotic iteration (0-CFA style whole-program fixpoint).

    round r:
        heap_out    = copy(heap_in)          # monotone accumulation
        params_out  = copy(params_in)        # monotone accumulation
        globals_out = copy(globals_in)       # monotone accumulation
        returns_out = {}                     # RECOMPUTED (non-monotone by design)
        for every code unit U (module body, function, method):
            analyze U with entry state from *_out, callee returns from returns_in
        stable = (heap_out, params_out, globals_out, returns_out) == (*_in)
        *_in = *_out

The asymmetry is deliberate and is the fix for the false positive T5.0 exhibits
on sanitizing wrappers.  Round 0 has no callee summaries, so an unknown call
falls back to the recall-safe assumption "result inherits all argument taint".
If ``returns`` were accumulated monotonically, that pessimistic round-0 fact
would never be retractable and ``def clean(v): return shlex.quote(v)`` would
stay tainted forever.  Recomputing returns each round lets the summary refine
from pessimistic to precise, while heap/params stay monotone so that
write-then-read-across-methods still converges.

Findings are emitted in a single dedicated reporting round *after* convergence,
which removes the T5.0 double-reporting / line-dedup hack entirely.
"""

from __future__ import annotations

import ast
import os
import re
from collections import deque
from dataclasses import dataclass, field as dc_field, replace
from typing import (Any, Dict, FrozenSet, Iterator, List, Optional, Sequence,
                    Set, Tuple)

from .policy import Policy
from .frameworks import (CELERY_DISPATCH_ATTRS, CELERY_TASK_DECORATORS,
                         DJANGO_CACHE_READ_METHODS, DJANGO_CACHE_WRITE_METHODS,
                         SESSION_READ_METHODS, SESSION_WRITE_METHODS,
                         DEFAULT_FRAMEWORKS, FrameworkSummaryRegistry,
                         DJANGO_MANAGER_METHODS,
                         DJANGO_QUERY_METHODS, REDIS_READ_METHODS,
                         REDIS_WRITE_METHODS, SQLALCHEMY_QUERY_TERMINALS,
                         SQLALCHEMY_WRITE_METHODS, SAFE_VALIDATED_TYPES)
from .symbols import (MODULE_FUNC_SUFFIX, CallGraph, FunctionInfo,
                      RepositoryIndex, _annotation_text, dotted_name)
from .types import LightweightTypeInferencer
from .alias import (AliasPruner, NoPruneTBAA, AliasContext, OriginConfidence,
                    TypeHierarchy)
from .values import (BOTTOM, HOST_CONST, HOST_TAINTED, HOST_UNKNOWN,
                     HOST_VALIDATED, UNKNOWN_FIELD, Env, TaintFact, TaintMark,
                     UrlShape, Value, copy_env, join_all, merge_env,
                     obj_alloc, obj_class, obj_named, tainted,
                     VALUE_IN_CONST_ALLOWLIST, PATH_IN_ALLOWLIST,
                     KEY_IN_ALLOWLIST, URL_HOST_IN_ALLOWLIST,
                     TOP, TOP_MARK, canonicalize_host_or_ip, is_loopback_or_internal_ip,
                     MAX_HEAP_OBJECTS_PER_FUNCTION, MAX_CALLABLES, MAX_CONSTANTS_PER_VALUE)
from .summaries import FunctionSummary, extract_function_summary
from .v2 import HardenedParameterSensitivityValidator

try:
    from .secrets import redact_secrets_in_text, scan_module_secrets
    from .redos import is_catastrophic_regex
    from .framework_checks import scan_module_framework_checks
except Exception:  # pragma: no cover - relative fallback
    from security_auditor.analysis.secrets import redact_secrets_in_text, scan_module_secrets
    from security_auditor.analysis.redos import is_catastrophic_regex
    from security_auditor.analysis.framework_checks import scan_module_framework_checks

try:  # normal package import
    from security_auditor.taint.ir import TaintFinding, TaintNode, TaintNodeType
except Exception:
    try:
        from security_auditor.taint.ir import TaintFinding, TaintNode, TaintNodeType
    except Exception:  # pragma: no cover - relative fallback
        from ..taint.ir import TaintFinding, TaintNode, TaintNodeType

#: Longest attribute chain that may be *synthesized* as a candidate call target.
#:
#: Attribute access appends ".<attr>" to every callable already on the value, so
#: a recursive walk over an object graph manufactures names one segment longer
#: every round -- "ast.BinOp.left.right.operand.left.value" and so on. Those
#: names resolve to nothing: a real fully-qualified symbol is
#: package.module.Class.method, four segments. Beyond this depth the synthesized
#: name is guaranteed garbage, and it is the garbage that grows exponentially.
#: Names that actually resolve (via canonicalize / lookup_class /
#: resolve_method) are added separately and are not affected by this.
MAX_SYNTHETIC_ATTR_DEPTH = 8
_HEAP_ABSENT = object()

#: Absolute ceiling on fixpoint rounds, regardless of the adaptive budget.
#: Guards against pathological call graphs while still being far above the
#: empirical requirement (a chain of N return-hops needs about N+2 rounds).
MAX_ROUNDS_CEILING = 24

#: Absolute ceiling on per-loop abstract iterations under the adaptive budget.
MAX_LOOP_ITERATIONS_CEILING = 12


@dataclass(frozen=True)
class Diagnostic:
    """A machine-readable notification about analysis *completeness*.

    A scanner that silently truncates its own fixpoint reports "clean" for code
    it never finished analysing.  Diagnostics make that visible to the caller,
    to SARIF (``invocation.toolExecutionNotifications``) and to CI exit codes.
    """

    code: str
    severity: str          # "warning" | "error" | "note"
    message: str
    details: Dict[str, object] = dc_field(default_factory=dict)

    def to_dict(self) -> Dict[str, object]:
        return {"code": self.code, "severity": self.severity,
                "message": self.message, "details": dict(self.details)}


CONTAINER_MUTATORS = frozenset({
    "append", "add", "extend", "insert", "update", "setdefault", "put", "push",
})

SELF_NAMES = ("self", "cls")


@dataclass
class Frame:
    """Per-unit analysis context."""

    info: FunctionInfo
    module: str
    file: str
    returns: Value = BOTTOM
    declared_globals: Set[str] = dc_field(default_factory=set)
    try_stack: List[Value] = dc_field(default_factory=list)
    heap_objects: Set[str] = dc_field(default_factory=set)
    budget_exceeded: bool = False


NO_CTX: str = ""              # Phase-0 sentinel: the context-insensitive cell
CtxKey = Tuple[str, str]       # (function fqn, call-site context)


class CrossModuleTaintEngine:
    """Whole-program taint engine with points-to and cross-file summaries.

    Drop-in compatible with ``TaintEngine``: exposes ``analyze_source_code``,
    ``analyze_file`` and ``analyze_python_repository`` returning
    ``List[TaintFinding]``.
    """

    #: Allocation sites of dict *literals*, rebuilt by ``_units`` on every
    #: solve; ``_known_dict`` uses it so builtin dict semantics are keyed on
    #: provenance, never on a method's name. The empty default is a safety
    #: floor: on any path that reaches a dict fast path before a solve starts,
    #: no object is "known", so the conservative branch runs instead of raising.
    _literal_dict_objects: frozenset = frozenset()

    def __init__(self, policy_path: Optional[str] = None,
                 assume_params_tainted: bool = False,
                 max_rounds: Optional[int] = None,
                 max_loop_iterations: Optional[int] = None,
                 assertions_trusted: bool = False,
                 frameworks: Optional[FrameworkSummaryRegistry] = None,
                 models_dir: Optional[str] = None,
                 disable_legacy_tables: bool = False,
                 alias_pruner: Optional[AliasPruner] = None,
                 adaptive_budget: bool = True,
                 solver: str = "rounds",
                 ffi_targets: Optional[Sequence[Tuple[str, str, Any, Any]]] = None) -> None:
        if solver not in {"rounds", "worklist"}:
            raise ValueError("solver must be 'rounds' or 'worklist'")
        self.solver = solver
        self.disable_legacy_tables = disable_legacy_tables
        if frameworks is not None:
            self.frameworks = frameworks
        elif models_dir is not None:
            from security_auditor.analysis.models_loader import create_default_registry
            reg = create_default_registry(models_dir=models_dir)
            self.frameworks = FrameworkSummaryRegistry(registry=reg, disable_legacy_tables=disable_legacy_tables)
        else:
            self.frameworks = FrameworkSummaryRegistry(disable_legacy_tables=disable_legacy_tables)
        self.policy = Policy(policy_path, frameworks=self.frameworks, disable_legacy_tables=disable_legacy_tables)
        self.assume_params_tainted = assume_params_tainted
        self.alias_pruner: AliasPruner = alias_pruner or NoPruneTBAA()
        #: ``None`` means "derive from the call graph"; an explicit value pins
        #: the budget and disables adaptation (used by tests and by callers who
        #: need a hard performance ceiling).
        self._explicit_max_rounds = max_rounds is not None
        self._explicit_max_loops = max_loop_iterations is not None
        self.adaptive_budget = adaptive_budget and not self._explicit_max_rounds
        self.max_rounds = max(1, max_rounds if max_rounds is not None else 6)
        self.max_loop_iterations = max(
            1, max_loop_iterations if max_loop_iterations is not None else 3)
        self.assertions_trusted = assertions_trusted
        self.index = RepositoryIndex()
        self.types = LightweightTypeInferencer(self.index, self.frameworks)
        self.callgraph = CallGraph()
        self.rounds_used = 0
        self.worklist_steps = 0
        self._worklist_budget_exceeded = False
        self.converged = False
        #: Completeness notifications for the most recent analysis run.
        self.diagnostics: List[Diagnostic] = []
        #: FQNs whose summaries were still changing when the budget ran out.
        self.unstable_units: Tuple[str, ...] = ()
        # Lambda registry: synthetic callable id -> (node, module).
        # Deliberately *not* cleared between fixpoint rounds: the map only
        # grows, which keeps the transfer function monotone even when a
        # lambda literal is evaluated in a later round than its call site.
        self.lambdas: Dict[str, Tuple[ast.Lambda, str]] = {}
        self._lambda_stack: Set[str] = set()
        self._summary_fingerprint_cache: Dict[str, FunctionSummary] = {}
        # (module name, Python binding name, C++ analysis, parser)
        self.ffi_targets = tuple(ffi_targets or ())
        self._reset_state()

    # ------------------------------------------------------------------ state
    def _reset_state(self) -> None:
        self.closed_world: bool = False
        # alias-gate (TBAA) state: recomputed per run by _scan_alias_gates /
        # accumulated during evaluation; empty means "gate closed (unsafe)".
        self.analysis_epoch: str = ""
        self._dynamic_modules: Set[str] = set()
        self._patched_classes: Set[str] = set()
        self._escaped_classes: Set[str] = set()
        self._type_hierarchy = None
        self.converged = False
        self._worklist_budget_exceeded = False
        self.rounds_used = 0
        self.worklist_steps = 0
        self.diagnostics = []
        self.unstable_units = ()
        #: Invalidated with the index: repo-defined tails gate library tail
        #: matching, so a stale cache would leak across analyses.
        self._repo_tails_cache = None
        self._literal_bindings: Dict[str, Set[str]] = {}
        self.heap_in: Dict[Tuple[str, str], Value] = {}
        self.heap_out: Dict[Tuple[str, str], Value] = {}
        self._heap_undo_stack: List[Dict[Tuple[str, str], Any]] = []
        self._summary_node_cache: Dict[int, FunctionSummary] = {}
        self._tainted_rng_modules: Dict[str, List[TaintFact]] = {}
        self.params_in: Dict[CtxKey, Dict[str, Value]] = {}
        self.params_out: Dict[CtxKey, Dict[str, Value]] = {}
        self.returns_in: Dict[CtxKey, Value] = {}
        self.returns_out: Dict[CtxKey, Value] = {}
        self.globals_in: Dict[str, Dict[str, Value]] = {}
        self.globals_out: Dict[str, Dict[str, Value]] = {}
        self.closure_in: Dict[str, Env] = {}
        self.closure_out: Dict[str, Env] = {}
        self.reporting = False
        self._findings: List[TaintFinding] = []
        self._seen: Set[Tuple[str, int, str]] = set()
        self._finding_positions = {}
        self._finding_facts = {}
        self._fn_by_loc: Dict[Tuple[str, int], str] = {}
        self._cls_by_loc: Dict[Tuple[str, int], str] = {}
        # durable backend abstraction: orm:<class> / redis:<key|*> stores that
        # survive across units and simulated request boundaries
        self.persist_in: Dict[Tuple[str, str], Value] = {}
        self.persist_out: Dict[Tuple[str, str], Value] = {}
        # supply-chain surface: (caller_fqn, external callee, file, line)
        self.external_calls: List[Tuple[str, str, str, int]] = []
        # celery task registry: "module.task" -> task function FQN
        self.task_names: Dict[str, str] = {}
        # repo-defined predicate FQN -> (confined param index, root param index)
        self._containment_preds: Dict[str, Optional[Tuple[int, int]]] = {}
        self.ffi_boundary_calls: List[Any] = []
        self.ffi_results: List[Any] = []
        self.ffi_verified_calls: List[Tuple[Any, Any]] = []

    def _function_summary(self, info: FunctionInfo) -> FunctionSummary:
        """Reuse structural summaries for identical vendored/generated ASTs."""
        node_id = id(info.node)
        cached = self._summary_node_cache.get(node_id)
        if cached is not None:
            return cached
        try:
            fingerprint = ast.dump(info.node, annotate_fields=True,
                                   include_attributes=False)
        except Exception:
            summary = extract_function_summary(info)
            self._summary_node_cache[node_id] = summary
            return summary
        cached = self._summary_fingerprint_cache.get(fingerprint)
        if cached is None:
            cached = extract_function_summary(info)
            self._summary_fingerprint_cache[fingerprint] = cached
        self._summary_node_cache[node_id] = cached
        return cached

    # ------------------------------------------------------------ public API
    def analyze_sources(self, sources: Dict[str, str],
                        root: Optional[str] = None) -> List[TaintFinding]:
        """Analyze a virtual multi-file program (path -> source code)."""
        self._reset_state()
        self.index = RepositoryIndex()
        self.callgraph = CallGraph()
        for path, code in sources.items():
            self.index.add_source(path, code, root=root)
        self.types = LightweightTypeInferencer(self.index, self.frameworks)
        return self._solve()

    def analyze_repository(self, repo_path: str, max_files: int = 20000,
                           max_file_bytes: Optional[int] = None) -> List[TaintFinding]:
        self._reset_state()
        self.index = RepositoryIndex()
        self.callgraph = CallGraph()
        self.index.add_repository(repo_path, max_files=max_files,
                                  max_file_bytes=max_file_bytes)
        self.types = LightweightTypeInferencer(self.index, self.frameworks)
        return self._solve()

    # T5.0 compatible aliases -------------------------------------------------
    def analyze_python_repository(self, repo_path: str) -> List[TaintFinding]:
        return self.analyze_repository(repo_path)

    def analyze_file(self, path: str) -> List[TaintFinding]:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                code = fh.read()
        except OSError as exc:
            self._reset_state()
            self.index = RepositoryIndex()
            self.index.parse_errors[path] = f"{type(exc).__name__}: {exc}"
            return []
        return self.analyze_sources({path: code})

    def analyze_source_code(self, code: str,
                            file_path: str = "snippet.py") -> List[TaintFinding]:
        return self.analyze_sources({file_path: code})

    def analyze_index(self, index: RepositoryIndex,
                      active_fqns: Optional[Set[str]] = None,
                      seed_returns: Optional[Dict[str, Value]] = None,
                      callgraph: Optional[CallGraph] = None) -> List[TaintFinding]:
        """Analyze a prebuilt (possibly hybrid cached/live) repository index.

        ``active_fqns`` limits execution to invalidated units. Return summaries
        for unaffected units are immutable boundary facts supplied through
        ``seed_returns``. This is the sound incremental entry point; callers
        must invalidate the full dependency/call-graph component of a change.
        """
        self._reset_state()
        self.index = index
        self.types = LightweightTypeInferencer(self.index, self.frameworks)
        self.callgraph = callgraph or CallGraph()
        self._active_fqns = set(active_fqns) if active_fqns is not None else None
        self._frozen_returns = {
            (key if isinstance(key, tuple) else (key, NO_CTX)): value
            for key, value in (seed_returns or {}).items()
            if self._active_fqns is None or
            (key[0] if isinstance(key, tuple) else key) not in self._active_fqns
        }
        self.returns_in = dict(self._frozen_returns)
        try:
            return self._solve()
        finally:
            self._active_fqns = None
            self._frozen_returns = {}

    # -------------------------------------------------------------- fixpoint
    def _units(self) -> List[FunctionInfo]:
        # Reconstructed from source on every solve (including incremental
        # solves); never infer builtin dict semantics from a method's name.
        self._literal_dict_objects = {
            obj_alloc(mod.file, n.lineno, n.col_offset)
            for mod in self.index.modules.values() for n in ast.walk(mod.tree)
            if isinstance(n, ast.Dict)
        }
        modules = [f for f in self.index.functions.values() if f.is_module]
        others = [f for f in self.index.functions.values() if not f.is_module]
        modules.sort(key=lambda f: (f.module, f.file))
        others.sort(key=lambda f: (f.file, f.lineno, f.fqn))
        for info in others:
            self._fn_by_loc[(info.file, info.lineno)] = info.fqn
        for cls in self.index.classes.values():
            self._cls_by_loc[(cls.file, cls.node.lineno)] = cls.fqn
        self.task_names = {
            f"{info.module}.{info.name}": info.fqn
            for info in self.index.functions.values()
            if not info.is_module and any(
                d.split(".")[-1] in CELERY_TASK_DECORATORS for d in info.decorators)
        }
        return modules + others

    def _ordered_units(self, units: Sequence[FunctionInfo]) -> List[FunctionInfo]:
        """Prioritize known callees before callers for the next transfer pass."""
        depths: Dict[str, int] = {}

        def depth(fqn: str, active: Set[str]) -> int:
            if fqn in depths:
                return depths[fqn]
            if fqn in active:
                return 0
            active.add(fqn)
            result = 0
            for callee in self.callgraph.edges.get(fqn, ()):
                result = max(result, depth(callee, active) + 1)
            active.remove(fqn)
            depths[fqn] = result
            return result

        return sorted(units, key=lambda info: (-depth(info.fqn, set()),
                                                info.file, info.lineno, info.fqn))

    def _call_depth_estimate(self, units: Sequence[FunctionInfo]) -> int:
        """Longest acyclic call chain length, from the static call graph.

        Summaries propagate one hop per round, so a chain of ``D`` calls needs
        roughly ``D`` rounds before the deepest callee's return summary reaches
        the outermost caller. Cycles are collapsed: an SCC stabilises through
        monotone accumulation rather than by being traversed once per member.
        """
        edges: Dict[str, Set[str]] = {}
        for caller, callees in getattr(self.callgraph, "edges", {}).items():
            edges[caller] = set(callees)
        if not edges:
            # Fall back to the syntactic call graph implied by the index: every
            # unit that calls another named unit contributes one potential hop.
            return min(len(units), 8) if units else 0

        depth_cache: Dict[str, int] = {}

        def depth(node: str, stack: Set[str]) -> int:
            if node in depth_cache:
                return depth_cache[node]
            if node in stack:      # cycle: collapse
                return 0
            stack.add(node)
            best = 0
            for callee in edges.get(node, ()):  # pragma: no branch
                best = max(best, 1 + depth(callee, stack))
            stack.discard(node)
            depth_cache[node] = best
            return best

        longest = 0
        for node in list(edges):
            try:
                longest = max(longest, depth(node, set()))
            except RecursionError:  # pragma: no cover - pathological graph
                longest = MAX_ROUNDS_CEILING
                break
        return longest

    def _loop_depth_estimate(self, units: Sequence[FunctionInfo]) -> int:
        """Longest assignment chain inside any loop body.

        A shift register (``b3 = b2; b2 = b1; b1 = src``) needs one abstract
        iteration per link before taint reaches the last cell, so a fixed
        ``max_loop_iterations=3`` silently drops any chain deeper than three.
        The number of assignment statements directly inside a loop body is a
        cheap upper bound on that chain length.
        """
        longest = 0
        for info in units:
            node = getattr(info, "node", None)
            if node is None:
                continue
            for sub in ast.walk(node):
                if not isinstance(sub, (ast.For, ast.AsyncFor, ast.While)):
                    continue
                assigns = sum(
                    1 for stmt in ast.walk(sub)
                    if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)))
                if assigns > longest:
                    longest = assigns
                    if longest >= MAX_LOOP_ITERATIONS_CEILING:
                        return MAX_LOOP_ITERATIONS_CEILING
        return longest

    def _plan_budget(self, units: Sequence[FunctionInfo]) -> None:
        """Derive the round budget from the call graph instead of a constant.

        A fixed ``max_rounds=6`` silently loses any interprocedural chain deeper
        than four hops: the analysis stops mid-fixpoint and the reporting round
        runs on an unconverged state, so the finding is simply absent with no
        warning. The budget therefore tracks the actual longest call chain.

        The call graph is discovered *while* analysing, so this is called again
        after each round; the budget only ever grows (monotone) and is capped by
        ``MAX_ROUNDS_CEILING``.
        """
        if not self.adaptive_budget:
            return
        depth = self._call_depth_estimate(units)
        # +3: one round to seed sources, one to settle the heap after the last
        # summary lands, one to detect stability.
        planned = depth + 3
        self.max_rounds = max(self.max_rounds, MAX_CONSTANTS_PER_VALUE + 2,
                             min(MAX_ROUNDS_CEILING, planned))
        if not self._explicit_max_loops:
            # Loop bodies propagate one assignment-chain step per abstract
            # iteration, independently of interprocedural depth.
            loop_need = self._loop_depth_estimate(units) + 1
            self.max_loop_iterations = max(
                self.max_loop_iterations, 3,
                min(MAX_LOOP_ITERATIONS_CEILING, loop_need))

    def _solve(self) -> List[TaintFinding]:
        self.closed_world = not any(mod.star_imports for mod in self.index.modules.values())
        self._scan_alias_gates()
        self._epoch_seq = getattr(self, "_epoch_seq", 0) + 1
        self.analysis_epoch = f"epoch-{self._epoch_seq}"
        units = self._units()
        active = getattr(self, "_active_fqns", None)
        if active is not None:
            units = [unit for unit in units if unit.fqn in active]
        self.diagnostics = []
        self.unstable_units = ()
        self._plan_budget(units)
        frozen_returns = dict(getattr(self, "_frozen_returns", {}))
        if self.solver == "worklist":
            return self._solve_worklist(units, frozen_returns)
        round_no = 0
        while round_no < self.max_rounds:
            units = self._ordered_units(units)
            self.rounds_used = round_no + 1
            self.heap_out = dict(self.heap_in)
            self.params_out = {k: dict(v) for k, v in self.params_in.items()}
            self.globals_out = {k: dict(v) for k, v in self.globals_in.items()}
            self.closure_out = {k: dict(v) for k, v in self.closure_in.items()}
            self.returns_out = dict(frozen_returns)
            self.persist_out = dict(self.persist_in)
            self.reporting = False
            for info in units:
                self._analyze_unit(info)
            stable = (self.heap_out == self.heap_in
                      and self.params_out == self.params_in
                      and self.globals_out == self.globals_in
                      and self.returns_out == self.returns_in
                      and self.closure_out == self.closure_in
                      and self.persist_out == self.persist_in)
            # Round 1 is the first round in which call edges exist, so the
            # adaptive budget can only now see the real chain depth.
            self._plan_budget(units)
            if not stable and round_no == self.max_rounds - 1:
                # Record *which* summaries were still moving before the state
                # is overwritten, so the diagnostic names concrete units.
                self.unstable_units = tuple(sorted(
                    key[0] for key, value in self.returns_out.items()
                    if self.returns_in.get(key) != value)[:32])
            self.heap_in = self.heap_out
            self.params_in = self.params_out
            self.globals_in = self.globals_out
            self.returns_in = self.returns_out
            self.closure_in = self.closure_out
            self.persist_in = self.persist_out
            if stable:
                self.converged = True
                break
            round_no += 1

        if not self.converged:
            self.diagnostics.append(Diagnostic(
                code="FIXPOINT_NOT_CONVERGED",
                severity="warning",
                message=(
                    "taint fixpoint did not converge within %d round(s); "
                    "results are INCOMPLETE and deep interprocedural chains "
                    "may be missing. Re-run with max_rounds=%d."
                    % (self.max_rounds, min(MAX_ROUNDS_CEILING,
                                            self.max_rounds * 2))),
                details={
                    "rounds_used": self.rounds_used,
                    "max_rounds": self.max_rounds,
                    "max_loop_iterations": self.max_loop_iterations,
                    "unstable_units": list(self.unstable_units),
                    "unit_count": len(units),
                    "suggested_max_rounds": min(MAX_ROUNDS_CEILING,
                                                self.max_rounds * 2),
                },
            ))

        self._report_callable_budget()

        # dedicated reporting round on the converged solution
        self.heap_out = dict(self.heap_in)
        self.params_out = {k: dict(v) for k, v in self.params_in.items()}
        self.globals_out = {k: dict(v) for k, v in self.globals_in.items()}
        self.closure_out = {k: dict(v) for k, v in self.closure_in.items()}
        self.returns_out = dict(frozen_returns)
        self.persist_out = dict(self.persist_in)
        self.reporting = True
        self._findings = []
        self._seen = set()
        self._finding_positions = {}
        self._finding_facts = {}
        for info in units:
            self._analyze_unit(info)
        self._findings.sort(key=lambda f: (f.sink_node.file_path, f.sink_node.line_no, f.cwe))
        for i, finding in enumerate(self._findings, start=1):
            finding.finding_id = f"TAINT-PY-{i:03d}"
        return self._findings

    def _report_units(self, units: Sequence[FunctionInfo],
                      frozen_returns: Dict[str, Value]) -> List[TaintFinding]:
        """Run the single reporting pass shared by both solver strategies."""
        self.heap_out = dict(self.heap_in)
        self.params_out = {k: dict(v) for k, v in self.params_in.items()}
        self.globals_out = {k: dict(v) for k, v in self.globals_in.items()}
        self.closure_out = {k: dict(v) for k, v in self.closure_in.items()}
        self.returns_out = dict(frozen_returns)
        self.persist_out = dict(self.persist_in)
        self.reporting = True
        self._findings = []
        self._seen = set()
        self._finding_positions = {}
        self._finding_facts = {}
        for info in units:
            self._analyze_unit(info)
        self._findings.sort(key=lambda f: (f.sink_node.file_path, f.sink_node.line_no, f.cwe))
        for i, finding in enumerate(self._findings, start=1):
            finding.finding_id = f"TAINT-PY-{i:03d}"
        return self._findings

    def _worklist_order(self, units: Sequence[FunctionInfo]) -> Dict[str, int]:
        """Return deterministic SCC ranks, with callees scheduled first."""
        rank: Dict[str, int] = {}
        for component_no, component in enumerate(self.callgraph.sccs()):
            for fqn in component:
                rank[fqn] = component_no
        return {info.fqn: rank.get(info.fqn, len(rank)) for info in units}

    def _solve_worklist(self, units: Sequence[FunctionInfo],
                        frozen_returns: Dict[str, Value]) -> List[TaintFinding]:
        """Solve summaries with caller invalidation and a bounded worklist.

        A unit is re-run when its callee summary or shared abstract state changes.
        Returns are replaced per visit (rather than joined across visits), which
        preserves the round solver's ability to retract its initial pessimism.
        Newly discovered callback edges also invalidate their caller.
        """
        self.converged = False
        self.reporting = False
        self.returns_in = dict(frozen_returns)
        self.returns_out = dict(frozen_returns)
        queue = deque(sorted(units, key=lambda info: (info.file, info.lineno, info.fqn)))
        queued = {info.fqn for info in queue}
        by_fqn = {info.fqn: info for info in units}
        # One logical round can revisit an SCC several times while hop-bounded
        # facts settle. Keep this independent from repository size while still
        # making an explicit max_rounds a meaningful hard ceiling.
        max_steps = max(1, self.max_rounds * max(1, len(units)))
        steps = 0

        while queue and steps < max_steps:
            info = queue.popleft()
            queued.discard(info.fqn)
            steps += 1
            before_returns = self.returns_out.get((info.fqn, NO_CTX))
            before_heap = dict(self.heap_out)
            before_params = {k: dict(v) for k, v in self.params_out.items()}
            before_globals = {k: dict(v) for k, v in self.globals_out.items()}
            before_closure = {k: dict(v) for k, v in self.closure_out.items()}
            before_persist = dict(self.persist_out)
            old_edges = set(self.callgraph.edges.get(info.fqn, ()))

            self.returns_in = dict(self.returns_out)
            self.returns_out.pop((info.fqn, NO_CTX), None)
            self._analyze_unit(info)
            summary_changed = before_returns != self.returns_out.get((info.fqn, NO_CTX))
            heap_changed = before_heap != self.heap_out
            new_edges = set(self.callgraph.edges.get(info.fqn, ())) - old_edges
            invalidated = set()
            # A unit can read back its own field writes without a call edge.
            if heap_changed:
                invalidated.add(info.fqn)
            if (summary_changed or heap_changed or before_globals != self.globals_out
                    or before_closure != self.closure_out or before_persist != self.persist_out):
                invalidated.update(self.callgraph.reverse.get(info.fqn, ()))
            if before_params != self.params_out:
                for callee_key, pmap in self.params_out.items():
                    if before_params.get(callee_key) != pmap:
                        invalidated.add(callee_key[0])
            if new_edges:
                invalidated.add(info.fqn)
                invalidated.update(new_edges)
            order = self._worklist_order(units)
            for caller in sorted(invalidated, key=lambda f: (order.get(f, len(order)), f)):
                if caller in by_fqn and caller not in queued:
                    queue.append(by_fqn[caller])
                    queued.add(caller)

        self.worklist_steps = steps
        if queue:
            self._worklist_budget_exceeded = True
            self.diagnostics.append(Diagnostic(
                code="WORKLIST_BUDGET_EXCEEDED",
                severity="warning",
                message=("interprocedural worklist exceeded %d step(s); "
                         "results are INCOMPLETE" % max_steps),
                details={"steps": steps, "max_steps": max_steps,
                         "pending_units": len(queue), "unit_count": len(units)},
            ))
        else:
            self.converged = True
        self.rounds_used = steps
        self._report_callable_budget()
        # The worklist mutates the current output stores in place. Publish the
        # final stores as the reporting input, matching the round solver's
        # double-buffer handoff.
        self.heap_in = dict(self.heap_out)
        self.params_in = {k: dict(v) for k, v in self.params_out.items()}
        self.globals_in = {k: dict(v) for k, v in self.globals_out.items()}
        self.closure_in = {k: dict(v) for k, v in self.closure_out.items()}
        self.persist_in = dict(self.persist_out)
        self.returns_in = dict(self.returns_out)
        return self._report_units(units, frozen_returns)

    # ------------------------------------------------------------ diagnostics
    def _state_values(self) -> Iterator[Value]:
        """Every abstract value in the published solver state."""
        for table in (self.heap_out, self.persist_out, self.returns_out):
            yield from table.values()
        for scoped in (self.params_out, self.globals_out, self.closure_out):
            for env in scoped.values():
                yield from env.values()

    def _report_callable_budget(self) -> None:
        """Report call targets dropped by the ``MAX_CALLABLES`` ceiling.

        The ceiling is what keeps a recursive attribute walk from growing a
        value's candidate targets without bound, but dropping targets is a loss
        of information like every other budget in this file: an indirect call
        through a truncated value may resolve to nothing, and the finding is
        then simply absent. The contract stated on :class:`Diagnostic` is that
        such a loss reaches the caller instead of being reported as clean.

        A value sitting exactly at the ceiling is the observable trace of the
        truncation -- ``_bound_callables`` returns the set unchanged below it.
        """
        at_ceiling = sum(1 for value in self._state_values()
                         if len(value.callables) >= MAX_CALLABLES)
        if not at_ceiling:
            return
        self.diagnostics.append(Diagnostic(
            code="CALLABLE_TARGET_BUDGET_EXCEEDED",
            severity="warning",
            message=("%d value(s) reached the call-target ceiling (%d); "
                     "indirect calls through them may be unresolved and any "
                     "finding behind such a call absent"
                     % (at_ceiling, MAX_CALLABLES)),
            details={"values_at_ceiling": at_ceiling, "budget": MAX_CALLABLES},
        ))

    @property
    def analysis_complete(self) -> bool:
        """Complete within the declared input scope, not a proof of safety."""
        return self.converged and self.input_coverage_complete and not self.diagnostics

    @property
    def input_coverage_complete(self) -> bool:
        return not self.index.parse_errors

    def completeness(self) -> Dict[str, object]:
        reasons = [{"code": "INPUT_SKIPPED", "file": path, "message": message}
                   for path, message in sorted(self.index.parse_errors.items())]
        reasons.extend(d.to_dict() for d in self.diagnostics)
        if not self.converged and not any(d.code in {
                "FIXPOINT_NOT_CONVERGED", "WORKLIST_BUDGET_EXCEEDED"}
                for d in self.diagnostics):
            reasons.append({"code": "SOLVER_NOT_CONVERGED"})
        return {"solver_converged": self.converged,
                "input_coverage_complete": self.input_coverage_complete,
                "analysis_complete": self.analysis_complete,
                "incomplete_reasons": reasons}

    def diagnostics_as_dicts(self) -> List[Dict[str, object]]:
        return [d.to_dict() for d in self.diagnostics]

    # ----------------------------------------------------------- unit driver
    def _analyze_unit(self, info: FunctionInfo) -> None:
        if self.reporting and info.is_module and isinstance(info.node, ast.Module):
            self._scan_module_secrets(info)
            self._scan_module_framework_checks(info)
        frame = Frame(info=info, module=info.module, file=info.file)
        env = self._entry_env(info, frame)
        body = list(getattr(info.node, "body", []) or [])
        if not info.is_module:
            for dec in getattr(info.node, "decorator_list", []) or []:
                try:
                    self._eval(dec, env, frame)
                except RecursionError:
                    pass
        try:
            env = self._exec_body(body, env, frame)
        except RecursionError:
            self.diagnostics.append(Diagnostic(
                code="UNIT_RECURSION_LIMIT",
                severity="warning",
                message="analysis skipped the remainder of a unit after RecursionError",
                details={"unit": info.fqn, "file": info.file, "line": info.lineno},
            ))
            return
        if info.is_module:
            store = self.globals_out.setdefault(info.module, {})
            for name, val in env.items():
                store[name] = self._pruned_join(name, store.get(name, BOTTOM), val)
        prev = self.returns_out.get((info.fqn, NO_CTX))
        returns = frame.returns.with_types(self.types.return_types(info))
        self.returns_out[(info.fqn, NO_CTX)] = returns.join(prev)

    #: FastAPI/Click-style call markers used as parameter defaults. Their taint
    #: (if any) is modelled through endpoint sources / dependency injection, not
    #: as a literal default value, so they must not be evaluated here.
    _FRAMEWORK_DEFAULT_MARKERS = frozenset({
        "Depends", "Query", "Header", "Cookie", "Body", "Form", "File",
        "Path", "Security", "Option", "Argument",
    })

    @staticmethod
    def _param_defaults(info: FunctionInfo):
        """Yield ``(param_name, default_node_or_None)`` for a function's params.

        Positional defaults are right-aligned against the positional parameter
        list (Python binds trailing params to ``args.defaults``); keyword-only
        defaults align 1:1 with ``kwonlyargs`` where ``None`` means no default.
        """
        node = info.node
        args = getattr(node, "args", None)
        if args is None:
            return
        positional = list(getattr(args, "posonlyargs", ())) + list(args.args)
        aligned = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
        for arg, default in zip(positional, aligned):
            yield arg.arg, default
        for arg, default in zip(args.kwonlyargs, args.kw_defaults):
            yield arg.arg, default

    def _is_framework_default(self, default: ast.AST) -> bool:
        """True if *default* is a framework marker call (``Depends(...)`` etc.)."""
        if not isinstance(default, ast.Call):
            return False
        tail = dotted_name(default.func).rsplit(".", 1)[-1]
        return tail in self._FRAMEWORK_DEFAULT_MARKERS

    def _local_literal_parameters(self, info: FunctionInfo) -> Set[str]:
        """Prove literal bindings only for non-escaping nested helpers."""
        parent = self.index.functions.get(info.fqn.rpartition(".")[0])
        if (not parent or parent.module != info.module or info.is_method
                or info.node.decorator_list or info.node not in parent.node.body):
            return set()
        candidates = set(info.positional + info.kwonly)
        references = set()
        direct = set()
        for node in ast.walk(parent.node):
            if isinstance(node, ast.Name) and node.id == info.name:
                references.add(node)
            if isinstance(node, (ast.Global, ast.Nonlocal)) and info.name in node.names:
                return set()
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            if node.func.id in {"locals", "vars", "eval", "exec"}:
                return set()
            if node.func.id != info.name:
                continue
            if (any(isinstance(arg, ast.Starred) for arg in node.args)
                    or any(kw.arg is None for kw in node.keywords)):
                return set()
            direct.add(node.func)
            bound = dict(zip(info.positional, node.args))
            bound.update({kw.arg: kw.value for kw in node.keywords})
            candidates.intersection_update(
                name for name, value in bound.items() if isinstance(value, ast.Constant))
            if not candidates:
                return set()
        return candidates if direct and references == direct else set()

    def _entry_env(self, info: FunctionInfo, frame: Frame) -> Env:
        env: Env = {}
        if info.is_module:
            env.update(self.globals_out.get(info.module, {}))
            return env
        env.update(self.closure_out.get(info.fqn, {}))
        recorded = self.params_out.get((info.fqn, NO_CTX), {})
        for name in info.all_param_names:
            env[name] = recorded.get(name, BOTTOM).with_types(
                self.types.parameter_types(info, name))
        endpoint = self.types.endpoint_sources(info)
        # Default-argument taint: a parameter's default expression is a real
        # runtime value of that parameter whenever a caller omits the argument
        # (``def f(x=request.args['y']): ...`` then ``f()``). Evaluate each
        # default in the definition-scope env and join it into the parameter so
        # interprocedural taint does not vanish on the omitted-argument path.
        # Framework markers (``Depends``/``Query``/...) and params already
        # seeded as endpoint sources or dependency injections are skipped --
        # those carry no literal default value.
        for name, default in self._param_defaults(info):
            if default is None or name in endpoint:
                continue
            if name in info.dependency_params or name in info.dependency_calls:
                continue
            if self._is_framework_default(default):
                continue
            try:
                default_val = self._eval(default, env, frame)
            except RecursionError:
                continue
            env[name] = self._pruned_join(
                name, env.get(name, BOTTOM), default_val)
        for name, source_kind in endpoint.items():
            param_types = self.types.parameter_types(info, name)
            pydantic_cls = None
            for pt in param_types:
                cls = self.index.lookup_class(pt)
                if cls and cls.is_pydantic:
                    pydantic_cls = cls
                    break
            if pydantic_cls is not None:
                m_obj = obj_class(pydantic_cls.fqn)
                env[name] = env.get(name, BOTTOM).with_objs([m_obj]).with_types([pydantic_cls.fqn])
                for field_name in pydantic_cls.annotated_fields:
                    f_type_text = pydantic_cls.field_annotations.get(field_name, "")
                    f_types = self.types.annotation_types(f_type_text, pydantic_cls.module)
                    if f_types and all(t in SAFE_VALIDATED_TYPES for t in f_types):
                        self._heap_write({m_obj}, field_name, BOTTOM.with_types(f_types), strong=True)
                    else:
                        f_mark = TaintMark(
                            kind=f"fastapi.body:{name}.{field_name}",
                            file=info.file,
                            line=info.lineno,
                            snippet=f"{name}.{field_name}",
                        )
                        self._heap_write({m_obj}, field_name, tainted(f_mark).with_types(f_types), strong=True)
            else:
                mark = TaintMark(kind=source_kind, file=info.file, line=info.lineno,
                                 snippet=f"def {info.name}(...{name}...)")
                env[name] = self._pruned_join(name, env.get(name, BOTTOM), tainted(mark).with_types(param_types))

        for dep_param, dep_target in info.dependency_calls.items():
            canon_dep = self.index.canonicalize(dep_target, info.module)
            if canon_dep and (canon_dep, NO_CTX) in self.returns_in:
                env[dep_param] = self._pruned_join(dep_param, env.get(dep_param, BOTTOM), self.returns_in[(canon_dep, NO_CTX)])

        if self.assume_params_tainted:
            if info.fqn not in self._literal_bindings:
                self._literal_bindings[info.fqn] = self._local_literal_parameters(info)
            for name in info.positional + info.kwonly:
                if name in self._literal_bindings[info.fqn]:
                    continue
                mark = TaintMark(kind=f"param:{name}", file=info.file,
                                 line=info.lineno,
                                 snippet=f"def {info.name}(...{name}...)")
                env[name] = self._pruned_join(name, env.get(name, BOTTOM), tainted(mark))
        self_name = info.self_name
        if self_name and info.class_fqn:
            env[self_name] = env.get(self_name, BOTTOM).with_objs(
                [obj_class(info.class_fqn)]).with_types([info.class_fqn])
        return env

    # ------------------------------------------------------------ statements
    def _body_exits(self, body: Sequence[ast.stmt]) -> Set[str]:
        """Syntactic exit channels used for certain reachability pruning.

        This is not an exception feasibility solver: unknown handlers remain
        possible. No callable code is executed to decide reachability.
        """
        exits = {"normal"}
        for stmt in body:
            if "normal" not in exits:
                break
            exits = (exits - {"normal"}) | self._stmt_exits(stmt)
        return exits

    def _stmt_exits(self, stmt: ast.stmt) -> Set[str]:
        for cls, kind in ((ast.Return, "return"), (ast.Raise, "raise"),
                          (ast.Break, "break"), (ast.Continue, "continue")):
            if isinstance(stmt, cls):
                return {kind}
        if isinstance(stmt, ast.If):
            truth = self._static_truth(stmt.test)
            if truth is not None:
                return self._body_exits(stmt.body if truth else stmt.orelse)
            return self._body_exits(stmt.body) | self._body_exits(stmt.orelse)
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            exits = self._body_exits(stmt.body)
            # Unknown __exit__ may suppress an exception, never a return.
            return exits | ({"normal"} if "raise" in exits else set())
        if isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
            exits = self._body_exits(stmt.body)
            if "normal" in exits:
                exits = (exits - {"normal"}) | self._body_exits(stmt.orelse)
            for handler in stmt.handlers:
                exits |= self._body_exits(handler.body)
            if stmt.finalbody:
                final = self._body_exits(stmt.finalbody)
                exits = ((exits if "normal" in final else set()) |
                         (final - {"normal"}))
            return exits
        if isinstance(stmt, ast.While):
            truth = self._static_truth(stmt.test)
            if truth is False:
                return self._body_exits(stmt.orelse)
            body = self._body_exits(stmt.body)
            exits = body - {"normal", "break", "continue"}
            if "break" in body:
                exits.add("normal")
            if truth is not True:
                exits |= self._body_exits(stmt.orelse)
            return exits
        return {"normal"}

    def _body_terminates(self, body: Sequence[ast.stmt]) -> bool:
        return "normal" not in self._body_exits(body)

    def _snapshot_stores(self):
        """Isolate flow stores, while call bindings remain may-call summaries."""
        return (dict(self.heap_out),
                {k: dict(v) for k, v in self.globals_out.items()},
                {k: dict(v) for k, v in self.closure_out.items()},
                dict(self.persist_out))

    #: Expressions that can write into the shared stores while being evaluated.
    #: A call reaches a summary that may write the heap, a walrus binds a name,
    #: an await resumes a call. Nothing else in an expression mutates them.
    _STORE_WRITING_NODES = (ast.Call, ast.Await, ast.NamedExpr,
                            ast.Yield, ast.YieldFrom)

    def _may_write_stores(self, node: ast.AST) -> bool:
        """Whether evaluating this expression can change the shared stores.

        ``_snapshot_stores`` copies the whole heap, globals, closures and
        persist tables, and short-circuit handling asks for a snapshot per
        operand -- so a file full of ``if a and b:`` pays for a full store copy
        on every boolean operator, on every fixpoint round. Real code is mostly
        made of operands that cannot write anything, and for those the copy buys
        nothing: clusterfuzz went from 414s to a 3600s timeout on this alone.
        """
        return any(isinstance(n, self._STORE_WRITING_NODES)
                   for n in ast.walk(node))

    def _restore_stores(self, state):
        heap, globals_, closures, persist = state
        undo_stack = getattr(self, "_heap_undo_stack", None)
        if undo_stack and heap != self.heap_out:
            top = undo_stack[-1]
            for k in set(self.heap_out) | set(heap):
                cur_v = self.heap_out.get(k, _HEAP_ABSENT)
                if cur_v != heap.get(k, _HEAP_ABSENT):
                    top.setdefault(k, cur_v)
        self.heap_out = dict(heap)
        self.globals_out = {k: dict(v) for k, v in globals_.items()}
        self.closure_out = {k: dict(v) for k, v in closures.items()}
        self.persist_out = dict(persist)

    def _join_stores(self, states):
        # Missing cells denote absence of a tracked value, not a kill in the
        # other branch. Join must not consult alias-pruning heuristics.
        heap, globals_, closures, persist = {}, {}, {}, {}
        for h, g, c, p in states:
            for dest, source in ((heap, h), (persist, p)):
                for key, value in source.items():
                    prev = dest.get(key)
                    dest[key] = value if prev is None else prev.join(value)
            for dest, source in ((globals_, g), (closures, c)):
                for scope, values in source.items():
                    target = dest.setdefault(scope, {})
                    for key, value in values.items():
                        prev = target.get(key)
                        target[key] = value if prev is None else prev.join(value)
        self._restore_stores((heap, globals_, closures, persist))

    #: pathlib/os.path methods that normalize a path in *method* form (the path
    #: is the receiver): ``Path(x).resolve()``, ``x.absolute()``, ``x.expanduser()``.
    _METHOD_NORMALIZERS = frozenset({"resolve", "absolute", "expanduser"})

    def _path_guard_names(self, node: ast.expr) -> List[str]:
        """Underlying variable names a prefix/containment check confines.

        Descends through path-normalization wrappers so that
        ``os.path.realpath(x).startswith(base)`` and
        ``Path(x).resolve().is_relative_to(base)`` both clear ``x``. Function-form
        normalizers (``os.path.realpath(x)``) carry the path in their arguments;
        method-form normalizers (``x.resolve()``) carry it as the receiver.
        """
        out: List[str] = []

        def walk(n: ast.AST) -> None:
            if isinstance(n, ast.Name):
                out.append(n.id)
            elif isinstance(n, ast.Call):
                for a in n.args:
                    walk(a)  # realpath(x) / normpath(x) / Path(x)
                if isinstance(n.func, ast.Attribute) and \
                        n.func.attr in self._METHOD_NORMALIZERS:
                    walk(n.func.value)  # Path(x).resolve() / x.absolute()
            elif isinstance(n, ast.Attribute):
                walk(n.value)

        walk(node)
        return out

    def _one_path_name(self, node: ast.expr, params: Sequence[str]) -> Optional[str]:
        """The single parameter a normalized path expression is built from."""
        names = {n for n in self._path_guard_names(node) if n in params}
        return next(iter(names)) if len(names) == 1 else None

    def _containment_shape(self, expr: ast.expr,
                           params: Sequence[str]) -> Optional[Tuple[str, str]]:
        """(confined, root) parameter names proven by one boolean expression.

        Only the forms that actually establish containment, in the shapes real
        code uses::

            parent.resolve() in child.resolve().parents   # chainlit's helper
            child.resolve().is_relative_to(parent)
            child.resolve().startswith(parent)

        Normalization alone proves nothing (``normpath('../etc')`` still
        escapes) and is handled by ``_path_guard_names`` descending through it.
        """
        if isinstance(expr, ast.Compare) and len(expr.ops) == 1 \
                and isinstance(expr.ops[0], ast.In) \
                and isinstance(expr.comparators[0], ast.Attribute) \
                and expr.comparators[0].attr == "parents":
            root = self._one_path_name(expr.left, params)
            confined = self._one_path_name(expr.comparators[0].value, params)
            if root and confined and root != confined:
                return confined, root
            return None
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) \
                and expr.func.attr in ("is_relative_to", "startswith") \
                and len(expr.args) == 1:
            confined = self._one_path_name(expr.func.value, params)
            root = self._one_path_name(expr.args[0], params)
            if root and confined and root != confined:
                return confined, root
        return None

    def _containment_predicate(self, fqn: str) -> Optional[Tuple[int, int]]:
        """Positions ``(confined, root)`` a repo-defined predicate confines.

        Derived from the body, never from the name. chainlit rejected all five
        CWE-22 attempts against it with one three-line helper, and the engine
        reported the endpoints anyway because it could not see through the
        call; CWE-22 is 40% of what a repository scan emits, so this is the
        largest measured source of false positives. Trusting the *name*
        ``is_path_inside`` would trade those false positives for silent
        suppression, which is worse -- hence: every ``return`` that can yield
        True must be a containment check on the same pair of parameters. One
        ``return True`` anywhere disqualifies the function.
        """
        if fqn in self._containment_preds:
            return self._containment_preds[fqn]
        self._containment_preds[fqn] = None      # cycle guard
        info = self.index.lookup_function(fqn)
        if info is None or info.is_module or info.is_method:
            return None
        params = info.params
        if len(params) < 2:
            return None

        pair: Optional[Tuple[str, str]] = None
        for node in ast.walk(info.node):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                    and node is not info.node:
                return None                      # nested def: out of model
            if not isinstance(node, ast.Return) or node.value is None:
                continue
            if isinstance(node.value, ast.Constant) and not node.value.value:
                continue                         # falsy: cannot vouch for anything
            shape = self._containment_shape(node.value, params)
            if shape is None or (pair is not None and shape != pair):
                return None
            pair = shape
        if pair is None:
            return None
        result = (params.index(pair[0]), params.index(pair[1]))
        self._containment_preds[fqn] = result
        return result

    def _refine_by_containment_call(self, test: ast.Call, env: Env,
                                    frame: Frame,
                                    canon_names: Iterable[str]) -> Optional[Env]:
        """Apply a repo-defined containment predicate at its call site."""
        for name in canon_names:
            if not name:
                continue
            positions = self._containment_predicate(name)
            if positions is None:
                continue
            confined_pos, root_pos = positions
            info = self.index.lookup_function(name)
            args: Dict[int, ast.expr] = {i: a for i, a in enumerate(test.args)
                                         if not isinstance(a, ast.Starred)}
            for kw in test.keywords:
                if kw.arg and kw.arg in info.params:
                    args[info.params.index(kw.arg)] = kw.value
            if confined_pos not in args or root_pos not in args:
                continue
            # Confinement under a root the attacker also controls is not
            # confinement, so the root has to be trusted for the proof to hold.
            if self._eval(args[root_pos], env, frame).is_tainted:
                continue
            for nm in self._path_guard_names(args[confined_pos]):
                if nm in env:
                    env[nm] = env[nm].with_constraints(
                        ["PATH_IN_ALLOWLIST", "PATH_TRAVERSAL_SANITIZED"]
                    ).sanitize(["CWE-22", "CWE-23"])
            return env
        return None

    def _refine_condition(self, test: Optional[ast.expr], is_true: bool,
                          env: Env, frame: Frame) -> Env:
        """Branch-sensitive constraint refinement for validation predicates."""
        if test is None:
            return env

        if isinstance(test, ast.Call):
            written_test = dotted_name(test.func)
            if written_test == "isinstance" and len(test.args) >= 2 and is_true:
                subject = test.args[0]
                type_node = test.args[1]
                if isinstance(subject, ast.Name) and subject.id in env:
                    proven = self._annotation_type_names(type_node, frame.module)
                    current = env[subject.id]
                    if proven:
                        env[subject.id] = current.with_types(proven)
                return env
            # Path-traversal sandbox guard: ``<norm(x)>.startswith(base)`` or
            # ``<x>.is_relative_to(base)`` proves, in the true branch, that the
            # path is confined under *base*. Normalization on its own is not a
            # guard (``normpath('../etc')`` still escapes), but a normalization
            # *plus* this prefix/containment check is -- so clear CWE-22/23 for
            # the checked path and the raw names it derives from.
            if (is_true and isinstance(test.func, ast.Attribute)
                    and test.func.attr in ("startswith", "is_relative_to")):
                for nm in self._path_guard_names(test.func.value):
                    if nm in env:
                        env[nm] = env[nm].with_constraints(
                            ["PATH_IN_ALLOWLIST", "PATH_TRAVERSAL_SANITIZED"]
                        ).sanitize(["CWE-22", "CWE-23"])
                return env
            canon_names, _ = self._resolve_callee(test.func, env, frame, None)
            guard_model = None
            for name in canon_names:
                g = self.policy.predicate_guard_model(
                    name, repo_defined=self._repo_defined(name))
                if g:
                    guard_model = g
                    break
            if not guard_model:
                written = dotted_name(test.func)
                if written:
                    g = self.policy.predicate_guard_model(
                        written, repo_defined=self._repo_defined(written))
                    if g:
                        guard_model = g

            if not guard_model and is_true:
                # No declared model: a repo-defined predicate can still prove
                # containment by what its body does. Declared models win, so
                # this runs only after the lookups above have come up empty.
                names = list(canon_names)
                written = dotted_name(test.func)
                if written:
                    names.append(self.index.canonicalize(written, frame.module))
                    names.append(written)
                refined = self._refine_by_containment_call(test, env, frame, names)
                if refined is not None:
                    return refined

            if guard_model and is_true:
                allowed_hosts_node = None
                if guard_model.allowlist_arg_pos is not None and len(test.args) > guard_model.allowlist_arg_pos:
                    allowed_hosts_node = test.args[guard_model.allowlist_arg_pos]
                elif guard_model.allowlist_kwarg:
                    for kw in test.keywords:
                        if kw.arg == guard_model.allowlist_kwarg:
                            allowed_hosts_node = kw.value
                            break
                is_safe_ssrf_allowlist = guard_model.allows_ssrf_when_concrete
                if allowed_hosts_node is not None:
                    hosts_val = self._eval(allowed_hosts_node, env, frame)
                    if hosts_val.is_tainted:
                        return env
                    if isinstance(allowed_hosts_node, (ast.Set, ast.List, ast.Tuple)):
                        if any(isinstance(e, ast.Constant) and ("*" in str(e.value)) for e in allowed_hosts_node.elts):
                            is_safe_ssrf_allowlist = False

                target_arg = None
                if len(test.args) > guard_model.target_arg_pos:
                    target_arg = test.args[guard_model.target_arg_pos]
                elif guard_model.target_kwarg:
                    for kw in test.keywords:
                        if kw.arg == guard_model.target_kwarg:
                            target_arg = kw.value
                            break
                if isinstance(target_arg, ast.Name) and target_arg.id in env:
                    val = env[target_arg.id]
                    refined_urls = set(val.urls) | {UrlShape(host=HOST_VALIDATED)}
                    constraints = [guard_model.constraint, "REDIRECT_TARGET_HOST_ALLOWED", "URL_HOST_VALIDATED"]
                    if is_safe_ssrf_allowlist:
                        constraints.append("SSRF_DESTINATION_ALLOWLISTED")
                    env[target_arg.id] = val.with_constraints(constraints).with_urls(refined_urls)
            return env

        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self._refine_condition(test.operand, not is_true, env, frame)

        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
            if is_true:
                for sub in test.values:
                    env = self._refine_condition(sub, True, env, frame)
            return env

        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
            if not is_true:
                for sub in test.values:
                    env = self._refine_condition(sub, False, env, frame)
            return env

        if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
            left = test.left
            op = test.ops[0]
            comp = test.comparators[0]
            if isinstance(op, (ast.In, ast.NotIn)) and isinstance(comp, (ast.Set, ast.List, ast.Tuple)):
                values = [str(e.value) for e in comp.elts if isinstance(e, ast.Constant)]
                if values and isinstance(left, ast.Name) and left.id in env and is_true == isinstance(op, ast.In):
                    kind = VALUE_IN_CONST_ALLOWLIST
                    env[left.id] = env[left.id].with_allowlist(kind, values)
                    return env
            is_commonpath_match = (isinstance(op, (ast.Eq, ast.Is)) and is_true) or (isinstance(op, (ast.NotEq, ast.IsNot)) and not is_true)
            if is_commonpath_match:
                call_node = left if isinstance(left, ast.Call) else (comp if isinstance(comp, ast.Call) else None)
                other_node = comp if call_node is left else left
                if call_node is not None:
                    written_call = dotted_name(call_node.func)
                    if written_call in ("os.path.commonpath", "posixpath.commonpath", "commonpath",
                                        "os.path.relpath", "posixpath.relpath"):
                        if call_node.args:
                            arg0 = call_node.args[0]
                            paths_to_sanitize = []

                            def _extract_names(n: ast.AST) -> List[str]:
                                names = []
                                if isinstance(n, ast.Name):
                                    names.append(n.id)
                                elif isinstance(n, ast.Call):
                                    for a in n.args:
                                        names.extend(_extract_names(a))
                                return names

                            if isinstance(arg0, (ast.List, ast.Tuple, ast.Set)):
                                for elt in arg0.elts:
                                    for n_id in _extract_names(elt):
                                        if n_id in env:
                                            paths_to_sanitize.append(n_id)
                            elif isinstance(arg0, ast.Name) and arg0.id in env:
                                paths_to_sanitize.append(arg0.id)
                                arg0_val = env[arg0.id]
                                heap_facts = set(arg0_val.facts)
                                if arg0_val.objs:
                                    for key in self._heap_keys(arg0_val.objs):
                                        heap_facts |= set(self._heap_read(arg0_val.objs, key).facts)
                                for var_name, var_val in env.items():
                                    if var_val.facts and (var_val.facts <= heap_facts or (var_val.facts & heap_facts)):
                                        paths_to_sanitize.append(var_name)
                                    elif var_val.objs and arg0_val.objs and (var_val.objs & arg0_val.objs):
                                        paths_to_sanitize.append(var_name)
                            if isinstance(other_node, ast.Name) and other_node.id in env:
                                paths_to_sanitize.append(other_node.id)
                            for var_name in set(paths_to_sanitize):
                                env[var_name] = env[var_name].with_constraints(
                                    ["PATH_IN_ALLOWLIST", "PATH_TRAVERSAL_SANITIZED"]
                                ).sanitize(["CWE-22", "CWE-23"])
                        return env
            if isinstance(comp, ast.Constant) and isinstance(comp.value, bool):
                expected_bool = comp.value
                is_eq = isinstance(op, (ast.Eq, ast.Is))
                is_neq = isinstance(op, (ast.NotEq, ast.IsNot))
                if (is_eq and expected_bool) or (is_neq and not expected_bool):
                    return self._refine_condition(left, is_true, env, frame)
                if (is_eq and not expected_bool) or (is_neq and expected_bool):
                    return self._refine_condition(left, not is_true, env, frame)
            elif isinstance(left, ast.Constant) and isinstance(left.value, bool):
                expected_bool = left.value
                is_eq = isinstance(op, (ast.Eq, ast.Is))
                is_neq = isinstance(op, (ast.NotEq, ast.IsNot))
                if (is_eq and expected_bool) or (is_neq and not expected_bool):
                    return self._refine_condition(comp, is_true, env, frame)
                if (is_eq and not expected_bool) or (is_neq and expected_bool):
                    return self._refine_condition(comp, not is_true, env, frame)

        return env

    def _exec_body(self, body: Sequence[ast.stmt], env: Env, frame: Frame) -> Env:
        for stmt in body:
            env = self._exec_stmt(stmt, env, frame)
            if "normal" not in self._stmt_exits(stmt):
                break
        return env

    def _exec_stmt(self, stmt: ast.stmt, env: Env, frame: Frame) -> Env:
        if isinstance(stmt, ast.Assign):
            value = self._eval(stmt.value, env, frame)
            for target in stmt.targets:
                env = self._assign(target, value, env, frame, stmt.value)
            return env
        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is not None:
                value = self._eval(stmt.value, env, frame)
                annot_text = _annotation_text(stmt.annotation) if stmt.annotation else ""
                annot_types = self.types.annotation_types(annot_text, frame.module)
                if annot_types:
                    value = value.with_types(annot_types)
                env = self._assign(stmt.target, value, env, frame, stmt.value)
            return env
        if isinstance(stmt, ast.AugAssign):
            # join, never kill: x += tainted keeps prior taint too
            current = self._eval(stmt.target, env, frame)
            value = self._eval(stmt.value, env, frame)
            return self._assign(stmt.target, current.join(value), env, frame)
        if isinstance(stmt, ast.Expr):
            self._eval(stmt.value, env, frame)
            return env
        if isinstance(stmt, ast.Return):
            if stmt.value is not None:
                frame.returns = frame.returns.join(self._eval(stmt.value, env, frame))
            return env
        if isinstance(stmt, (ast.Global, ast.Nonlocal)):
            frame.declared_globals.update(stmt.names)
            store = self.globals_out.get(frame.module, {})
            for name in stmt.names:
                if name in store:
                    env[name] = store[name].join(env.get(name))
            return env
        if isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    env.pop(target.id, None)
            return env
        if isinstance(stmt, ast.If):
            self._eval(stmt.test, env, frame)
            # Trivial reachability pruning: `if False:` / `if 0:` bodies are dead
            # code and must not produce findings (negative controls V2-14/H21-07).
            truth = self._static_truth(stmt.test)
            if truth is True:
                env_t = self._refine_condition(stmt.test, True, copy_env(env), frame)
                return self._exec_body(stmt.body, env_t, frame)
            if truth is False:
                env_f = self._refine_condition(stmt.test, False, copy_env(env), frame)
                return self._exec_body(stmt.orelse, env_f, frame)

            undo_t: Dict[Tuple[str, str], Any] = {}
            self._heap_undo_stack.append(undo_t)
            try:
                env_t = self._refine_condition(stmt.test, True, copy_env(env), frame)
                branch_t = self._exec_body(stmt.body, env_t, frame)
            finally:
                self._heap_undo_stack.pop()
            written_t = {k: self.heap_out.get(k, _HEAP_ABSENT) for k in undo_t}
            for k, old_v in undo_t.items():
                if old_v is _HEAP_ABSENT:
                    self.heap_out.pop(k, None)
                else:
                    self.heap_out[k] = old_v

            undo_f: Dict[Tuple[str, str], Any] = {}
            self._heap_undo_stack.append(undo_f)
            try:
                env_f = self._refine_condition(stmt.test, False, copy_env(env), frame)
                branch_f = self._exec_body(stmt.orelse, env_f, frame)
            finally:
                self._heap_undo_stack.pop()

            t_term = self._body_terminates(stmt.body)
            f_term = self._body_terminates(stmt.orelse)
            dirty = set(undo_t) | set(undo_f)
            parent_undo = self._heap_undo_stack[-1] if self._heap_undo_stack else None
            for k in dirty:
                pre_v = undo_t[k] if k in undo_t else undo_f[k]
                if parent_undo is not None:
                    parent_undo.setdefault(k, pre_v)
                v_t = written_t[k] if k in written_t else pre_v
                v_f = self.heap_out.get(k, _HEAP_ABSENT)
                if t_term and not f_term:
                    out_v = v_f
                    if k[0].startswith(("cls:", "mod:")) and v_t is not _HEAP_ABSENT:
                        out_v = v_t.join(out_v) if out_v is not _HEAP_ABSENT else v_t
                elif f_term and not t_term:
                    out_v = v_t
                    if k[0].startswith(("cls:", "mod:")) and v_f is not _HEAP_ABSENT:
                        out_v = v_f.join(out_v) if out_v is not _HEAP_ABSENT else v_f
                else:
                    if v_t is not _HEAP_ABSENT and v_f is not _HEAP_ABSENT:
                        out_v = v_t.join(v_f)
                    elif v_t is not _HEAP_ABSENT:
                        out_v = v_t
                    else:
                        out_v = v_f
                if out_v is _HEAP_ABSENT:
                    self.heap_out.pop(k, None)
                else:
                    self.heap_out[k] = out_v

            if t_term and not f_term:
                return branch_f
            if f_term and not t_term:
                return branch_t
            return self._merge_env(branch_t, branch_f)
        if isinstance(stmt, (ast.While,)):
            self._eval(stmt.test, env, frame)
            if self._static_truth(stmt.test) is False:
                return self._exec_body(stmt.orelse, env, frame) if stmt.orelse else env
            for _ in range(self.max_loop_iterations):
                nxt = self._merge_env(env, self._exec_body(stmt.body, copy_env(env), frame))
                if nxt == env:
                    break
                env = nxt
            return self._exec_body(stmt.orelse, env, frame) if stmt.orelse else env
        if isinstance(stmt, (ast.For, ast.AsyncFor)):
            iterable = self._eval(stmt.iter, env, frame)
            element = self._element_of(iterable)
            for _ in range(self.max_loop_iterations):
                loop_env = copy_env(env)
                loop_env = self._assign(stmt.target, element, loop_env, frame)
                nxt = self._merge_env(env, self._exec_body(stmt.body, loop_env, frame))
                if nxt == env:
                    break
                env = nxt
            env = self._assign(stmt.target, element, env, frame)
            return self._exec_body(stmt.orelse, env, frame) if stmt.orelse else env
        if isinstance(stmt, (ast.With, ast.AsyncWith)):
            for item in stmt.items:
                value = self._eval(item.context_expr, env, frame)
                if item.optional_vars is not None:
                    # T5.0 never bound optional_vars: with make(t) as v -> v clean
                    env = self._assign(item.optional_vars, value, env, frame)
            return self._exec_body(stmt.body, env, frame)
        if isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
            return self._exec_try(stmt, env, frame)
        if isinstance(stmt, ast.Raise):
            for node in (stmt.exc, stmt.cause):
                if node is not None:
                    self._eval(node, env, frame)
            return env
        if isinstance(stmt, ast.Assert):
            self._eval(stmt.test, env, frame)
            if self.assertions_trusted:
                return self._refine_condition(stmt.test, True, env, frame)
            return env
        if isinstance(stmt, ast.Match):
            return self._exec_match(stmt, env, frame)
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fqn = self._fn_by_loc.get((frame.file, stmt.lineno))
            if fqn:
                store = self.closure_out.setdefault(fqn, {})
                for name, val in env.items():
                    if val.is_tainted or val.objs or val.callables:
                        store[name] = self._pruned_join(name, store.get(name, BOTTOM), val)
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and fqn:
                env[stmt.name] = env.get(stmt.name, BOTTOM).with_callables([fqn])
            return env
        if isinstance(stmt, ast.ClassDef):
            cls_fqn = self._cls_by_loc.get((frame.file, stmt.lineno))
            class_env = self._exec_body(
                [s for s in stmt.body
                 if not isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))],
                copy_env(env), frame)
            if cls_fqn:
                for name, val in class_env.items():
                    if val.is_tainted and name not in env:
                        self._heap_write([obj_class(cls_fqn)], name, val)
            return env
        return env

    def _exec_try(self, stmt, env: Env, frame: Frame) -> Env:
        pre = copy_env(env)
        frame.try_stack.append(BOTTOM)
        body_env = self._exec_body(stmt.body, copy_env(env), frame)
        exception_value = frame.try_stack.pop()
        if frame.try_stack:
            frame.try_stack[-1] = frame.try_stack[-1].join(exception_value)
        # An exception may fire at any point inside the body, so handlers must
        # start from the join of the pre-state and the post-state. T5.0 forked
        # handlers from the pre-state only, losing writes made before the throw.
        merged = self._merge_env(pre, body_env)
        result = body_env
        for handler in stmt.handlers:
            handler_env = copy_env(merged)
            if handler.name:
                # except ValueError as exc: exc carries data from the try body
                handler_env[handler.name] = exception_value.taint_only()
            result = self._merge_env(result, self._exec_body(handler.body, handler_env, frame))
        if stmt.orelse and "normal" in self._body_exits(stmt.body):
            result = self._merge_env(result, self._exec_body(stmt.orelse, copy_env(body_env), frame))
        if stmt.finalbody:
            result = self._exec_body(stmt.finalbody, result, frame)
        return result

    def _exec_match(self, stmt: ast.Match, env: Env, frame: Frame) -> Env:
        subject = self._eval(stmt.subject, env, frame)
        out: Optional[Env] = None
        for case in stmt.cases:
            case_env = copy_env(env)
            self._bind_pattern(case.pattern, subject, case_env, frame)
            if case.guard is not None:
                self._eval(case.guard, case_env, frame)
                case_env = self._refine_condition(case.guard, True, case_env, frame)
            case_env = self._exec_body(case.body, case_env, frame)
            out = case_env if out is None else self._merge_env(out, case_env)
        return out if out is not None else env

    def _bind_pattern(self, pattern, value: Value, env: Env, frame: Frame) -> None:
        if pattern is None:
            return
        if isinstance(pattern, ast.MatchAs):
            if pattern.name:
                env[pattern.name] = self._pruned_join(pattern.name, env.get(pattern.name, BOTTOM), value)
            self._bind_pattern(pattern.pattern, value, env, frame)
        elif isinstance(pattern, ast.MatchStar):
            if pattern.name:
                env[pattern.name] = self._pruned_join(pattern.name, env.get(pattern.name, BOTTOM), value)
        elif isinstance(pattern, ast.MatchSequence):
            element = self._element_of(value)
            for sub in pattern.patterns:
                self._bind_pattern(sub, element, env, frame)
        elif isinstance(pattern, ast.MatchMapping):
            element = self._element_of(value)
            for sub in pattern.patterns:
                self._bind_pattern(sub, element, env, frame)
            if pattern.rest:
                env[pattern.rest] = self._pruned_join(pattern.rest, env.get(pattern.rest, BOTTOM), value)
        elif isinstance(pattern, ast.MatchClass):
            # ``case Cls(a, b)`` destructures *attributes* of the subject.
            # Aliasing the subject itself loses field-level taint, so read
            # each position through __match_args__ and each keyword through
            # its declared attribute name.
            names = self._match_arg_names(pattern, frame)
            for index, sub in enumerate(pattern.patterns):
                field_name = names[index] if index < len(names) else UNKNOWN_FIELD
                self._bind_pattern(sub, self._field_of(value, field_name),
                                   env, frame)
            for attr, sub in zip(pattern.kwd_attrs, pattern.kwd_patterns):
                self._bind_pattern(sub, self._field_of(value, attr), env, frame)
        elif isinstance(pattern, ast.MatchOr):
            for sub in pattern.patterns:
                self._bind_pattern(sub, value, env, frame)

    # ------------------------------------------------------- alias gates (TBAA)
    def _scan_alias_gates(self) -> None:
        """Per-run scan of the alias-safety gates that are static properties
        of the indexed code: dynamic attribute access per module and
        class-attribute assignments (monkey patching) per class."""
        dynamic: Set[str] = set()
        patched: Set[str] = set()
        for mod in self.index.modules.values():
            m = mod.name
            for node in ast.walk(mod.tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                        and node.func.id in ("getattr", "setattr", "delattr",
                                             "vars", "globals"):
                    dynamic.add(m)
                    continue
                if isinstance(node, ast.Assign):
                    targets = node.targets
                elif isinstance(node, ast.AnnAssign):
                    targets = [node.target]
                else:
                    continue
                for target in targets:
                    if isinstance(target, ast.Attribute):
                        base = target.value
                        dotted = self._dotted_name_of(base)
                        if dotted is not None:
                            fqn = self.index.canonicalize(dotted, m)
                            if fqn in self.index.classes:
                                patched.add(fqn)
                            continue
                        if isinstance(base, ast.Attribute) \
                                and base.attr in ("__dict__", "__class__"):
                            dynamic.add(m)
                    elif isinstance(target, ast.Subscript) \
                            and isinstance(target.value, ast.Attribute) \
                            and target.value.attr in ("__dict__", "__class__"):
                        dynamic.add(m)
        self._dynamic_modules = dynamic
        self._patched_classes = patched
        self._type_hierarchy = TypeHierarchy.from_base_chains(
            {fqn: self.index.base_chain(fqn) for fqn in self.index.classes})

    @staticmethod
    def _dotted_name_of(node: ast.expr) -> Optional[str]:
        parts: List[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        parts.append(node.id)
        return ".".join(reversed(parts))

    @staticmethod
    def _objs_classes(objs: FrozenSet[str]) -> Set[str]:
        return {o[4:] for o in objs if o.startswith("cls:")}

    def _class_is_patched(self, class_fqn: str) -> bool:
        """A class is patched if it (or any of its bases, whose attributes it
        inherits) was assigned an attribute outside its own hierarchy."""
        for cls in self.index.base_chain(class_fqn):
            if cls in self._patched_classes:
                return True
        return False

    def _origin_confidence(self, objs: FrozenSet[str]) -> OriginConfidence:
        """PROVEN only when every object is a direct allocation of a class
        known to the index; anything else (named params, unresolved calls)
        stays ASSUMED."""
        if objs and all(o.startswith("cls:") for o in objs):
            if all(o[4:] in self.index.classes for o in objs):
                return OriginConfidence.PROVEN
        return OriginConfidence.ASSUMED

    def _build_alias_context(self, left_val: Value, right_val: Value) -> AliasContext:
        left_classes = self._objs_classes(left_val.objs)
        right_classes = self._objs_classes(right_val.objs)
        left_modules = {c.rsplit(".", 1)[0] for c in left_classes}
        right_modules = {c.rsplit(".", 1)[0] for c in right_classes}
        return AliasContext(
            left_alloc_sites=left_val.objs,
            right_alloc_sites=right_val.objs,
            left_types=left_val.types,
            right_types=right_val.types,
            left_escaped=any(c in self._escaped_classes for c in left_classes),
            right_escaped=any(c in self._escaped_classes for c in right_classes),
            left_dynamic_access=any(m in self._dynamic_modules for m in left_modules),
            right_dynamic_access=any(m in self._dynamic_modules for m in right_modules),
            left_monkey_patched=any(self._class_is_patched(c) for c in left_classes),
            right_monkey_patched=any(self._class_is_patched(c) for c in right_classes),
            left_origin_confidence=self._origin_confidence(left_val.objs),
            right_origin_confidence=self._origin_confidence(right_val.objs),
            closed_world=getattr(self, "closed_world", False),
            analysis_epoch=getattr(self, "analysis_epoch", ""),
            hierarchy=getattr(self, "_type_hierarchy", None),
        )

    # ----------------------------------------------------------- assignment
    def _pruned_join(self, name: str, left_val: Value, right_val: Value, context: Optional[AliasContext] = None) -> Value:
        if left_val is None:
            left_val = BOTTOM
        if right_val is None:
            right_val = BOTTOM
        if not context:
            context = self._build_alias_context(left_val, right_val)

        if not left_val.objs or not right_val.objs:
            return left_val.join(right_val)
        
        allowed_from_right = frozenset(
            r_obj for r_obj in right_val.objs
            if not all(self.alias_pruner.can_prune_alias(l_obj, r_obj, context) for l_obj in left_val.objs)
        )
        
        allowed_from_left = frozenset(
            l_obj for l_obj in left_val.objs
            if not all(self.alias_pruner.can_prune_alias(l_obj, r_obj, context) for r_obj in right_val.objs)
        )
        
        l_filtered = replace(left_val, objs=allowed_from_left) if allowed_from_left != left_val.objs else left_val
        r_filtered = replace(right_val, objs=allowed_from_right) if allowed_from_right != right_val.objs else right_val
        
        # FIX for full pruning: if objects were completely wiped out, wipe facts too.
        if left_val.objs and not allowed_from_left:
            l_filtered = replace(l_filtered, facts=frozenset())
        if right_val.objs and not allowed_from_right:
            r_filtered = replace(r_filtered, facts=frozenset())
            
        return l_filtered.join(r_filtered)

    def _merge_env(self, env_a: Env, env_b: Env) -> Env:
        result = {}
        all_keys = set(env_a.keys()) | set(env_b.keys())
        for name in all_keys:
            if name in env_a and name in env_b:
                result[name] = self._pruned_join(name, env_a[name], env_b[name])
            else:
                result[name] = env_a[name] if name in env_a else env_b[name]
        return result

    @staticmethod
    def _merge_heap(heap_a: Dict[Tuple[str, str], Value],
                    heap_b: Dict[Tuple[str, str], Value]) -> Dict[Tuple[str, str], Value]:
        """Join two branch heaps key-by-key without allowing one branch to overwrite the other."""
        merged: Dict[Tuple[str, str], Value] = {}
        for key in set(heap_a.keys()) | set(heap_b.keys()):
            if key in heap_a and key in heap_b:
                merged[key] = heap_a[key].join(heap_b[key])
            else:
                merged[key] = heap_a[key] if key in heap_a else heap_b[key]
        return merged

    @staticmethod
    def _preserve_interproc_heap(live_heap: Dict[Tuple[str, str], Value],
                                 term_heap: Dict[Tuple[str, str], Value]) -> Dict[Tuple[str, str], Value]:
        """Restore live branch heap while retaining class/module-level writes from a terminating branch."""
        out = dict(live_heap)
        for key, val in term_heap.items():
            if key[0].startswith(("cls:", "mod:")):
                out[key] = val.join(out[key]) if key in out else val
        return out
    def _assign(self, target: ast.expr, value: Value, env: Env, frame: Frame,
                value_node: Optional[ast.expr] = None) -> Env:
        if isinstance(target, ast.Name):
            env[target.id] = value
            if target.id in frame.declared_globals or frame.info.is_module:
                store = self.globals_out.setdefault(frame.module, {})
                store[target.id] = self._pruned_join(target.id, store.get(target.id, BOTTOM), value)
            return env
        if isinstance(target, ast.Starred):
            return self._assign(target.value, value, env, frame)
        if isinstance(target, (ast.Tuple, ast.List)):
            # Positional unpacking: when the right-hand side is a literal
            # sequence of matching arity, each name gets ITS OWN element.
            # Collapsing the sequence into one joined value made
            # ``x, y = ("safe", tainted)`` mark ``x`` tainted too, reporting a
            # false positive on ``os.system(x)``.
            paired = self._paired_elements(target, value_node)
            if paired is not None:
                # Python evaluates the ENTIRE right-hand side before binding any
                # target, so ``x, y = y, x`` swaps. Evaluating each element just
                # before its own assignment would read already-overwritten names
                # and lose the taint in a swap.
                element_values = [self._eval(node, env, frame)
                                  for _, node in paired]
                for (element_target, element_node), element_value in zip(
                        paired, element_values):
                    env = self._assign(element_target, element_value, env, frame,
                                       element_node)
                return env
            element = self._element_of(value).join(value.taint_only())
            for element_target in target.elts:
                env = self._assign(element_target, element, env, frame)
            return env
        if isinstance(target, ast.Attribute):
            base = self._eval(target.value, env, frame)
            objs, env = self._objs_for_store(target.value, base, env, frame)
            self._heap_write(objs, target.attr, value)
            return env
        if isinstance(target, ast.Subscript):
            base = self._eval(target.value, env, frame)
            objs, env = self._objs_for_store(target.value, base, env, frame)
            key = self._const_key(target.slice)
            field_name = key if key is not None else UNKNOWN_FIELD
            self._heap_write(objs, field_name, value, strong=(len(objs) == 1))
            # Second-order: request.session['k'] = user persists across requests.
            session_store = self._session_store_key(target)
            if session_store is not None:
                self._persist_write(session_store, UNKNOWN_FIELD, value)
            if field_name == UNKNOWN_FIELD:
                env = self._taint_base_name(target.value, value.taint_only(), env, frame)
            return env
        return env

    @staticmethod
    def _paired_elements(target: ast.expr, value_node: Optional[ast.expr]
                         ) -> Optional[List[Tuple[ast.expr, ast.expr]]]:
        """Pair unpacking targets with literal RHS elements, or None.

        Positional pairing is only sound when both sides are literal sequences of
        equal length with no starred target and no unpackable ``*`` element: any
        of those makes the mapping from names to values non-syntactic, and the
        conservative joined element must be used instead.
        """
        if value_node is None or not isinstance(target, (ast.Tuple, ast.List)):
            return None
        if not isinstance(value_node, (ast.Tuple, ast.List)):
            return None
        targets = list(target.elts)
        values = list(value_node.elts)
        if len(targets) != len(values):
            return None
        if any(isinstance(t, ast.Starred) for t in targets):
            return None
        if any(isinstance(v, ast.Starred) for v in values):
            return None
        return list(zip(targets, values))

    def _objs_for_store(self, base_node: ast.expr, base: Value, env: Env,
                        frame: Frame) -> Tuple[Set[str], Env]:
        if base.objs:
            return set(base.objs), env

        if len(frame.heap_objects) >= MAX_HEAP_OBJECTS_PER_FUNCTION:
            if not frame.budget_exceeded:
                frame.budget_exceeded = True
                self.diagnostics.append(Diagnostic(
                    code="HEAP_OBJECT_BUDGET_EXCEEDED",
                    severity="warning",
                    message=f"Heap object budget exceeded ({MAX_HEAP_OBJECTS_PER_FUNCTION}) in {frame.info.fqn}; safely widened to TOP",
                    details={"unit": frame.info.fqn, "file": frame.file, "line": frame.info.lineno,
                             "budget": MAX_HEAP_OBJECTS_PER_FUNCTION},
                ))
            top_obj = obj_named(frame.info.fqn, "TOP")
            return {top_obj}, env

        path = dotted_name(base_node) or "anon"
        curr = base_node
        depth = 0
        while isinstance(curr, ast.Subscript):
            depth += 1
            curr = curr.value

        obj = obj_named(frame.info.fqn, f"{path}[{depth}]" if depth > 0 else path)
        frame.heap_objects.add(obj)

        if isinstance(base_node, ast.Name):
            env[base_node.id] = env.get(base_node.id, BOTTOM).with_objs([obj])
        elif isinstance(base_node, ast.Subscript):
            parent_base = self._eval(base_node.value, env, frame)
            parent_objs, env = self._objs_for_store(base_node.value, parent_base, env, frame)
            parent_key = self._const_key(base_node.slice)
            parent_field = parent_key if parent_key is not None else UNKNOWN_FIELD
            self._heap_write(parent_objs, parent_field, BOTTOM.with_objs([obj]))

        return {obj}, env

    def _taint_base_name(self, node: ast.expr, value: Value, env: Env,
                         frame: Frame) -> Env:
        if not value.is_tainted:
            return env
        curr = node
        while isinstance(curr, (ast.Subscript, ast.Attribute)):
            curr = curr.value
        if isinstance(curr, ast.Name):
            env[curr.id] = self._pruned_join(curr.id, env.get(curr.id, BOTTOM), value)
        return env

    def _dict_shape(self, expr: ast.expr, frame: Frame, before: ast.AST):
        """Local must-presence proof: (known keys, closed key set) or None.

        Heap cells are MAY facts, not proof that a key exists on this path.
        Unknown calls/control flow invalidate this deliberately small proof.
        Aliases share the same mutable key-set state. No code is executed.
        """
        bindings = {}

        def literal(n):
            if isinstance(n, ast.Name):
                return bindings.get(n.id)
            if not isinstance(n, ast.Dict):
                return None
            keys, closed = set(), True
            for k, v in zip(n.keys, n.values):
                if k is None:
                    part = literal(v)
                    if part is None:
                        closed = False
                    else:
                        keys.update(part[0]); closed = closed and part[1]
                elif isinstance(k, ast.Constant) and isinstance(k.value, str) and k.value != UNKNOWN_FIELD:
                    keys.add(k.value)
                else:
                    closed = False
            return [keys, closed]

        for stmt in getattr(frame.info.node, "body", []):
            if any(n is before for n in ast.walk(stmt)):
                if not isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Return, ast.Expr)):
                    return None
                # Sibling calls may already have mutated the mapping while
                # evaluating arguments of the current expression.
                for n in ast.walk(stmt):
                    if isinstance(n, (ast.Call, ast.NamedExpr, ast.Await)) and n is not before:
                        if not any(x is before for x in ast.walk(n)):
                            return None
                return literal(expr)
            target = value = None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target, value = stmt.targets[0], stmt.value
            elif isinstance(stmt, ast.AnnAssign):
                target, value = stmt.target, stmt.value
            if isinstance(target, ast.Name) and value is not None:
                if any(isinstance(n, (ast.Call, ast.NamedExpr, ast.Await)) for n in ast.walk(value)):
                    bindings.clear()
                state = literal(value)
                bindings.pop(target.id, None)
                if state is not None:
                    bindings[target.id] = state
                continue
            if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
                state = bindings.get(target.value.id)
                if state is not None and not any(isinstance(n, (ast.Call, ast.NamedExpr, ast.Await)) for n in ast.walk(stmt)):
                    key = self._const_key(target.slice)
                    if key is None or key == UNKNOWN_FIELD:
                        state[1] = False
                    else:
                        state[0].add(key)
                    continue
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                c = stmt.value
                if isinstance(c.func, ast.Attribute) and isinstance(c.func.value, ast.Name):
                    state = bindings.get(c.func.value.id)
                    if state is not None and not any(isinstance(n, (ast.Call, ast.NamedExpr, ast.Await)) and n is not c for n in ast.walk(c)):
                        if c.func.attr == "update" and len(c.args) <= 1:
                            if c.args:
                                part = literal(c.args[0])
                                if part is None:
                                    state[1] = False
                                else:
                                    state[0].update(part[0]); state[1] = state[1] and part[1]
                            for kw in c.keywords:
                                if kw.arg is None:
                                    state[1] = False
                                else:
                                    state[0].add(kw.arg)
                            continue
                        if c.func.attr == "setdefault" and len(c.args) in (1, 2) and not c.keywords:
                            key = self._const_key(c.args[0])
                            if key is None or key == UNKNOWN_FIELD:
                                state[1] = False
                            else:
                                state[0].add(key)
                            continue
            if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.Pass)) or (
                    isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)):
                continue
            bindings.clear()
        return None

    def _known_dict(self, value: Value) -> bool:
        return bool(value.objs) and all(
            obj in self._literal_dict_objects for obj in value.objs)

    def _dict_spread(self, destinations, source: Value, source_expr: ast.expr,
                     frame: Frame, at: ast.AST, strong: bool) -> None:
        """Shallow copy mapping fields. Snapshot first, including d.update(d).

        Wildcard writes can hit EXISTING keys too. Materialize that effect
        before copying explicit, definitely-present keys (Python right bias).
        Unknown/custom mappings keep a conservative payload, never fake fields.
        """
        if self._known_dict(source):
            entries = {key: self._heap_read(source.objs, key)
                       for key in sorted(self._heap_keys(source.objs))}
            wildcard = join_all(self.heap_out.get((obj, UNKNOWN_FIELD), BOTTOM)
                                for obj in source.objs)
        else:
            entries = {}
            wildcard = source.taint_only()
        shape = self._dict_shape(source_expr, frame, at)
        must_keys = shape[0] if shape is not None else set()
        if wildcard != BOTTOM:
            for key in self._heap_keys(destinations):
                self._heap_write(destinations, key, wildcard)
            self._heap_write(destinations, UNKNOWN_FIELD, wildcard)
        for key, value in entries.items():
            self._heap_write(destinations, key, value,
                             strong=strong and key in must_keys)

    # ------------------------------------------------------------------ heap
    def _heap_read(self, objs, field_name: Any) -> Value:
        out = BOTTOM
        for obj in objs:
            if field_name == UNKNOWN_FIELD:
                for (o, _f), val in self.heap_out.items():
                    if o == obj:
                        out = out.join(val)
            else:
                val = self.heap_out.get((obj, field_name))
                if val is not None:
                    out = out.join(val)
                else:
                    wildcard = self.heap_out.get((obj, UNKNOWN_FIELD))
                    if wildcard is not None:
                        out = out.join(wildcard)
        return out

    def _heap_write(self, objs, field_name: str, value: Value, strong: bool = False) -> None:
        undo_stack = getattr(self, "_heap_undo_stack", None)
        undo_top = undo_stack[-1] if undo_stack else None
        for obj in objs:
            key = (obj, field_name)
            if undo_top is not None:
                undo_top.setdefault(key, self.heap_out.get(key, _HEAP_ABSENT))
            if strong:
                self.heap_out[key] = value
            else:
                if not value.is_tainted and not value.objs and not value.callables and not value.constants and not value.constants_widened:
                    self.heap_out.setdefault(key, BOTTOM)
                else:
                    prev = self.heap_out.get(key)
                    self.heap_out[key] = value.join(prev)

    def _heap_keys(self, objs: Iterable[str]) -> Set[str]:
        keys: Set[str] = set()
        for obj in objs:
            for (o, f) in self.heap_out.keys():
                if o == obj and f != UNKNOWN_FIELD:
                    keys.add(f)
        return keys

    def _element_of(self, value: Value) -> Value:
        """Abstract element of an iterable/container value.

        Invariant: ``_element_of(v) >= v.taint_only()`` -- unwrapping a
        container never loses taint, only points-to precision.
        """
        inner = self._heap_read(value.objs, UNKNOWN_FIELD) if value.objs else BOTTOM
        return inner.join(value.taint_only())

    def _field_of(self, value: Value, field_name: str) -> Value:
        """Read ``value.<field_name>`` from the abstract heap.

        Falls back to the container-insensitive taint of *value* so the
        result is never below ``value.taint_only()``.
        """
        inner = self._heap_read(value.objs, field_name) if value.objs else BOTTOM
        return inner.join(value.taint_only())

    def _match_arg_names(self, pattern: ast.MatchClass,
                        frame: Frame) -> Tuple[str, ...]:
        """Positional attribute order for a class pattern, if resolvable."""
        written = dotted_name(pattern.cls)
        if not written:
            return ()
        canon = self.index.canonicalize(written, frame.module)
        for candidate in (canon, written):
            if candidate and candidate in self.index.classes:
                return self.index.match_arg_names(candidate)
        return ()

    @staticmethod
    def _static_truth(node: ast.expr) -> Optional[bool]:
        """Constant-fold a branch condition; None when not statically known."""
        if isinstance(node, ast.Constant):
            try:
                return bool(node.value)
            except Exception:
                return None
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            inner = CrossModuleTaintEngine._static_truth(node.operand)
            return None if inner is None else (not inner)
        return None

    def _annotation_type_names(self, node: ast.AST, module: str) -> Set[str]:
        text = _annotation_text(node) or dotted_name(node)
        return set(self.types.annotation_types(text, module)) if text else set()

    @staticmethod
    def _const_key(node: ast.expr) -> Optional[str]:
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, bool)):
            return str(node.value)
        if isinstance(node, ast.Index) and hasattr(node, "value"):
            return CrossModuleTaintEngine._const_key(node.value)
        return None

    # ----------------------------------------------------------- expressions
    def _eval(self, node: Optional[ast.expr], env: Env, frame: Frame) -> Value:
        value = self._eval_inner(node, env, frame)
        if frame.try_stack and value.is_tainted:
            frame.try_stack[-1] = frame.try_stack[-1].join(value.taint_only())
        return value

    def _eval_inner(self, node: Optional[ast.expr], env: Env, frame: Frame) -> Value:
        if node is None:
            return BOTTOM
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                v = Value().with_constants([node.value])
                match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://([^/?#]+)", node.value)
                if match:
                    raw_host = match.group(2)
                    canon_host = canonicalize_host_or_ip(raw_host)
                    is_internal = is_loopback_or_internal_ip(canon_host)
                    host_status = HOST_UNKNOWN if is_internal else HOST_CONST
                    return v.with_urls([UrlShape(scheme=match.group(1),
                                                 host=host_status,
                                                 raw_host=raw_host)])
                return v
            return BOTTOM
        if isinstance(node, ast.Name):
            return self._eval_name(node, env, frame)
        if isinstance(node, ast.Attribute):
            return self._eval_attribute(node, env, frame)
        if isinstance(node, ast.Subscript):
            return self._eval_subscript(node, env, frame)
        if isinstance(node, ast.Call):
            return self._eval_call(node, env, frame)
        if isinstance(node, ast.BinOp):
            left = self._eval(node.left, env, frame)
            right = self._eval(node.right, env, frame)
            out = left.taint_only().join(right.taint_only())
            if isinstance(node.op, ast.Add) and left.constants and right.constants:
                out = out.concatenate((left, right))
            shapes = self._binop_urls(node, left, right)
            return out.with_urls(shapes) if shapes else out
        if isinstance(node, ast.BoolOp):
            out = BOTTOM
            states, environments = [], []
            snapshot = any(self._may_write_stores(v) for v in node.values)
            for index, operand in enumerate(node.values):
                value = self._eval(operand, env, frame)
                truth = self._static_truth(operand)
                last = index == len(node.values) - 1
                stops = (truth is False if isinstance(node.op, ast.And) else truth is True)
                if last or stops or truth is None:
                    out = out.join(value)
                    if snapshot:
                        states.append(self._snapshot_stores())
                    environments.append(copy_env(env))
                if last or stops:
                    break
            if snapshot:
                self._join_stores(states)
            merged = {}
            for final_env in environments:
                merged = self._merge_env(merged, final_env)
            env.clear()
            env.update(merged)
            return out
        if isinstance(node, ast.UnaryOp):
            return self._eval(node.operand, env, frame).taint_only()
        if isinstance(node, ast.Compare):
            self._eval(node.left, env, frame)
            for comparator in node.comparators:
                self._eval(comparator, env, frame)
            return BOTTOM
        if isinstance(node, ast.IfExp):
            self._eval(node.test, env, frame)
            truth = self._static_truth(node.test)
            if truth is not None:
                # Only one path runs. Propagate its assignments to the caller.
                selected = node.body if truth else node.orelse
                branch = self._refine_condition(node.test, truth, copy_env(env), frame)
                result = self._eval(selected, branch, frame)
                env.update(branch)
                return result
            snapshot = (self._may_write_stores(node.body)
                        or self._may_write_stores(node.orelse))
            before = self._snapshot_stores() if snapshot else None
            env_t = self._refine_condition(node.test, True, copy_env(env), frame)
            value_t = self._eval(node.body, env_t, frame)
            if snapshot:
                state_t = self._snapshot_stores()
                self._restore_stores(before)
            env_f = self._refine_condition(node.test, False, copy_env(env), frame)
            value_f = self._eval(node.orelse, env_f, frame)
            if snapshot:
                self._join_stores([state_t, self._snapshot_stores()])
            env.update(self._merge_env(env_t, env_f))
            return value_t.join(value_f)
        if isinstance(node, ast.JoinedStr):
            parts = [self._eval(v, env, frame) for v in node.values]
            out = join_all(v.taint_only() for v in parts)
            if all(v.constants for v in parts):
                out = out.concatenate(parts)
            shapes = self._joinedstr_urls(node, parts)
            return out.with_urls(shapes) if shapes else out
        if isinstance(node, ast.FormattedValue):
            val = self._eval(node.value, env, frame)
            out = val.taint_only()
            if val.constants:
                out = out.set_constants([str(c) for c in val.constants])
            return out
        if isinstance(node, ast.NamedExpr):
            value = self._eval(node.value, env, frame)
            self._assign(node.target, value, env, frame)
            return value
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            if len(frame.heap_objects) >= MAX_HEAP_OBJECTS_PER_FUNCTION:
                if not frame.budget_exceeded:
                    frame.budget_exceeded = True
                    self.diagnostics.append(Diagnostic(
                        code="HEAP_OBJECT_BUDGET_EXCEEDED",
                        severity="warning",
                        message=f"Heap object budget exceeded ({MAX_HEAP_OBJECTS_PER_FUNCTION}) in {frame.info.fqn}; safely widened to TOP",
                        details={"unit": frame.info.fqn, "file": frame.file, "line": frame.info.lineno,
                                 "budget": MAX_HEAP_OBJECTS_PER_FUNCTION},
                    ))
                return TOP
            elements = [self._eval(e, env, frame) for e in node.elts]
            obj = obj_alloc(frame.file, getattr(node, "lineno", 0),
                            getattr(node, "col_offset", 0))
            frame.heap_objects.add(obj)
            payload = join_all(v.taint_only() for v in elements)
            if isinstance(node, (ast.List, ast.Tuple)):
                for idx, elem in enumerate(elements):
                    self._heap_write([obj], str(idx), elem)
            else:
                self._heap_write([obj], UNKNOWN_FIELD, payload)
            return payload.with_objs([obj])
        if isinstance(node, ast.Dict):
            if len(frame.heap_objects) >= MAX_HEAP_OBJECTS_PER_FUNCTION:
                if not frame.budget_exceeded:
                    frame.budget_exceeded = True
                    self.diagnostics.append(Diagnostic(
                        code="HEAP_OBJECT_BUDGET_EXCEEDED",
                        severity="warning",
                        message=f"Heap object budget exceeded ({MAX_HEAP_OBJECTS_PER_FUNCTION}) in {frame.info.fqn}; safely widened to TOP",
                        details={"unit": frame.info.fqn, "file": frame.file, "line": frame.info.lineno,
                                 "budget": MAX_HEAP_OBJECTS_PER_FUNCTION},
                    ))
                return TOP
            obj = obj_alloc(frame.file, getattr(node, "lineno", 0),
                            getattr(node, "col_offset", 0))
            frame.heap_objects.add(obj)
            payload = BOTTOM
            for key_node, value_node in zip(node.keys, node.values):
                # Python evaluates a key BEFORE its value. Unpacking copies
                # fields, not the mapping object into a wildcard value cell.
                key_value = self._eval(key_node, env, frame) if key_node is not None else BOTTOM
                val = self._eval(value_node, env, frame)
                if key_node is None:
                    self._dict_spread([obj], val, value_node, frame, node, strong=True)
                else:
                    key = self._const_key(key_node)
                    if key is None or key == UNKNOWN_FIELD:
                        for existing_key in self._heap_keys([obj]):
                            self._heap_write([obj], existing_key, val)
                        self._heap_write([obj], UNKNOWN_FIELD, val)
                    else:
                        self._heap_write([obj], key, val, strong=True)
                payload = payload.join(val.taint_only()).join(key_value.taint_only())
            return payload.with_objs([obj])
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp)):
            comp_env = self._bind_comprehension(node, env, frame)
            return self._eval(node.elt, comp_env, frame).taint_only()
        if isinstance(node, ast.DictComp):
            if len(frame.heap_objects) >= MAX_HEAP_OBJECTS_PER_FUNCTION:
                if not frame.budget_exceeded:
                    frame.budget_exceeded = True
                    self.diagnostics.append(Diagnostic(
                        code="HEAP_OBJECT_BUDGET_EXCEEDED",
                        severity="warning",
                        message=f"Heap object budget exceeded ({MAX_HEAP_OBJECTS_PER_FUNCTION}) in {frame.info.fqn}; safely widened to TOP",
                        details={"unit": frame.info.fqn, "file": frame.file, "line": frame.info.lineno,
                                 "budget": MAX_HEAP_OBJECTS_PER_FUNCTION},
                    ))
                return TOP
            comp_env = self._bind_comprehension(node, env, frame)
            obj = obj_alloc(frame.file, getattr(node, "lineno", 0),
                            getattr(node, "col_offset", 0))
            frame.heap_objects.add(obj)
            key_value = self._eval(node.key, comp_env, frame).taint_only()
            val_value = self._eval(node.value, comp_env, frame).taint_only()
            self._heap_write([obj], UNKNOWN_FIELD, val_value.join(key_value))
            return key_value.join(val_value).with_objs([obj])
        if isinstance(node, ast.Lambda):
            # Model the lambda as a callable so indirect calls through it
            # reach the sinks in its body (0-CFA function-pointer domain).
            lambda_id = "lambda@%s:%d:%d" % (
                frame.file, getattr(node, "lineno", 0),
                getattr(node, "col_offset", 0))
            self.lambdas[lambda_id] = (node, frame.module)
            return Value().with_callables([lambda_id])
        if isinstance(node, ast.Await):
            return self._eval(node.value, env, frame)
        if isinstance(node, ast.Starred):
            return self._eval(node.value, env, frame)
        if isinstance(node, (ast.Yield, ast.YieldFrom)):
            value = self._eval(node.value, env, frame)
            frame.returns = frame.returns.join(value)
            return value
        if isinstance(node, ast.Slice):
            return join_all(self._eval(p, env, frame)
                            for p in (node.lower, node.upper, node.step))
        return BOTTOM

    def _bind_comprehension(self, node, env: Env, frame: Frame) -> Env:
        comp_env = copy_env(env)
        for generator in node.generators:
            iterable = self._eval(generator.iter, comp_env, frame)
            element = self._element_of(iterable)
            comp_env = self._assign(generator.target, element, comp_env, frame)
            for condition in generator.ifs:
                self._eval(condition, comp_env, frame)
        return comp_env

    def _eval_name(self, node: ast.Name, env: Env, frame: Frame) -> Value:
        if node.id in env:
            return env[node.id]
        globals_store = self.globals_out.get(frame.module, {})
        if node.id in globals_store:
            return globals_store[node.id]
        mark = self._source_mark(node.id, self.index.canonicalize(node.id, frame.module),
                                node, frame)
        if mark is not None:
            return tainted(mark)
        canon = self.index.canonicalize(node.id, frame.module)
        if canon in self.index.functions or canon in self.index.classes:
            return Value().with_callables([canon])
        return BOTTOM

    def _eval_attribute(self, node: ast.Attribute, env: Env, frame: Frame) -> Value:
        written = dotted_name(node)
        canon = self.index.canonicalize(written, frame.module) if written else ""
        mark = self._source_mark(written, canon, node, frame)
        if mark is not None:
            return tainted(mark)
        base = self._eval(node.value, env, frame)
        result_types = self.frameworks.attribute_result_types(base.types, node.attr)
        typed_source = self.frameworks.source_attribute(base.types, node.attr)
        if typed_source:
            mark = TaintMark(kind=typed_source, file=frame.file,
                             line=getattr(node, "lineno", 0),
                             snippet=self._snippet(node))
            return tainted(mark).with_types(result_types)
        out = BOTTOM
        if base.objs:
            out = out.join(self._heap_read(base.objs, node.attr))
            for obj in base.objs:
                if not obj.startswith("cls:"):
                    continue
                fallback = self.index.resolve_method(obj[4:], "__getattr__")
                info = self.index.lookup_function(fallback) if fallback else None
                if info is None:
                    continue
                self.callgraph.add_edge(frame.info.fqn, info.fqn)
                self._bind_params(
                    info, [Value().with_constants([node.attr])], {}, base,
                    f"{frame.file}:{getattr(node, 'lineno', 0)}")
                summary = self.returns_in.get((info.fqn, NO_CTX))
                if summary is not None:
                    out = out.join(summary.add_hop(
                        f"{frame.file}:{getattr(node, 'lineno', 0)}"))
        else:
            out = out.join(base.taint_only())
        callables: Set[str] = set()
        if canon and not base.objs and not base.is_tainted:
            callables.add(canon)
        for receiver_type in base.types:
            callables.add(f"{receiver_type}.{node.attr}")
        for method in self.types.receiver_method_targets(base.types, node.attr):
            callables.add(method)
        for obj in base.objs:
            if obj.startswith("cls:"):
                method = self.index.resolve_method(obj[4:], node.attr)
                if method:
                    callables.add(method)
        for callable_fqn in base.callables:
            if callable_fqn in self.index.modules:
                mod_info = self.index.modules[callable_fqn]
                if node.attr in mod_info.functions:
                    callables.add(mod_info.functions[node.attr])
                if node.attr in mod_info.classes:
                    callables.add(mod_info.classes[node.attr])
            if callable_fqn.count(".") < MAX_SYNTHETIC_ATTR_DEPTH:
                callables.add(f"{callable_fqn}.{node.attr}")
            canon_attr = self.index.canonicalize(f"{callable_fqn}.{node.attr}", frame.module)
            if canon_attr and (callable_fqn.count(".") < MAX_SYNTHETIC_ATTR_DEPTH
                               or canon_attr in self.index.functions
                               or canon_attr in self.index.classes
                               or canon_attr in self.index.modules):
                callables.add(canon_attr)
            method_cls = self.index.lookup_class(callable_fqn)
            if method_cls is not None:
                method = self.index.resolve_method(callable_fqn, node.attr)
                if method:
                    callables.add(method)
        if callables:
            out = out.with_callables(list(callables))
        # ``Path(x).name`` / ``.stem`` strip every directory component, so the
        # result cannot carry a path-traversal payload -- the pathlib analogue
        # of ``os.path.basename``. Gated strictly on a pathlib receiver so a
        # tainted ``obj.name`` on some other type is never silently cleared.
        if node.attr in ("name", "stem") and self._is_pathlib_base(node.value, base):
            out = out.sanitize({"CWE-22", "CWE-23"})
        return out.with_types(result_types)

    #: pathlib path types whose ``.name`` / ``.stem`` are traversal-safe.
    _PATHLIB_TYPES = frozenset({
        "pathlib.Path", "pathlib.PurePath", "pathlib.PurePosixPath",
        "pathlib.PureWindowsPath", "pathlib.PosixPath", "pathlib.WindowsPath",
    })
    _PATHLIB_CTORS = frozenset({
        "Path", "PurePath", "PurePosixPath", "PureWindowsPath",
        "PosixPath", "WindowsPath",
    })

    def _is_pathlib_base(self, value_node: ast.expr, base: Value) -> bool:
        """True if *base* is a pathlib path (by type or by ``Path(...)`` ctor)."""
        if any(t in self._PATHLIB_TYPES for t in base.types):
            return True
        if isinstance(value_node, ast.Call):
            tail = dotted_name(value_node.func).rsplit(".", 1)[-1]
            return tail in self._PATHLIB_CTORS
        return False

    def _eval_subscript(self, node: ast.Subscript, env: Env, frame: Frame) -> Value:
        written = dotted_name(node.value)
        canon = self.index.canonicalize(written, frame.module) if written else ""
        mark = self._source_mark(written, canon, node, frame)
        if mark is not None:
            return tainted(mark)
        base = self._eval(node.value, env, frame)
        key = self._const_key(node.slice)
        elem_types: Set[str] = set()
        if any("FILES" in (f.mark.kind if f.mark else "") for f in base.facts) or \
           any("MultiValueDict" in t for t in base.types):
            elem_types.add("django.core.files.uploadedfile.UploadedFile")
        if any("files" in (f.mark.kind if f.mark else "") for f in base.facts) or \
           any("ImmutableMultiDict" in t or "FileStorage" in t for t in base.types):
            elem_types.add("werkzeug.datastructures.FileStorage")
        if base.objs:
            if key is not None:
                out = self._heap_read(base.objs, key).with_types(elem_types)
            else:
                out = self._heap_read(base.objs, UNKNOWN_FIELD).join(
                    base.taint_only()).with_types(elem_types)
        else:
            out = base.taint_only().with_types(elem_types)
        # Second-order read: request.session['k'] returns whatever any request
        # stored under that key (per-key cell + the dynamic-key ``session:*``).
        session_store = self._session_store_key(node)
        if session_store is not None:
            out = out.join(self._persist_read(session_store))
            if session_store != "session:*":
                out = out.join(self._persist_read("session:*"))
        return out

    # ------------------------------------------------------------------ calls
    def _receiver_has_user_method(self, receiver: Optional[Value], attr: str,
                                  targets: Set[str]) -> bool:
        """True when *attr* on *receiver* resolves to a repository-defined method.

        Built-in container fast paths (``dict.get``, ``list.pop``, ``append`` ...)
        must not swallow calls to same-named user methods, which would replace
        real interprocedural analysis with a heap read.
        """
        if receiver is None:
            return False
        for target in targets:
            if target.rsplit(".", 1)[-1] == attr and (
                    target in self.index.functions):
                return True
        for receiver_type in receiver.types:
            if self.index.lookup_class(receiver_type) is None:
                continue
            if self.index.resolve_method(receiver_type, attr):
                return True
        for obj in receiver.objs:
            if obj.startswith("cls:") and self.index.resolve_method(obj[4:], attr):
                return True
        return False

    def _eval_call(self, node: ast.Call, env: Env, frame: Frame) -> Value:
        func = node.func
        positional: List[Value] = []
        for arg in node.args:
            positional.append(self._eval(arg, env, frame))
        keywords: Dict[str, Value] = {}
        for keyword in node.keywords:
            keywords[keyword.arg or "**"] = self._eval(keyword.value, env, frame)
        all_args = join_all([v.taint_only() for v in positional] +
                            [v.taint_only() for v in keywords.values()])

        written = dotted_name(func)
        attr = func.attr if isinstance(func, ast.Attribute) else None
        receiver: Optional[Value] = None
        if isinstance(func, ast.Attribute):
            receiver = self._eval(func.value, env, frame)
        callable_types = frozenset()
        if isinstance(func, ast.Name) and func.id in env:
            callable_types = env[func.id].types

        canon_names, targets = self._resolve_callee(func, env, frame, receiver)

        # ConfigParser is a mutable key/value container. Preserve stored taint
        # per instance; interpolation and unknown option names can read other
        # fields, so reads conservatively join all values for that instance.
        config_types = {"configparser.ConfigParser", "configparser.RawConfigParser"}
        if canon_names & config_types and not targets:
            obj = obj_alloc(frame.file, node.lineno, getattr(node, "col_offset", 0))
            frame.heap_objects.add(obj)
            return Value().with_objs([obj]).with_types(canon_names & config_types).join(all_args)
        if receiver is not None and receiver.objs and receiver.types & config_types:
            section = positional[0].constants if len(positional) > 0 else frozenset()
            option = positional[1].constants if len(positional) > 1 else frozenset()
            config_key = None
            if (len(section) == len(option) == 1 and not positional[0].is_tainted
                    and not positional[1].is_tainted):
                config_key = "config:" + repr((next(iter(section)), next(iter(option)).lower()))
            if attr == "set" and (len(positional) >= 3 or "value" in keywords):
                value = positional[2] if len(positional) >= 3 else keywords["value"]
                self._heap_write(receiver.objs, config_key or UNKNOWN_FIELD, value)
                return BOTTOM
            if attr in ("get", "getint", "getfloat", "getboolean"):
                specific = self._heap_read(receiver.objs, config_key) if config_key else BOTTOM
                for obj in receiver.objs:
                    specific = specific.join(self.heap_out.get((obj, UNKNOWN_FIELD), BOTTOM))
                # Only an exact, untainted constant without interpolation can
                # exclude other options. Unknown/interpolated values may refer
                # to defaults or other sections and require the whole object.
                if not (specific.constants and not specific.is_tainted
                        and all("%" not in item and "$" not in item
                                for item in specific.constants)):
                    specific = specific.join(self._heap_read(receiver.objs, UNKNOWN_FIELD))
                return specific.join(all_args).join(receiver.taint_only())
            if attr in ("read_string", "read_file", "read_dict"):
                self._heap_write(receiver.objs, UNKNOWN_FIELD, all_args)
                return BOTTOM

        ffi_return = BOTTOM
        if self.reporting and self.ffi_targets:
            # Native/FFI analysis is additive: a failure in the C++/Tree-sitter
            # bridge must degrade gracefully and never abort the Python solve.
            try:
                ffi_return = self._record_ffi_call(
                    node, written, positional, keywords, canon_names, frame)
            except Exception as exc:
                ffi_return = BOTTOM
                self.diagnostics.append(Diagnostic(
                    code="FFI_BRIDGE_ERROR", severity="warning",
                    message="native FFI analysis skipped after an unexpected error",
                    details={"file": frame.file,
                             "line": getattr(node, "lineno", 0),
                             "error": type(exc).__name__}))
            all_args = all_args.join(ffi_return)

        # dynamic attribute access -------------------------------------------
        if self._is_builtin(canon_names, written, "getattr"):
            return self._eval_getattr(node, env, frame)
        if self._is_builtin(canon_names, written, "setattr"):
            self._eval_setattr(node, env, frame)
            return BOTTOM

        # dynamic module imports: importlib.import_module / __import__ --------
        if (written in {"importlib.import_module", "import_module", "__import__", "builtins.__import__"}
                or any(c in {"importlib.import_module", "builtins.__import__"} for c in canon_names)):
            mod_candidates: Set[str] = set()
            if node.args:
                k = self._const_key(node.args[0])
                if k is not None:
                    mod_candidates.add(k)
            if positional and positional[0].constants:
                mod_candidates.update(str(c) for c in positional[0].constants)
            for kw in node.keywords:
                if kw.arg == "name":
                    k = self._const_key(kw.value)
                    if k is not None:
                        mod_candidates.add(k)
            if "name" in keywords and keywords["name"].constants:
                mod_candidates.update(str(c) for c in keywords["name"].constants)

            if mod_candidates:
                pkg_candidates: Set[str] = set()
                for kw in node.keywords:
                    if kw.arg == "package":
                        k = self._const_key(kw.value)
                        if k is not None:
                            pkg_candidates.add(k)
                if "package" in keywords and keywords["package"].constants:
                    pkg_candidates.update(str(c) for c in keywords["package"].constants)
                if len(node.args) > 1 and written in {"importlib.import_module", "import_module"}:
                    k = self._const_key(node.args[1])
                    if k is not None:
                        pkg_candidates.add(k)
                    if len(positional) > 1 and positional[1].constants:
                        pkg_candidates.update(str(c) for c in positional[1].constants)

                # Extract relative import level for __import__ (e.g. __import__('mod', level=2))
                level_arg = 0
                for kw in node.keywords:
                    if kw.arg == "level":
                        if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
                            level_arg = kw.value.value
                if "level" in keywords and keywords["level"].constants:
                    for c in keywords["level"].constants:
                        try:
                            level_arg = int(c)
                        except (ValueError, TypeError):
                            pass
                if len(node.args) >= 5:
                    if isinstance(node.args[4], ast.Constant) and isinstance(node.args[4].value, int):
                        level_arg = node.args[4].value
                if len(positional) >= 5 and positional[4].constants:
                    for c in positional[4].constants:
                        try:
                            level_arg = int(c)
                        except (ValueError, TypeError):
                            pass

                all_callables: Set[str] = set()
                all_types: Set[str] = set()
                all_constants: Set[str] = set()

                pkg_list = list(pkg_candidates) if pkg_candidates else [None]

                for mod_arg in mod_candidates:
                    for pkg_arg in pkg_list:
                        m = mod_arg
                        if level_arg > 0 and not m.startswith("."):
                            m = ("." * level_arg) + m

                        # Resolve relative imports if needed
                        if not m:
                            resolved_mod = pkg_arg or frame.module
                        elif m.startswith("."):
                            base_pkg = pkg_arg or frame.module
                            parts = base_pkg.split(".")
                            dots = len(m) - len(m.lstrip("."))
                            anchor = parts[:max(0, len(parts) - (dots - 1))] if dots > 1 else parts
                            rest = m.lstrip(".")
                            resolved_mod = ".".join([p for p in list(anchor) + ([rest] if rest else []) if p])
                        else:
                            resolved_mod = m

                        canon_mod = self.index.canonicalize(resolved_mod, frame.module)
                        all_callables.add(canon_mod)
                        all_callables.add(resolved_mod)
                        all_types.add(canon_mod)
                        all_types.add(resolved_mod)
                        all_constants.add(resolved_mod)

                return Value().with_callables(list(all_callables)).with_types(list(all_types)).with_constants(list(all_constants))

        # Builtin dict operations use actual literal-allocation provenance;
        # user-defined update/setdefault methods retain interprocedural calls.
        if (attr in ("update", "setdefault") and receiver is not None
                and self._known_dict(receiver)
                and not self._receiver_has_user_method(receiver, attr, targets)):
            shape = self._dict_shape(func.value, frame, node)
            strong = len(receiver.objs) == 1 and shape is not None
            if attr == "update" and len(node.args) <= 1 and not any(
                    isinstance(a, ast.Starred) for a in node.args) and not any(
                    kw.arg is None for kw in node.keywords):
                if positional:
                    self._dict_spread(receiver.objs, positional[0], node.args[0],
                                      frame, node, strong=strong)
                # Keyword entries are applied AFTER the positional mapping.
                for kw in node.keywords:
                    self._heap_write(receiver.objs, kw.arg, keywords[kw.arg], strong=strong)
                return BOTTOM
            if attr == "setdefault" and len(node.args) in (1, 2) and not node.keywords:
                key = self._const_key(node.args[0])
                field = key if key is not None else UNKNOWN_FIELD
                default = positional[1] if len(positional) > 1 else BOTTOM
                existing = self._heap_read(receiver.objs, field)
                present = shape is not None and key is not None and key in shape[0]
                absent = shape is not None and shape[1] and key is not None and key not in shape[0]
                if present:
                    return existing
                if absent:
                    self._heap_write(receiver.objs, field, default, strong=strong)
                    return default
                # MAY-present key: do not overwrite an existing fact or infer
                # absence from a clean value (0/False/None are valid values).
                self._heap_write(receiver.objs, field, default)
                if field == UNKNOWN_FIELD:
                    for existing_key in self._heap_keys(receiver.objs):
                        self._heap_write(receiver.objs, existing_key, default)
                return existing.join(default)

        # container mutation is a heap store, not a value-returning call ------
        if attr in CONTAINER_MUTATORS and receiver is not None and receiver.objs \
                and not self._receiver_has_user_method(receiver, attr, targets):
            if attr == "setdefault":
                key = self._const_key(node.args[0]) if node.args else None
                field = key if key is not None else UNKNOWN_FIELD
                default = positional[1] if len(positional) > 1 else BOTTOM
                existing = self._heap_read(receiver.objs, field)
                if not existing.is_tainted and not existing.objs:
                    self._heap_write(receiver.objs, field, default, strong=True)
                    return default
                return existing.join(default)
            self._heap_write(receiver.objs, UNKNOWN_FIELD, all_args)
            self._taint_base_name(func.value, all_args, env, frame)
            return BOTTOM

        # Executor.submit(fn, *args, **kwargs) is an interprocedural callback
        # boundary. Model the callback invocation before returning the Future;
        # otherwise taint passed to worker functions disappears at the queue.
        if attr == "submit" and positional:
            callback = positional[0]
            callback_targets = {
                target for target in callback.callables
                if target in self.index.functions or target in self.lambdas
            }
            if callback_targets:
                callback_args = positional[1:]
                callback_value = join_all(v.taint_only() for v in callback_args)
                callback_result = self._call_targets(
                    node, callback_targets, callback_args, keywords,
                    None, callback_value, frame)
                # Keep evaluating the call as a Future-producing operation.
                # The callback transfer above is for side effects/findings;
                # returning immediately would skip the normal sink/model path.
                all_args = all_args.join(callback_result.taint_only())

        # Completion helpers expose each submitted future's result. At this
        # abstraction level the iterator element is the joined future payload.
        if written in {"concurrent.futures.as_completed", "asyncio.as_completed"}:
            return self._element_of(positional[0]) if positional else BOTTOM

        # signal.signal(signum, handler) registers a repository callback. The
        # registration itself has no result, but resolving the edge preserves
        # callback reachability for later analyses and reporting.
        if attr == "signal" or written in {"signal.signal", "signal.signal.signal"}:
            if len(positional) >= 2:
                handler_targets = {target for target in positional[1].callables
                                   if target in self.index.functions or target in self.lambdas}
                if handler_targets:
                    self._call_targets(node, handler_targets, [], {}, None, BOTTOM, frame)
            return BOTTOM

        # dict / mapping .get() and .pop() on heap objects -------------------
        # Only when the receiver is an actual mapping. A repository class with a
        # method named ``get`` (or ``pop``) is a user-defined call, and treating
        # it as a dict read short-circuited interprocedural analysis entirely:
        # ``class Box: def get(self, v): return v`` propagated no taint at all,
        # so ``os.system(box.get(user_input))`` produced no finding.
        if attr in ("get", "pop") and receiver is not None and receiver.objs \
                and not self._receiver_has_user_method(receiver, attr, targets):
            key_str = self._const_str(node.args[0]) if len(node.args) >= 1 else None
            default_val = positional[1] if len(positional) > 1 else BOTTOM
            if key_str is not None:
                field_val = self._heap_read(receiver.objs, key_str)
                return field_val.join(default_val)
            else:
                field_val = self._heap_read(receiver.objs, UNKNOWN_FIELD)
                return field_val.join(receiver.taint_only()).join(default_val)

        # Pydantic model .dict() / .model_dump() ------------------------------
        if attr in ("dict", "model_dump", "model_dump_json") and receiver is not None and receiver.objs:
            if len(frame.heap_objects) >= MAX_HEAP_OBJECTS_PER_FUNCTION:
                if not frame.budget_exceeded:
                    frame.budget_exceeded = True
                    self.diagnostics.append(Diagnostic(
                        code="HEAP_OBJECT_BUDGET_EXCEEDED",
                        severity="warning",
                        message=f"Heap object budget exceeded ({MAX_HEAP_OBJECTS_PER_FUNCTION}) in {frame.info.fqn}; safely widened to TOP",
                        details={"unit": frame.info.fqn, "file": frame.file, "line": frame.info.lineno,
                                 "budget": MAX_HEAP_OBJECTS_PER_FUNCTION},
                    ))
                return TOP
            d_obj = obj_alloc(frame.file, node.lineno, getattr(node, "col_offset", 0))
            frame.heap_objects.add(d_obj)
            for f_name in self._heap_keys(receiver.objs):
                f_val = self._heap_read(receiver.objs, f_name)
                self._heap_write({d_obj}, f_name, f_val, strong=True)
            return Value(objs=frozenset({d_obj}), types=frozenset({"builtins.dict"}))

        # Pydantic Model.parse_obj(d) / Model.model_validate(d) ---------------
        if attr in ("parse_obj", "model_validate") and len(positional) >= 1 and positional[0].objs:
            if len(frame.heap_objects) >= MAX_HEAP_OBJECTS_PER_FUNCTION:
                if not frame.budget_exceeded:
                    frame.budget_exceeded = True
                    self.diagnostics.append(Diagnostic(
                        code="HEAP_OBJECT_BUDGET_EXCEEDED",
                        severity="warning",
                        message=f"Heap object budget exceeded ({MAX_HEAP_OBJECTS_PER_FUNCTION}) in {frame.info.fqn}; safely widened to TOP",
                        details={"unit": frame.info.fqn, "file": frame.file, "line": frame.info.lineno,
                                 "budget": MAX_HEAP_OBJECTS_PER_FUNCTION},
                    ))
                return TOP
            src_val = positional[0]
            cls_fqn = list(receiver.types)[0] if receiver and receiver.types else "pydantic.BaseModel"
            m_obj = obj_alloc(frame.file, node.lineno, getattr(node, "col_offset", 0))
            frame.heap_objects.add(m_obj)
            for f_name in self._heap_keys(src_val.objs):
                f_val = self._heap_read(src_val.objs, f_name)
                self._heap_write({m_obj}, f_name, f_val, strong=True)
            return Value(objs=frozenset({m_obj}), types=frozenset({cls_fqn}))

        # persistent storage taint (ORM save->fetch, cache, queue payloads) ---
        storage = self._storage_effect(node, func, attr, receiver, positional,
                                       keywords, frame)
        if storage is not None:
            return storage

        # celery task dispatch (delay / apply_async / send_task) --------------
        celery_result = self._celery_dispatch(node, attr, receiver, positional,
                                              env, frame, canon_names, written)
        if celery_result is not None:
            return celery_result

        # sources -------------------------------------------------------------
        source_mark = self._source_mark(written,
                                        self.index.canonicalize(written, frame.module),
                                        node, frame)
        if source_mark is not None:
            return tainted(source_mark)
        typed_source = self.frameworks.source_method(
            receiver.types if receiver is not None else (), attr or "")
        if typed_source:
            result_types = self.types.call_result_types(
                canon_names, receiver.types if receiver is not None else (),
                attr, callable_types)
            return tainted(TaintMark(kind=typed_source, file=frame.file,
                                     line=node.lineno,
                                     snippet=self._snippet(node))).with_types(result_types)
        for name in canon_names:
            if self.policy.is_source_call(name):
                return tainted(TaintMark(kind=name, file=frame.file,
                                         line=node.lineno,
                                         snippet=self._snippet(node)))

        # random.seed propagation -----------------------------------------------
        if "random.seed" in canon_names:
            seed_val = positional[0] if positional else keywords.get("a")
            if seed_val is not None:
                live_seed = seed_val.live_facts("CWE-330")
                if live_seed:
                    self._tainted_rng_modules.setdefault(frame.module, []).extend(live_seed)

        # sinks ---------------------------------------------------------------
        if self.reporting:
            self._check_sinks(node, canon_names, positional, keywords, receiver, frame)
            self._check_redos_and_rng_sinks(node, canon_names, positional, keywords, receiver, attr, frame)

        # predicate guards ----------------------------------------------------
        # A repository-defined function must never be mistaken for a library
        # guard/sanitizer of the same bare name: ``def is_safe_url(u): return
        # True`` used to clear the open-redirect finding outright.
        receiver_types = receiver.types if receiver is not None else frozenset()
        for name in canon_names:
            if self.policy.predicate_guard_constraint(
                    name, repo_defined=self._repo_defined(name)):
                return BOTTOM.with_types(["builtins.bool"])
        if written and self.policy.predicate_guard_constraint(
                written, repo_defined=self._repo_defined(written)):
            return BOTTOM.with_types(["builtins.bool"])

        # sanitizers ----------------------------------------------------------
        sanitized: Set[str] = set()
        for name in canon_names:
            sanitized |= set(self.policy.sanitizer_cwes(
                name, receiver_types=receiver_types,
                repo_defined=self._repo_defined(name)))
        if sanitized:
            out = all_args
            if receiver is not None:
                out = out.join(receiver.taint_only())
            return out.sanitize(sanitized)

        # interprocedural -----------------------------------------------------
        if targets:
            return self._call_targets(node, targets, positional, keywords,
                                      receiver, all_args, frame)
        # alias gate: objects handed to an unmodeled callee escape the closed
        # world -- the callee may retain, alias, or mutate them, so their
        # classes lose TBAA pruning eligibility for the rest of the run.
        if any(not n.startswith("builtins.") and not self._repo_defined(n)
               for n in canon_names):
            escaping = list(positional) + list(keywords.values())
            if receiver is not None:
                escaping.append(receiver)
            for arg in escaping:
                self._escaped_classes |= {
                    o[4:] for o in arg.objs if o.startswith("cls:")}
        # supply-chain surface: record unresolved external calls for SCA ------
        if self.reporting:
            for name in canon_names:
                if "." in name and not name.startswith("builtins."):
                    self.external_calls.append((frame.info.fqn, name,
                                                frame.file, node.lineno))
        is_prop = False
        from_arg = 0
        for name in canon_names:
            if self.policy.is_propagator(name):
                is_prop = True
                from_arg = self.policy.propagator_from_arg(name)
                break
        if written and not is_prop and self.policy.is_propagator(written):
            is_prop = True
            from_arg = self.policy.propagator_from_arg(written)

        result_types = self.types.call_result_types(
            canon_names, receiver.types if receiver is not None else (),
            attr, callable_types)

        if is_prop:
            if from_arg is not None:
                prop_val = positional[from_arg] if 0 <= from_arg < len(positional) else BOTTOM
            else:
                prop_val = all_args
                if receiver is not None:
                    prop_val = prop_val.join(receiver.taint_only())
            return prop_val.taint_only().with_types(result_types)

        out = all_args
        if receiver is not None:
            out = out.join(receiver.taint_only())
        if "re.compile" in canon_names:
            pat_arg = positional[0] if positional else keywords.get("pattern")
            if pat_arg is not None and pat_arg.constants:
                out = out.with_constants(pat_arg.constants)
        return out.with_types(result_types)

    def _record_ffi_call(self, node: ast.Call, written: str,
                         positional: Sequence[Value],
                         keywords: Dict[str, Value],
                         canon_names: Set[str],
                         frame: Frame) -> Value:
        """Record and verify native calls using the actual Python callsite.

        Matching uses *both* the raw ``written`` dotted name (cheap exact check)
        and the resolved ``canon_names`` set (handles ``from ext import fn``,
        ``import ext as alias``, re-exports, etc.).

        Keyword arguments are merged into the positional vector using the C++
        binding's parameter order so that ``fn(cmd=tainted)`` is correctly
        detected.
        """
        if not written and not canon_names:
            return BOTTOM
        from .ffi_bridge import FFIBoundaryCall
        return_value = BOTTOM

        for module_name, function_name, cpp_analysis, cpp_parser in self.ffi_targets:
            ffi_fqn = f"{module_name}.{function_name}"
            # Check both the raw written name and all canonicalized names
            if written != ffi_fqn and written != function_name and ffi_fqn not in canon_names:
                # Also check bare function_name in canon_names for `from mod import fn`
                if not all(cn == ffi_fqn or cn.endswith(f".{function_name}") for cn in canon_names):
                    continue

            # Build a unified argument vector: positional first, then fill from keywords
            # using the C++ binding's parameter names for index resolution.
            fn_meta = cpp_analysis.functions.get(
                next((b.cpp_symbol for b in cpp_analysis.bindings
                      if b.python_name == function_name), ""), {})
            cpp_params = fn_meta.get("params", [])

            # Merge keyword args into positional slots
            all_args: list = list(positional)
            for kw_name, kw_value in keywords.items():
                if kw_name == "**":
                    if kw_value.is_tainted:
                        for idx in range(len(cpp_params)):
                            while len(all_args) <= idx:
                                all_args.append(BOTTOM)
                            all_args[idx] = all_args[idx].join(kw_value.taint_only())
                    continue
                if kw_name in cpp_params:
                    idx = cpp_params.index(kw_name)
                    while len(all_args) <= idx:
                        all_args.append(BOTTOM)
                    all_args[idx] = kw_value

            tainted_indices = tuple(
                i for i, value in enumerate(all_args) if value.is_tainted)
            if not tainted_indices:
                continue

            marks = tuple(
                fact.mark for i in tainted_indices
                for fact in all_args[i].facts)
            facts = [fact for i in tainted_indices
                     for fact in all_args[i].facts]
            sanitized = frozenset.intersection(
                *(fact.sanitized for fact in facts)) if facts else frozenset()

            boundary_call = FFIBoundaryCall(
                binding_id=f"FFI-{module_name}-{function_name}",
                module_name=module_name,
                function_name=function_name,
                python_file=frame.file,
                python_line=getattr(node, "lineno", 1),
                tainted_param_indices=tainted_indices,
                taint_marks=marks,
                sanitized_cwes=sanitized,
            )
            key = (boundary_call.python_file, boundary_call.python_line,
                   boundary_call.module_name, boundary_call.function_name,
                   boundary_call.tainted_param_indices)
            if any((call.python_file, call.python_line, call.module_name,
                    call.function_name, call.tainted_param_indices) == key
                   for call in self.ffi_boundary_calls):
                continue
            self.ffi_boundary_calls.append(boundary_call)
            # Isolate the native traversal per target: a malformed C++ analysis
            # for one binding must not abort verification of the others.
            try:
                result = cpp_parser.verify_ffi_reachability(
                    boundary_call, cpp_analysis)
            except Exception as exc:
                self.diagnostics.append(Diagnostic(
                    code="FFI_NATIVE_VERIFICATION_FAILED", severity="warning",
                    message="native FFI reachability check skipped after an error",
                    details={"target": ffi_fqn, "file": frame.file,
                             "error": type(exc).__name__}))
                continue
            if result is not None:
                self.ffi_results.append(result)
                self.ffi_verified_calls.append((boundary_call, result))
                if result.return_is_tainted:
                    return_value = return_value.join(tainted(TaintMark(
                        kind="ffi_return", file=frame.file,
                        line=getattr(node, "lineno", 1),
                        snippet=self._snippet(node))))
        return return_value

    @staticmethod
    def _is_builtin(canon_names: Set[str], written: str, name: str) -> bool:
        return f"builtins.{name}" in canon_names or (written == name and not canon_names - {name})

    def _resolve_callee(self, func: ast.expr, env: Env, frame: Frame,
                        receiver: Optional[Value]) -> Tuple[Set[str], Set[str]]:
        canon: Set[str] = set()
        targets: Set[str] = set()

        def consider(name: str) -> None:
            if not name:
                return
            canon.add(name)
            if (name in self.index.functions or name in self.index.classes
                    or name in self.lambdas):
                targets.add(name)

        if isinstance(func, ast.Name):
            local = env.get(func.id)
            if local is not None:
                for callable_fqn in local.callables:
                    consider(callable_fqn)
            consider(self.index.canonicalize(func.id, frame.module))
        elif isinstance(func, ast.Attribute):
            consider(self.index.canonicalize(dotted_name(func), frame.module))
            # The receiver parameter may be named anything (``def get(s, k)``),
            # so compare against the enclosing unit's declared receiver name.
            self_names = set(SELF_NAMES)
            if frame.info.self_name:
                self_names.add(frame.info.self_name)
            if isinstance(func.value, ast.Name) and func.value.id in self_names \
                    and frame.info.class_fqn:
                method = self.index.resolve_method(frame.info.class_fqn, func.attr)
                if method:
                    consider(method)
            if receiver is not None:
                for receiver_type in receiver.types:
                    consider(f"{receiver_type}.{func.attr}")
                for method in self.types.receiver_method_targets(receiver.types, func.attr):
                    consider(method)
                for obj in receiver.objs:
                    if obj.startswith("cls:"):
                        method = self.index.resolve_method(obj[4:], func.attr)
                        if method:
                            consider(method)
                for callable_fqn in receiver.callables:
                    fqn_candidate = f"{callable_fqn}.{func.attr}"
                    consider(fqn_candidate)
                    consider(self.index.canonicalize(fqn_candidate, frame.module))
                    if callable_fqn in self.index.modules:
                        mod_info = self.index.modules[callable_fqn]
                        if func.attr in mod_info.functions:
                            consider(mod_info.functions[func.attr])
                        if func.attr in mod_info.classes:
                            consider(mod_info.classes[func.attr])
                    method_cls = self.index.lookup_class(callable_fqn)
                    if method_cls is not None:
                        method = self.index.resolve_method(callable_fqn, func.attr)
                        if method:
                            consider(method)
        elif isinstance(func, (ast.Call, ast.Subscript)):
            inner = self._eval(func, env, frame)
            for callable_fqn in inner.callables:
                consider(callable_fqn)
        return canon, targets

    @staticmethod
    def _caller_arg_vector(info: FunctionInfo, positional: List[Value],
                           keywords: Dict[str, Value]) -> List[Value]:
        """Actual arguments indexed by the caller's positional convention.

        Summary parameter indices are resolved against this vector. Using the raw
        ``positional`` list dropped every argument passed by keyword: a
        keyword-only parameter has a caller index but no positional slot, so the
        index was out of range and the tainted return value was discarded.
        """
        names = info.caller_param_names
        vector: List[Value] = list(positional[:len(names)])
        while len(vector) < len(names):
            vector.append(BOTTOM)
        for key, value in keywords.items():
            if key == "**":
                continue
            if key in names:
                index = names.index(key)
                vector[index] = value.join(vector[index])
        # Extra positional arguments beyond the declared names (``*args``).
        if len(positional) > len(names):
            vector.extend(positional[len(names):])
        return vector

    def _call_targets(self, node: ast.Call, targets: Set[str],
                      positional: List[Value], keywords: Dict[str, Value],
                      receiver: Optional[Value], all_args: Value,
                      frame: Frame) -> Value:
        out = BOTTOM
        location = f"{frame.file}:{node.lineno}"
        for target in sorted(targets):
            if target in self.lambdas:
                out = out.join(self._apply_lambda(
                    target, positional, keywords, frame))
                continue
            class_info = self.index.lookup_class(target)
            if class_info is not None:
                instance = Value().with_objs([obj_class(target)]).with_types([target])
                init_fqn = self.index.resolve_method(target, "__init__")
                init_info = self.index.lookup_function(init_fqn) if init_fqn else None
                if init_info is not None:
                    self.callgraph.add_edge(frame.info.fqn, init_info.fqn)
                    self._bind_params(init_info, positional, keywords, instance,
                                      location)
                else:
                    # Implicitly generated __init__ (dataclass / pydantic /
                    # attrs / NamedTuple): the constructor arguments become
                    # instance fields, so record them in the heap.
                    self._bind_implicit_fields(target, instance, positional,
                                               keywords)
                out = out.join(instance)
                continue
            info = self.index.lookup_function(target)
            if info is None:
                continue
            self.callgraph.add_edge(frame.info.fqn, target)
            contract_honored = self._bind_params(info, positional, keywords,
                                                 receiver, location)
            if not contract_honored:
                # Annotation-contract violation: under the annotation-trust
                # policy this call cannot happen, so its bindings never reach
                # the callee summary.  Recall-safe result at THIS call site:
                # inherit the call's own argument taint (unknown-call
                # fallback) so a violating call cannot hide a real flow.
                out = out.join(all_args.add_hop(location))
                continue

            # Structured Function Summary application -------------------------
            struct_summary = self._function_summary(info)
            # Summary parameter indices use the caller's convention and cover
            # keyword arguments too, so resolve them against one merged vector.
            arg_vector = self._caller_arg_vector(info, positional, keywords)
            const_args = {}
            for i, arg_node in enumerate(node.args):
                ck = self._const_key(arg_node)
                if ck is not None:
                    const_args[i] = ck
            for kw in node.keywords:
                idx = info.caller_index(kw.arg) if kw.arg else None
                if idx is not None:
                    ck = self._const_key(kw.value)
                    if ck is not None:
                        const_args[idx] = ck

            # 1. Parameter / receiver mutation side effects
            for p_idx, field_map in struct_summary.param_mutations.items():
                if 0 <= p_idx < len(arg_vector) and arg_vector[p_idx].objs:
                    for attr_name, val_source_idx in field_map.items():
                        mutated_val = arg_vector[val_source_idx] if val_source_idx is not None and 0 <= val_source_idx < len(arg_vector) else BOTTOM
                        self._heap_write(arg_vector[p_idx].objs, attr_name, mutated_val, strong=(len(arg_vector[p_idx].objs) == 1))
            if receiver is not None and receiver.objs:
                for attr_name, val_source_idx in struct_summary.receiver_mutations.items():
                    mutated_val = arg_vector[val_source_idx] if val_source_idx is not None and 0 <= val_source_idx < len(arg_vector) else BOTTOM
                    self._heap_write(receiver.objs, attr_name, mutated_val, strong=(len(receiver.objs) == 1))

            # 2. Return value
            summary = self.returns_in.get((target, NO_CTX))
            if self._worklist_budget_exceeded:
                out = out.join(all_args.add_hop(location))
                continue
            if summary is not None:
                out_facts: Set[TaintFact] = set()
                pruned_params = set()
                for path in struct_summary.return_paths:
                    if path.source_param is not None and path.conditions:
                        for cond in path.conditions:
                            actual = const_args.get(cond.param_index)
                            if actual is not None and actual != cond.expected_value:
                                pruned_params.add(path.source_param)

                callee_params_in = self.params_in.get((target, NO_CTX), {})
                param_mark_to_idx: Dict[TaintMark, int] = {}
                # ``positional`` is caller-side, so ``self``/``cls`` must not
                # occupy an index here.
                caller_names = info.caller_param_names
                for idx, p_name in enumerate(caller_names):
                    p_val = callee_params_in.get(p_name)
                    if p_val and p_val.facts:
                        for pf in p_val.facts:
                            param_mark_to_idx[pf.mark] = idx

                for fact in summary.facts:
                    param_idx = None
                    if fact.mark in param_mark_to_idx:
                        param_idx = param_mark_to_idx[fact.mark]
                    elif fact.mark.kind.startswith("param:"):
                        p_name = fact.mark.kind[6:]
                        param_idx = info.caller_index(p_name)

                    if param_idx is not None:
                        if param_idx in pruned_params:
                            continue
                        if 0 <= param_idx < len(arg_vector) and arg_vector[param_idx].is_tainted:
                            for caller_fact in arg_vector[param_idx].facts:
                                out_facts.add(caller_fact.sanitize(fact.sanitized).add_hop(location))
                    else:
                        out_facts.add(fact.add_hop(location))
                computed_ret = Value(
                    facts=frozenset(out_facts),
                    objs=summary.objs,
                    callables=summary.callables,
                    types=summary.types,
                    urls=summary.urls,
                    constraints=summary.constraints,
                )
                out = out.join(computed_ret)
            elif struct_summary.return_paths:
                computed_ret = struct_summary.compute_return(arg_vector, const_args)
                out = out.join(computed_ret.add_hop(location))
            else:
                out = out.join(all_args.add_hop(location))
        return out

    def _apply_lambda(self, lambda_id: str, positional: List[Value],
                      keywords: Dict[str, Value], frame: Frame) -> Value:
        """Inline-evaluate a lambda body with the actual argument values.

        Lambdas have no entry in the symbol table, so instead of a summary
        we evaluate the body in a fresh environment. ``_lambda_stack``
        guards against self-referential lambdas (``f = lambda: f()``),
        keeping the evaluation well-founded.
        """
        entry = self.lambdas.get(lambda_id)
        if entry is None or lambda_id in self._lambda_stack:
            return BOTTOM
        node, _module = entry
        args = node.args
        names = [a.arg for a in list(getattr(args, "posonlyargs", []))
                 + list(args.args)]
        kwonly = [a.arg for a in args.kwonlyargs]
        env: Env = {}
        for index, value in enumerate(positional):
            if index < len(names):
                env[names[index]] = value
            elif args.vararg is not None:
                prev = env.get(args.vararg.arg, BOTTOM)
                env[args.vararg.arg] = self._pruned_join(args.vararg.arg, prev, value)
        for key, value in keywords.items():
            if key == "**":
                if args.kwarg is not None:
                    env[args.kwarg.arg] = self._pruned_join(args.kwarg.arg, env.get(args.kwarg.arg, BOTTOM), value)
                else:
                    for name in names + kwonly:
                        env[name] = self._pruned_join(name, env.get(name, BOTTOM), value)
            elif key in names or key in kwonly:
                env[key] = self._pruned_join(key, env.get(key, BOTTOM), value)
            elif args.kwarg is not None:
                env[args.kwarg.arg] = self._pruned_join(args.kwarg.arg, env.get(args.kwarg.arg, BOTTOM), value)
        for default in list(args.defaults) + [d for d in args.kw_defaults if d]:
            self._eval(default, env, frame)
        self._lambda_stack.add(lambda_id)
        try:
            return self._eval(node.body, env, frame)
        finally:
            self._lambda_stack.discard(lambda_id)

    def _bind_implicit_fields(self, class_fqn: str, instance: Value,
                              positional: List[Value],
                              keywords: Dict[str, Value]) -> None:
        """Write constructor arguments into the fields of *instance*.

        Used when a class declares no explicit ``__init__``. Positional
        arguments follow the declared field order; unknown names widen to
        the wildcard field so no taint is dropped.
        """
        objs = sorted(instance.objs)
        if not objs:
            return
        names = self.index.constructor_fields(class_fqn)
        for index, value in enumerate(positional):
            field_name = names[index] if index < len(names) else UNKNOWN_FIELD
            self._heap_write(objs, field_name, value)
        for key, value in keywords.items():
            field_name = UNKNOWN_FIELD if key == "**" else key
            self._heap_write(objs, field_name, value)

    def _bind_params(self, info: FunctionInfo, positional: List[Value],
                     keywords: Dict[str, Value], receiver: Optional[Value],
                     location: str) -> bool:
        """Accumulate one call site's bindings into the callee's params_out.

        Returns False when the call site *violates the callee's annotation
        contract* (TBAA annotation-boundary filtering): an argument whose
        objects are provably disjoint from the parameter's declared class.
        Under the annotation-trust policy such a call cannot happen, so its
        bindings must not reach the callee's summary -- accumulating them is
        exactly the T03/T04 fan-out FP.  The caller is responsible for a
        recall-safe result at the violating call site.
        """
        if self._call_violates_annotations(info, positional, keywords):
            return False
        store = self.params_out.setdefault((info.fqn, NO_CTX), {})

        def put(name: str, value: Optional[Value]) -> None:
            if not name or value is None:
                return
            if not (value.is_tainted or value.objs or value.callables or value.types):
                store.setdefault(name, BOTTOM)
                return
            store[name] = self._pruned_join(name, store.get(name, BOTTOM), value.add_hop(location))

        self_name = info.self_name
        if self_name and receiver is not None:
            put(self_name, receiver)
        names = list(info.positional)
        for i, value in enumerate(positional):
            if i < len(names):
                put(names[i], value)
            elif info.vararg:
                put(info.vararg, value)
        for key, value in keywords.items():
            if key == "**":
                if info.kwarg:
                    put(info.kwarg, value)
                else:
                    for name in names:
                        put(name, value)
            elif key in info.all_param_names:
                put(key, value)
            elif info.kwarg:
                put(info.kwarg, value)
        return True

    def _call_violates_annotations(self, info: FunctionInfo,
                                   positional: List[Value],
                                   keywords: Dict[str, Value]) -> bool:
        """TBAA contract boundary: True when any argument is provably
        disjoint from its parameter's declared class annotation.

        Only repo-defined class annotations are enforced -- builtin/scalar
        annotations (``str``, ``int``) have no hierarchy presence and must
        never flag anything.  Unannotated params impose no contract.
        """
        hierarchy = getattr(self, "_type_hierarchy", None)
        if not hierarchy:
            return False
        names = list(info.positional)
        for i, value in enumerate(positional):
            name = names[i] if i < len(names) else None
            if name and self._arg_violates_annotation(info, name, value, hierarchy):
                return True
        for key, value in keywords.items():
            if key != "**" and key in info.all_param_names \
                    and self._arg_violates_annotation(info, key, value, hierarchy):
                return True
        return False

    def _arg_violates_annotation(self, info: FunctionInfo, name: str,
                                 value: Value, hierarchy: TypeHierarchy) -> bool:
        if value is None or not value.objs:
            return False
        annotation = info.param_annotations.get(name, "")
        if not annotation:
            return False
        declared = self.types.annotation_types(annotation, info.module)
        declared = {t for t in declared if t in self.index.classes}
        if not declared:
            return False
        arg_classes = self._objs_classes(value.objs)
        if not arg_classes:
            return False
        return all(
            all(hierarchy.are_incompatible(cls, dt) for dt in declared)
            for cls in arg_classes
        )

    def _eval_getattr(self, node: ast.Call, env: Env, frame: Frame) -> Value:
        if len(node.args) >= 2:
            base_node = node.args[0]
            base_value = self._eval(base_node, env, frame)
            key_node = node.args[1]
            key_value = self._eval(key_node, env, frame)
            default_value = self._eval(node.args[2], env, frame) if len(node.args) > 2 else BOTTOM

            out = BOTTOM
            if key_value.constants:
                base_written = dotted_name(base_node)
                for name in key_value.constants:
                    callables: Set[str] = set()
                    if base_written:
                        canon = self.index.canonicalize(f"{base_written}.{name}",
                                                        frame.module)
                        if canon:
                            callables.add(canon)
                    for receiver_type in base_value.types:
                        callables.add(f"{receiver_type}.{name}")
                    for method in self.types.receiver_method_targets(base_value.types, name):
                        callables.add(method)
                    for obj in base_value.objs:
                        if obj.startswith("cls:"):
                            method = self.index.resolve_method(obj[4:], name)
                            if method:
                                callables.add(method)
                    for callable_fqn in base_value.callables:
                        if callable_fqn.count(".") < MAX_SYNTHETIC_ATTR_DEPTH:
                            callables.add(f"{callable_fqn}.{name}")
                        if callable_fqn in self.index.modules:
                            mod_info = self.index.modules[callable_fqn]
                            if name in mod_info.functions:
                                callables.add(mod_info.functions[name])
                            if name in mod_info.classes:
                                callables.add(mod_info.classes[name])
                        canon = self.index.canonicalize(f"{callable_fqn}.{name}", frame.module)
                        if canon and (callable_fqn.count(".") < MAX_SYNTHETIC_ATTR_DEPTH
                                      or canon in self.index.functions
                                      or canon in self.index.classes
                                      or canon in self.index.modules):
                            callables.add(canon)
                        method_cls = self.index.lookup_class(callable_fqn)
                        if method_cls is not None:
                            method = self.index.resolve_method(callable_fqn, name)
                            if method:
                                callables.add(method)
                    if callables:
                        out = out.with_callables(list(callables))
                    if base_value.objs:
                        field_val = self._heap_read(base_value.objs, name)
                        if not field_val.is_tainted and not field_val.objs and not field_val.callables and default_value != BOTTOM:
                            out = out.join(default_value)
                        else:
                            out = out.join(field_val)
                    else:
                        out = out.join(base_value.taint_only())
                    out = out.with_types(
                        self.frameworks.attribute_result_types(base_value.types, name))
            else:
                dynamic = base_value.taint_only()
                if base_value.objs:
                    dynamic = dynamic.join(self._heap_read(base_value.objs, UNKNOWN_FIELD))
                out = out.join(dynamic).join(default_value)
            return out
        return BOTTOM

    def _eval_setattr(self, node: ast.Call, env: Env, frame: Frame) -> None:
        if len(node.args) < 3:
            return
        base_node = node.args[0]
        base_value = self._eval(base_node, env, frame)
        value = self._eval(node.args[2], env, frame)
        key_node = node.args[1]
        key = key_node.value if isinstance(key_node, ast.Constant) and \
            isinstance(key_node.value, str) else UNKNOWN_FIELD
        objs, _env = self._objs_for_store(base_node, base_value, env, frame)
        self._heap_write(objs, key, value)

    # ------------------------------------------------------- persistent store
    def _persist_write(self, store: str, field_name: str, value: Value) -> None:
        """Durable-store write (monotone, survives across units/requests)."""
        if not (value.is_tainted or value.objs or value.callables or value.types):
            self.persist_out.setdefault((store, field_name), BOTTOM)
            return
        key = (store, field_name)
        self.persist_out[key] = value.join(self.persist_out.get(key))

    def _persist_read(self, store: str) -> Value:
        """Join everything ever written to this store (sound over-approximation)."""
        out = BOTTOM
        for (stored, _field), val in self.persist_out.items():
            if stored == store:
                out = out.join(val)
        return out

    def _persist_read_fields(self, store: str) -> Dict[str, Value]:
        out: Dict[str, Value] = {}
        for (stored, field_name), val in self.persist_out.items():
            if stored == store:
                out[field_name] = val.join(out.get(field_name))
        return out

    def _hydrate_model(self, store: str, model_fqn: str) -> Value:
        # Fetch path: hydrate the class-summary heap with stored fields so
        # that ``fetched.name`` reads hit persisted taint without falsely
        # polluting UNKNOWN_FIELD across clean fields.
        fields = self._persist_read_fields(store)
        if fields:
            if UNKNOWN_FIELD in fields:
                self._heap_write([obj_class(model_fqn)], UNKNOWN_FIELD, fields[UNKNOWN_FIELD])
            for field_name, field_value in fields.items():
                if field_name != UNKNOWN_FIELD:
                    self._heap_write([obj_class(model_fqn)], field_name, field_value)
        return self._persist_read(store)

    @staticmethod
    def _const_str(node: ast.AST) -> Optional[str]:
        return node.value if isinstance(node, ast.Constant) and \
            isinstance(node.value, str) else None

    def _storage_effect(self, node: ast.Call, func: ast.expr, attr: Optional[str],
                        receiver: Optional[Value], positional: List[Value],
                        keywords: Dict[str, Value], frame: Frame) -> Optional[Value]:
        """Model ORM/cache/queue persistence. Returns None when not a storage op."""
        if attr is None:
            return None

        # Django manager: <Model>.objects.create(...) / .get(...) / .filter(...)
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Attribute) \
                and func.value.attr == "objects":
            model_name = dotted_name(func.value.value)
            model_fqn = self.index.canonicalize(model_name, frame.module) if model_name else ""
            if model_fqn in self.index.classes:
                store = f"orm:{model_fqn}"
                if attr in DJANGO_MANAGER_METHODS:
                    for key, value in keywords.items():
                        self._persist_write(store, key if key != "**" else UNKNOWN_FIELD, value)
                    for value in positional:
                        self._persist_write(store, UNKNOWN_FIELD, value)
                    return Value().with_objs([obj_class(model_fqn)]) \
                        .with_types([model_fqn]).join(self._persist_read(store))
                if attr in DJANGO_QUERY_METHODS:
                    self._hydrate_model(store, model_fqn)
                    return Value().with_objs([obj_class(model_fqn)]) \
                        .with_types([model_fqn])

        # Django instance save(): flush the instance's tainted fields
        if attr == "save" and receiver is not None and receiver.types:
            wrote = False
            for type_name in receiver.types:
                if type_name in self.index.classes:
                    objs = receiver.objs or frozenset({obj_class(type_name)})
                    self._persist_write(f"orm:{type_name}", UNKNOWN_FIELD,
                                        self._heap_read(objs, UNKNOWN_FIELD).join(
                                            receiver.taint_only()))
                    wrote = True
            if wrote:
                return BOTTOM

        # SQLAlchemy writes: session.add(obj) / add_all / merge
        if attr in SQLALCHEMY_WRITE_METHODS and receiver is not None:
            wrote = False
            for value in positional:
                for type_name in value.types:
                    if type_name in self.index.classes:
                        self._persist_write(f"orm:{type_name}", UNKNOWN_FIELD,
                                            value.taint_only())
                        wrote = True
            if wrote:
                return BOTTOM

        # SQLAlchemy reads: session.query(Model)...first()/all()/one()
        if attr in SQLALCHEMY_QUERY_TERMINALS:
            model_fqn = self._query_model_of(func.value, frame)
            if model_fqn:
                self._hydrate_model(f"orm:{model_fqn}", model_fqn)
                return Value().with_objs([obj_class(model_fqn)]) \
                    .with_types([model_fqn])

        # Redis: typed receiver + constant key gives precise store cells
        if receiver is not None and receiver.types and \
                any("redis" in t for t in receiver.types):
            key = self._const_str(node.args[0]) if node.args else None
            store = f"redis:{key}" if key is not None else "redis:*"
            if attr in REDIS_WRITE_METHODS:
                value = positional[-1] if positional else BOTTOM
                self._persist_write(store, UNKNOWN_FIELD, value)
                return BOTTOM
            if attr in REDIS_READ_METHODS:
                out = self._persist_read(store) if key is not None else BOTTOM
                return out.join(self._persist_read("redis:*"))

        # Django cache framework: cache.set('k', user) -> cache.get('k'), often
        # across requests. Per-const-key store cells keep read('b') from seeing
        # write('a'); a non-constant key widens to the ``cache:*`` cell.
        recv_name = dotted_name(func.value) if isinstance(func, ast.Attribute) else ""
        is_cache_recv = (
            recv_name == "cache" or recv_name.endswith(".cache")
            or recv_name == "caches"
            or (receiver is not None and any(
                "cache" in t.lower() for t in receiver.types)))
        if is_cache_recv and attr in DJANGO_CACHE_WRITE_METHODS:
            if attr == "set_many":
                for v in positional[:1]:  # set_many(mapping): widen to '*'
                    self._persist_write("cache:*", UNKNOWN_FIELD, v)
                return BOTTOM
            key = self._const_str(node.args[0]) if node.args else None
            store = f"cache:{key}" if key is not None else "cache:*"
            val = positional[1] if len(positional) > 1 else BOTTOM
            self._persist_write(store, UNKNOWN_FIELD, val)
            if attr == "get_or_set":  # also reads the existing cell
                return self._persist_read(store).join(val)
            return BOTTOM
        if is_cache_recv and attr in DJANGO_CACHE_READ_METHODS:
            key = self._const_str(node.args[0]) if node.args else None
            if key is not None:
                return self._persist_read(f"cache:{key}").join(
                    self._persist_read("cache:*"))
            return self._persist_read("cache:*")

        # HTTP session, method form: request.session.get('k') / .setdefault /
        # .pop / .update. The idiomatic subscript form is handled in _assign and
        # _eval_subscript; both feed the same ``session:<key>`` store.
        sess_name = recv_name
        is_session_recv = sess_name == "session" or sess_name.endswith(".session")
        if is_session_recv and attr in SESSION_WRITE_METHODS:
            if attr == "setdefault":
                key = self._const_str(node.args[0]) if node.args else None
                store = f"session:{key}" if key is not None else "session:*"
                val = positional[1] if len(positional) > 1 else BOTTOM
                self._persist_write(store, UNKNOWN_FIELD, val)
                return self._persist_read(store).join(val)
            for v in positional[:1]:  # update(mapping): widen
                self._persist_write("session:*", UNKNOWN_FIELD, v)
            return BOTTOM
        if is_session_recv and attr in SESSION_READ_METHODS:
            key = self._const_str(node.args[0]) if node.args else None
            if key is not None:
                return self._persist_read(f"session:{key}").join(
                    self._persist_read("session:*"))
            return self._persist_read("session:*")
        return None

    def _session_store_key(self, sub_node: ast.AST) -> Optional[str]:
        """``session:<key>`` if *sub_node* is a ``*.session[...]`` subscript.

        Returns the per-key store cell for a constant key, ``session:*`` for a
        dynamic key, or None when the subscript is not an HTTP-session access.
        """
        if not isinstance(sub_node, ast.Subscript):
            return None
        base_name = dotted_name(sub_node.value)
        if not (base_name == "session" or base_name.endswith(".session")):
            return None
        key = self._const_key(sub_node.slice)
        return f"session:{key}" if key is not None else "session:*"

    def _query_model_of(self, node: ast.AST, frame: Frame) -> Optional[str]:
        """Find ``Model`` in a ``session.query(Model).filter(...).first()`` chain."""
        current: Optional[ast.AST] = node
        for _ in range(8):
            if current is None:
                return None
            if isinstance(current, ast.Call) and isinstance(current.func, ast.Attribute):
                if current.func.attr == "query" and current.args:
                    name = dotted_name(current.args[0])
                    fqn = self.index.canonicalize(name, frame.module) if name else ""
                    if fqn in self.index.classes:
                        return fqn
                current = current.func.value
            elif isinstance(current, ast.Attribute):
                current = current.value
            else:
                return None
        return None

    # -------------------------------------------------------------- celery
    def _celery_dispatch(self, node: ast.Call, attr: Optional[str],
                         receiver: Optional[Value], positional: List[Value],
                         env: Env, frame: Frame, canon_names: Set[str],
                         written: str) -> Optional[Value]:
        """Bind task payloads across the process boundary (delay/apply_async)."""
        if attr in CELERY_DISPATCH_ATTRS and receiver is not None and receiver.callables:
            targets = {c for c in receiver.callables if c in self.index.functions}
            if targets:
                args = positional
                if attr == "apply_async":
                    args_node = next((k.value for k in node.keywords if k.arg == "args"), None)
                    if isinstance(args_node, (ast.List, ast.Tuple)):
                        args = [self._eval(e, env, frame) for e in args_node.elts]
                self._call_targets(node, targets, args, {}, receiver,
                                   join_all(a.taint_only() for a in args), frame)
                return BOTTOM  # AsyncResult carries no direct value
        tail = (written or "").split(".")[-1]
        if tail == "send_task" or any(n.endswith(".send_task") for n in canon_names):
            name_node = node.args[0] if node.args else None
            task_name = name_node.value if isinstance(name_node, ast.Constant) and \
                isinstance(name_node.value, str) else None
            target = self.task_names.get(task_name or "")
            if target:
                args: List[Value] = []
                args_node = next((k.value for k in node.keywords if k.arg == "args"), None)
                if isinstance(args_node, (ast.List, ast.Tuple)):
                    args = [self._eval(e, env, frame) for e in args_node.elts]
                elif len(positional) > 1:
                    args = positional[1:]
                self._call_targets(node, {target}, args, {}, None,
                                   join_all(a.taint_only() for a in args), frame)
                return BOTTOM
        return None

    # ------------------------------------------------------------------ URLs
    @staticmethod
    def _ssrf_live_facts(value: Value, cwe: str) -> List[TaintFact]:
        """SSRF precision rule: host authority must be attacker-controllable.

        Path-only taint behind a literal host (``"https://api/" + name``) is
        not CWE-918. Values without any recognizable URL literal keep the
        recall-safe unknown verdict.
        """
        facts = list(value.live_facts(cwe))
        if not facts:
            return []
        if not value.urls:
            return facts
        if any(shape.ssrf_relevant for shape in value.urls):
            return facts
        return []

    @staticmethod
    def _binop_urls(node: ast.BinOp, left: Value, right: Value) -> Set[UrlShape]:
        shapes: Set[UrlShape] = set(left.urls) | set(right.urls)
        if isinstance(node.op, ast.Add) and isinstance(node.left, ast.Constant) \
                and isinstance(node.left.value, str):
            match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://(.*)$", node.left.value)
            if match:
                tail = match.group(2)
                if not any(sep in tail for sep in ("/", "?", "#")):
                    shapes.add(UrlShape(match.group(1),
                                        HOST_TAINTED if right.is_tainted else HOST_CONST))
                else:
                    shapes.add(UrlShape(match.group(1), HOST_CONST,
                                        path_tainted=right.is_tainted))
        return shapes

    @staticmethod
    def _joinedstr_urls(node: ast.JoinedStr, parts: List[Value]) -> Set[UrlShape]:
        shapes: Set[UrlShape] = set()
        prefix = ""
        scheme = ""
        authority_open = False
        for part, value in zip(node.values, parts):
            if isinstance(part, ast.Constant):
                prefix += str(part.value)
                match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://(.*)$", prefix)
                if match:
                    scheme = match.group(1)
                    authority_open = not any(sep in match.group(2) for sep in ("/", "?", "#"))
            else:
                if value.is_tainted:
                    if scheme and authority_open:
                        shapes.add(UrlShape(scheme, HOST_TAINTED))
                    elif scheme:
                        shapes.add(UrlShape(scheme, HOST_CONST, path_tainted=True))
                    else:
                        shapes.add(UrlShape("", HOST_UNKNOWN, path_tainted=True))
                shapes.update(value.urls)
        return shapes


    #: matches ``scheme://<host><terminator>`` where the host is fully present
    #: (a ``/``, ``?`` or ``#`` closes the authority) -- i.e. the host cannot be
    #: extended by whatever follows.
    _URL_HOST_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://([^/?#@\s]+)[/?#]")

    @classmethod
    def _const_prefix_has_full_host(cls, prefix: str) -> bool:
        """True once a constant string prefix pins the full ``scheme://host``.

        An ``@`` inside the authority (credentials/host confusion) or an unclosed
        authority (``https://`` with the host still to come) is NOT pinned.
        """
        return bool(cls._URL_HOST_RE.match(prefix))

    def _url_host_is_const(self, expr: ast.expr, frame: Frame, depth: int = 0) -> bool:
        """True if *expr* is a URL whose ``scheme://authority`` is compile-time
        constant, so an attacker cannot redirect the request to another host.

        Only the host authority must be fixed; a tainted path/query is fine (it
        is not SSRF). Anything whose host could carry a runtime component stays
        non-constant so the SSRF finding is kept (recall-safe).
        """
        if depth > 4 or expr is None:
            return False
        if isinstance(expr, ast.Constant):
            return isinstance(expr.value, str) and self._const_prefix_has_full_host(expr.value)
        if isinstance(expr, ast.JoinedStr):
            prefix = ""
            for v in expr.values:
                if isinstance(v, ast.Constant):
                    prefix += str(v.value)
                    if self._const_prefix_has_full_host(prefix):
                        return True
                else:
                    # a runtime piece reached before the authority closed:
                    # the host is (or is extended by) attacker data.
                    return self._const_prefix_has_full_host(prefix)
            return self._const_prefix_has_full_host(prefix)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            # host is pinned iff the left operand already contains the full host.
            return self._url_host_is_const(expr.left, frame, depth + 1)
        if isinstance(expr, ast.Name):
            binds = self._reaching_assignments(expr.id, frame)
            return bool(binds) and all(
                self._url_host_is_const(b, frame, depth + 1) for b in binds)
        return False

    def _ssrf_target_is_const_host(self, node: ast.Call, name: str,
                                   frame: Frame) -> bool:
        """True when the request's URL argument has a provably constant host."""
        url_idx = 1 if name.endswith(".request") else 0
        url_expr: Optional[ast.expr] = None
        if len(node.args) > url_idx:
            url_expr = node.args[url_idx]
        else:
            for kw in node.keywords:
                if kw.arg in ("url", "uri", "endpoint"):
                    url_expr = kw.value
                    break
        if url_expr is None:
            return False
        return self._url_host_is_const(url_expr, frame)

    # ------------------------------------------------------------------ sinks
    def _repo_defined(self, name: str) -> bool:
        """True when *name* resolves to a symbol defined in the analyzed repo.

        Library models are keyed by fully-qualified name but fall back to a bare
        tail (``secure_filename``, ``is_safe_url``, ``relative_to``). Without this
        check a repository symbol of the same name silently inherits the library's
        sanitizing semantics, which suppresses real findings.

        Both the canonical form (``app.is_safe_url``) and the written form
        (``is_safe_url``, which the guard lookup also tries) must be recognized,
        so bare names are matched against the set of repo-defined tails.
        """
        if not name:
            return False
        index = getattr(self, "index", None)
        if index is None:
            return False
        if name in index.functions or name in index.classes:
            return True
        tails = self._repo_tails()
        if "." not in name:
            return name in tails
        # ``Box.relative_to`` style: the owning class is repo-defined.
        owner, tail = name.rsplit(".", 1)
        if owner in index.classes:
            return True
        return name in tails or (owner.split(".")[-1] in index.classes
                                 and tail in tails)

    def _repo_tails(self) -> FrozenSet[str]:
        """Bare last segments of every function/class defined in the repo."""
        cached = getattr(self, "_repo_tails_cache", None)
        if cached is not None:
            return cached
        index = getattr(self, "index", None)
        tails: Set[str] = set()
        if index is not None:
            for fqn in list(index.functions) + list(index.classes):
                tails.add(fqn.rsplit(".", 1)[-1])
        cached = frozenset(tails)
        self._repo_tails_cache = cached
        return cached

    #: ``open``-family builtins whose first argument is a filesystem path.
    _OPENLIKE_TAILS = frozenset({"open"})

    def _reaching_assignments(self, name: str, frame: Frame) -> List[ast.expr]:
        """Best-effort RHS expressions bound to *name* in this unit / module.

        Flow-insensitive: collects every ``name = <expr>`` and
        ``with <expr> as name`` in the current function body and, as a fallback,
        the module top level (for module-level constants such as ``CACHE_PATH``).
        Used only to judge deserialization-path provenance, never to move taint.
        """
        out: List[ast.expr] = []
        seen_nodes = set()
        func_node = getattr(frame.info, "node", None)
        if func_node is not None and hasattr(func_node, "body"):
            for stmt in func_node.body:
                for n in ast.walk(stmt):
                    if id(n) in seen_nodes:
                        continue
                    seen_nodes.add(id(n))
                    if isinstance(n, ast.Assign):
                        for tgt in n.targets:
                            if isinstance(tgt, ast.Name) and tgt.id == name:
                                out.append(n.value)
                    elif isinstance(n, ast.withitem):
                        var = n.optional_vars
                        if isinstance(var, ast.Name) and var.id == name:
                            out.append(n.context_expr)
        mod = self.index.modules.get(frame.module)
        if mod is not None and getattr(mod, "tree", None) is not None:
            for stmt in mod.tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                for n in ast.walk(stmt):
                    if id(n) in seen_nodes:
                        continue
                    seen_nodes.add(id(n))
                    if isinstance(n, ast.Assign):
                        for tgt in n.targets:
                            if isinstance(tgt, ast.Name) and tgt.id == name:
                                out.append(n.value)
                    elif isinstance(n, ast.withitem):
                        var = n.optional_vars
                        if isinstance(var, ast.Name) and var.id == name:
                            out.append(n.context_expr)
        return out

    def _path_expr_is_const(self, expr: ast.expr, frame: Frame,
                            depth: int = 0) -> bool:
        """True if *expr* is a compile-time-constant filesystem path.

        Literal strings, f-strings / ``+`` concatenations of literals, and
        ``os.path.join`` of literals all count. A bare ``Name`` is resolved one
        step through its reaching assignments (bounded depth). Anything with a
        genuine runtime component stays non-constant so the finding is kept.
        """
        if depth > 4 or expr is None:
            return False
        if isinstance(expr, ast.Constant):
            return isinstance(expr.value, str)
        if isinstance(expr, ast.JoinedStr):
            return all(
                (isinstance(v, ast.Constant) and isinstance(v.value, str))
                or (isinstance(v, ast.FormattedValue) and self._path_expr_is_const(v.value, frame, depth + 1))
                for v in expr.values
            )
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            return (self._path_expr_is_const(expr.left, frame, depth + 1) and
                    self._path_expr_is_const(expr.right, frame, depth + 1))
        if isinstance(expr, ast.Call):
            if dotted_name(expr.func) in ("os.path.join", "posixpath.join",
                                          "ntpath.join"):
                return bool(expr.args) and all(
                    self._path_expr_is_const(a, frame, depth + 1)
                    for a in expr.args)
            return False
        if isinstance(expr, ast.Name):
            binds = self._reaching_assignments(expr.id, frame)
            return bool(binds) and all(
                self._path_expr_is_const(b, frame, depth + 1) for b in binds)
        return False

    #: SQLAlchemy Query methods that execute a raw SQL text fragment passed
    #: positionally.  These are ONLY injection sinks when the argument is a raw
    #: SQL *string* built by formatting/concatenation -- an ORM column
    #: expression (``Model.col == x``) or a bound parameter is parameterized and
    #: safe, so the raw-string guard below is what keeps precision.
    _SQLA_FRAGMENT_METHODS = frozenset({
        "filter", "having", "group_by", "order_by", "distinct",
    })
    #: ``sqlalchemy.text`` wrappers -- ``text("..." + x)`` is raw SQL.
    _SQLA_TEXT_TAILS = frozenset({"text"})

    def _is_raw_sql_string_expr(self, expr: ast.expr, frame: Frame,
                                depth: int = 0) -> bool:
        """True if *expr* is a raw SQL string built by formatting/concatenation.

        Recognises literals, f-strings, ``+``/``%`` string ops, ``.format(...)``,
        and ``text(<such expr>)`` wrappers, resolving a single-assignment
        variable through its reaching assignment.  A bare tainted variable
        (``text(param)``), an ORM expression, or a bound parameter is NOT raw
        SQL -- matching semgrep's avoid-sqlalchemy-text ground truth.
        """
        if depth > 5 or expr is None:
            return False
        if isinstance(expr, ast.Constant):
            return isinstance(expr.value, str)
        if isinstance(expr, ast.JoinedStr):
            return True
        if isinstance(expr, ast.BinOp):
            if isinstance(expr.op, ast.Add):
                return (self._is_raw_sql_string_expr(expr.left, frame, depth + 1) or
                        self._is_raw_sql_string_expr(expr.right, frame, depth + 1))
            if isinstance(expr.op, ast.Mod):  # "... %s ..." % x
                return self._is_raw_sql_string_expr(expr.left, frame, depth + 1)
            return False
        if isinstance(expr, ast.Call):
            func = expr.func
            if isinstance(func, ast.Attribute) and func.attr == "format":
                return self._is_raw_sql_string_expr(func.value, frame, depth + 1)
            if dotted_name(func).rsplit(".", 1)[-1] in self._SQLA_TEXT_TAILS:
                return bool(expr.args) and self._is_raw_sql_string_expr(
                    expr.args[0], frame, depth + 1)
            return False
        if isinstance(expr, ast.Name):
            seen: Dict[int, ast.expr] = {}
            for b in self._reaching_assignments(expr.id, frame):
                seen[id(b)] = b
            return any(self._is_raw_sql_string_expr(b, frame, depth + 1)
                       for b in seen.values())
        return False

    def _sql_expr_is_const(self, expr: ast.expr, frame: Frame,
                           depth: int = 0) -> bool:
        """True if *expr* provably evaluates to a compile-time constant.

        Covers the string forms that appear in query construction: literals,
        all-literal f-strings, ``+``/``%`` of constants, ``.format`` with only
        constant fields, an empty ``()`` interpolation tuple, and a variable
        whose every reaching assignment is itself constant. Anything with a
        runtime component (a parameter, a call, an attribute) is NOT constant.
        """
        if depth > 6 or expr is None:
            return False
        if isinstance(expr, ast.Constant):
            return True
        if isinstance(expr, (ast.Tuple, ast.List)):
            return all(self._sql_expr_is_const(e, frame, depth + 1) for e in expr.elts)
        if isinstance(expr, ast.JoinedStr):
            return all(
                isinstance(v, ast.Constant)
                or (isinstance(v, ast.FormattedValue)
                    and self._sql_expr_is_const(v.value, frame, depth + 1))
                for v in expr.values)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
            return (self._sql_expr_is_const(expr.left, frame, depth + 1)
                    and self._sql_expr_is_const(expr.right, frame, depth + 1))
        if (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
                and expr.func.attr == "format"):
            return (self._sql_expr_is_const(expr.func.value, frame, depth + 1)
                    and all(self._sql_expr_is_const(a, frame, depth + 1) for a in expr.args)
                    and all(self._sql_expr_is_const(k.value, frame, depth + 1) for k in expr.keywords))
        if isinstance(expr, ast.Name):
            binds = self._reaching_assignments(expr.id, frame)
            seen = {id(b): b for b in binds}
            return bool(seen) and all(
                self._sql_expr_is_const(b, frame, depth + 1) for b in seen.values())
        return False

    @staticmethod
    def _concat_has_str_literal(expr: ast.expr, depth: int = 0) -> bool:
        """True if a ``+`` tree contains a string literal (so it is SQL text,
        not numeric addition)."""
        if depth > 6 or expr is None:
            return False
        if isinstance(expr, ast.Constant):
            return isinstance(expr.value, str)
        if isinstance(expr, ast.JoinedStr):
            return True
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            return (CrossModuleTaintEngine._concat_has_str_literal(expr.left, depth + 1)
                    or CrossModuleTaintEngine._concat_has_str_literal(expr.right, depth + 1))
        return False

    def _is_dynamic_sql(self, expr: ast.expr, frame: Frame, depth: int = 0) -> bool:
        """True if *expr* is a SQL string built with a runtime (non-constant) part.

        This is the source-agnostic SQL-injection signal used for raw
        ``cursor.execute(...)``: a query assembled by concatenation, ``%``
        formatting, ``str.format`` or an f-string that carries any value not
        provable as a compile-time constant. A fully constant query (a literal,
        or ``"... WHERE x=%s"`` with parameters passed separately) is NOT
        flagged, matching the parameterized-query safe idiom.
        """
        if depth > 6 or expr is None:
            return False
        if isinstance(expr, ast.Constant):
            return False  # literal SQL, safe
        if isinstance(expr, ast.JoinedStr):
            return any(
                isinstance(v, ast.FormattedValue)
                and not self._sql_expr_is_const(v.value, frame)
                for v in expr.values)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            return (self._concat_has_str_literal(expr)
                    and not self._sql_expr_is_const(expr, frame))
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mod):
            left_is_fmt = (
                (isinstance(expr.left, ast.Constant) and isinstance(expr.left.value, str))
                or isinstance(expr.left, ast.JoinedStr))
            if not left_is_fmt:
                return self._is_dynamic_sql(expr.left, frame, depth + 1)
            return not self._sql_expr_is_const(expr.right, frame)
        if (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute)
                and expr.func.attr == "format"):
            recv = expr.func.value
            if (isinstance(recv, ast.Call)
                    and dotted_name(recv.func).rsplit(".", 1)[-1] == "SQL"):
                # ``sql.SQL("... {} ...").format(sql.Identifier(x), ...)`` is the
                # psycopg2 safe-composition API, not str.format: identifiers and
                # literals are properly quoted. Not injection.
                return False
            return (any(not self._sql_expr_is_const(a, frame) for a in expr.args)
                    or any(not self._sql_expr_is_const(k.value, frame) for k in expr.keywords))
        if isinstance(expr, ast.Name):
            binds = self._reaching_assignments(expr.id, frame)
            seen = {id(b): b for b in binds}
            return any(self._is_dynamic_sql(b, frame, depth + 1) for b in seen.values())
        return False

    def _deser_is_hygiene(self, sink_name: str, arg: Optional[ast.expr],
                          arg_value: Value, frame: Frame) -> bool:
        """Classify a non-literal deserialization as low-signal *hygiene*.

        A finding is hygiene (safe to suppress in bounty mode) only when the
        payload is *not* tainted **and** the underlying file path is provably a
        fixed local resource -- the trusted internal cache/state/model case. A
        tainted payload, or a path with any runtime/attacker-influenced
        component, stays high-confidence.
        """
        if arg is None or arg_value.is_tainted:
            return False
        if sink_name == "shelve.open":
            path_exprs: List[ast.expr] = [arg]
        else:  # pickle.load(handle) -- resolve the handle to its open() path
            handles = self._reaching_assignments(arg.id, frame) \
                if isinstance(arg, ast.Name) else [arg]
            path_exprs = []
            for h in handles:
                if isinstance(h, ast.Call) and dotted_name(h.func).rsplit(
                        ".", 1)[-1] in self._OPENLIKE_TAILS and h.args:
                    path_exprs.append(h.args[0])
        if not path_exprs:
            return False  # opaque provenance -> keep as high-confidence
        return all(self._path_expr_is_const(p, frame) for p in path_exprs)

    _YAML_SAFE_LOADERS = frozenset({
        "SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader",
    })

    def _resolves_to_safe_yaml_loader(self, expr: ast.expr, frame: Frame,
                                      depth: int = 0) -> bool:
        """True if *expr* resolves to a known-safe PyYAML loader."""
        if depth > 4 or expr is None:
            return False
        tail = dotted_name(expr).rsplit(".", 1)[-1]
        if tail in self._YAML_SAFE_LOADERS:
            return True
        if isinstance(expr, ast.Name):
            binds = self._reaching_assignments(expr.id, frame)
            return bool(binds) and all(
                self._resolves_to_safe_yaml_loader(b, frame, depth + 1)
                for b in binds
            )
        return False

    def _check_sinks(self, node: ast.Call, canon_names: Set[str],
                     positional: List[Value], keywords: Dict[str, Value],
                     receiver: Optional[Value], frame: Frame) -> None:
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        receiver_name = dotted_name(node.func.value) if isinstance(node.func, ast.Attribute) else ""
        receiver_types = receiver.types if receiver is not None else frozenset()
        for name in sorted(canon_names):
            # A repository-defined function is never itself a sink: its body is
            # analyzed separately and the real sink is reported there. This is
            # what makes bare-name policy sinks (open, FileResponse, eval) safe
            # to match on the trailing segment without over-matching user code.
            if name in self.index.functions or name in self.index.classes:
                continue
            for spec in self.policy.match_sinks(
                    name, receiver_types=receiver_types,
                    receiver_name=receiver_name, method=method):
                if (spec.cwe == "CWE-89" and method in self._SQLA_FRAGMENT_METHODS
                        and not (node.args and self._is_raw_sql_string_expr(
                            node.args[0], frame))):
                    # A SQLAlchemy .filter/.having/... is only injectable when
                    # handed a raw SQL string; an ORM expression / bound param /
                    # constant is safe. Keeps these common ORM methods precise.
                    continue
                if (spec.cwe == "CWE-89" and method == "exec"
                        and not (node.args and self._is_raw_sql_string_expr(
                            node.args[0], frame))):
                    # SQLModel ``session.exec(select(M).where(...))`` hands over
                    # an ORM expression, which is parameterized. Only a raw SQL
                    # string -- ``session.exec(text(f"... {x}"))`` -- is
                    # injectable. Non-constant input alone is not injection.
                    continue
                if spec.cwe == "CWE-502" and (name.endswith(("yaml.load", "yaml.load_all")) or method in ("load", "load_all")):
                    loader_kw = next((kw for kw in node.keywords if kw.arg in ("Loader", "loader")), None)
                    loader_val = loader_kw.value if loader_kw is not None else (node.args[1] if len(node.args) > 1 else None)
                    if loader_val is not None and self._resolves_to_safe_yaml_loader(loader_val, frame):
                        continue
                if spec.cwe == "CWE-78":
                    exec_idx = self._process_exec_danger_positions(node, name, frame)
                    if exec_idx is not None:
                        # os.exec*/os.spawn*/os.posix_spawn*: only the program
                        # path (and, for a shell/interpreter program, the
                        # following argv) can turn taint into code execution.
                        live_vals = [positional[i] for i in sorted(exec_idx)
                                     if 0 <= i < len(positional)]
                        self._report_tainted(spec, name, node, live_vals, frame)
                        continue
                if spec.cwe == "CWE-78" and self._is_argv_list_without_shell(node, name, frame):
                    # ``subprocess.run(["ping", ip])`` with no ``shell=True`` runs
                    # ``ip`` as a separate argv element, never through a shell, so
                    # it is not OS command injection.  Only the string form (or a
                    # tainted argv[0] under ``shell=True``) is a live CWE-78 sink.
                    continue
                if name in ("numpy.load", "torch.load",
                            "transformers.AutoTokenizer.from_pretrained"):
                    if not HardenedParameterSensitivityValidator.is_sink_actually_dangerous(
                            node, name,
                            is_arg_tainted_fn=lambda expr: not isinstance(expr, ast.Constant)):
                        continue
                values = self._dangerous_values(spec, positional, keywords, receiver, fqn=name)
                live: List[TaintFact] = []
                if spec.cwe == "CWE-502" and name in ("pickle.load", "shelve.open"):
                    # Deserialization from a non-literal file handle / path is
                    # reported even without a tracked taint source: the payload
                    # bytes are opaque to the analysis (``pickle.load(fh)``).
                    # Payload-form ``pickle.loads(...)`` stays taint-only, and a
                    # literal handle stays clean.
                    handle = node.args[0] if node.args else None
                    if handle is not None and not isinstance(handle, ast.Constant):
                        arg_value = positional[0] if positional else BOTTOM
                        # Tier by payload/path provenance: a fixed local file
                        # (trusted cache/state/model) is emitted as a low-signal
                        # *hygiene* source that the bounty pipeline suppresses,
                        # while a tainted or dynamically-pathed load stays
                        # high-confidence. The finding is emitted either way, so
                        # recall (and the T6.0 polygon) is unchanged.
                        deser_kind = ("nonliteral_deserialization_hygiene"
                                      if self._deser_is_hygiene(
                                          name, handle, arg_value, frame)
                                      else "nonliteral_deserialization")
                        live.append(TaintFact(TaintMark(
                            kind=deser_kind, file=frame.file,
                            line=node.lineno, snippet=self._snippet(node))))
                if (spec.cwe == "CWE-89"
                        and method in ("execute", "executemany", "executescript")
                        and node.args
                        and self._is_dynamic_sql(node.args[0], frame)):
                    # A query string built by concatenation / ``%`` / ``.format``
                    # / an f-string with a runtime component reaching
                    # ``cursor.execute`` is SQL injection regardless of whether a
                    # taint source has been pinned -- the classic raw-SQL signal.
                    # A fully constant query (a literal, or parameters passed
                    # separately) is not flagged. Deduped against any taint-based
                    # finding on the same sink by _record_finding.
                    live.append(TaintFact(TaintMark(
                        kind="dynamic_sql_construction", file=frame.file,
                        line=node.lineno, snippet=self._snippet(node))))
                if (spec.cwe == "CWE-89"
                        and method in ("query", "execute_query")
                        and node.args
                        and not self._sql_expr_is_const(node.args[0], frame)):
                    # ``graph.query(<non-constant cypher>)`` on a graph-DB client
                    # is Cypher/graph-query injection -- the modern RAG pattern
                    # where an LLM-generated query string reaches the graph
                    # (langchain ``self.graph.query(generated_cypher)``). A
                    # constant query stays clean; the graph-receiver gate is
                    # enforced in policy.match_sinks so this only fires for a
                    # graph-shaped receiver.
                    live.append(TaintFact(TaintMark(
                        kind="graph_query_injection", file=frame.file,
                        line=node.lineno, snippet=self._snippet(node))))
                if (spec.cwe == "CWE-94" and node.args
                        and isinstance(node.func, ast.Name)
                        and node.func.id in ("eval", "exec")
                        and self._is_dynamic_sql(node.args[0], frame)):
                    # ``eval``/``exec`` whose argument is a *dynamically built*
                    # string -- an f-string / concatenation / ``%`` / ``.format``
                    # with a runtime component (``exec(f"result = {query}")``) --
                    # is arbitrary code execution regardless of a pinned source:
                    # interpolating a value into code is the RCE pattern itself.
                    # A bare variable/param (``eval(src)``) is NOT flagged here --
                    # it may be constant at its call sites, so it is left to the
                    # taint path -- and ``model.eval()`` / ``ast.literal_eval`` /
                    # a ``.eval`` method are excluded by the bare-Name guard and
                    # the REAL_EVAL_SINKS policy. (``_is_dynamic_sql`` is a
                    # general dynamic-string-construction test despite its name.)
                    live.append(TaintFact(TaintMark(
                        kind="dynamic_code_execution", file=frame.file,
                        line=node.lineno, snippet=self._snippet(node))))
                reg = self.frameworks.registry if hasattr(self.frameworks, "registry") else None
                for value in values:
                    if spec.safe_keyword_values and self._safe_sink_configuration(
                            node, spec.safe_keyword_values):
                        continue
                    if spec.suppress_if_capabilities:
                        if any(value.has_capability(cap, reg) for cap in spec.suppress_if_capabilities):
                            continue
                    if spec.requires_capabilities:
                        if any(not value.has_capability(cap, reg) for cap in spec.requires_capabilities):
                            continue

                    if spec.cwe == "CWE-601":
                        if value.has_constraint("REDIRECT_TARGET_HOST_ALLOWED") or value.has_constraint("URL_HOST_VALIDATED"):
                            continue
                        if value.urls and all(s.host == HOST_CONST for s in value.urls):
                            continue
                        live.extend(value.live_facts(spec.cwe))
                    elif spec.cwe == "CWE-918":
                        if value.has_constraint("SSRF_DESTINATION_ALLOWLISTED"):
                            continue
                        if self._ssrf_target_is_const_host(node, name, frame):
                            # scheme://host is a compile-time constant: only the
                            # path/query is tainted, so the attacker cannot point
                            # the request at another host. Not SSRF. (Guards
                            # against inherited/polluted url shapes.)
                            continue
                        if value.urls and any(s.host == HOST_VALIDATED for s in value.urls) and not value.has_constraint("SSRF_DESTINATION_ALLOWLISTED"):
                            live.extend(value.live_facts(spec.cwe))
                        else:
                            live.extend(self._ssrf_live_facts(value, spec.cwe))
                    elif spec.cwe == "CWE-22":
                        if value.has_constraint("PATH_IN_ALLOWLIST") or value.has_constraint("PATH_TRAVERSAL_SANITIZED"):
                            continue
                        # Explicit PIL Image open model: proven in-memory stream objects (e.g. UploadedFile, BytesIO)
                        # cannot cause arbitrary filesystem path traversal.
                        is_pil_image_open = name in ("PIL.Image.open", "PIL.ImageFile.open") or \
                                            (name == "Image.open" and (receiver is None or any("PIL" in t for t in receiver.types))) or \
                                            (name.endswith(".open") and receiver is not None and any("PIL" in t or t == "PIL.Image" for t in receiver.types))
                        if is_pil_image_open and value.is_proven_file_like():
                            continue
                        live.extend(value.live_facts(spec.cwe))
                    else:
                        live.extend(value.live_facts(spec.cwe))
                if spec.safe_keyword_values and spec.configuration_sink and self._safe_sink_configuration(
                        node, spec.safe_keyword_values):
                    continue
                if spec.configuration_sink and getattr(spec, "requires_pinned_revision", False):
                    if self._is_unpinned_remote_weight_load(node, keywords, positional):
                        live.append(TaintFact(TaintMark(
                            kind="unpinned_model_weights", file=frame.file,
                            line=node.lineno, snippet=self._snippet(node))))
                elif spec.configuration_sink and getattr(spec, "unsafe_keyword_values", None):
                    if self._unsafe_sink_configuration(node, spec.unsafe_keyword_values):
                        live.append(TaintFact(TaintMark(
                            kind="unsafe_configuration", file=frame.file,
                            line=node.lineno, snippet=self._snippet(node))))
                    elif (name in ("jinja2.Environment", "jinja2.environment.Environment")
                          and any(kw.arg == "loader" for kw in node.keywords)
                          and not any(kw.arg == "autoescape" for kw in node.keywords)):
                        live.append(TaintFact(TaintMark(
                            kind="unsafe_configuration", file=frame.file,
                            line=node.lineno, snippet=self._snippet(node))))
                elif spec.configuration_sink and spec.safe_keyword_values and not self._safe_sink_configuration(
                        node, spec.safe_keyword_values):
                    live.append(TaintFact(TaintMark(
                        kind="unsafe_configuration", file=frame.file,
                        line=node.lineno, snippet=self._snippet(node))))
                elif spec.configuration_sink and not spec.safe_keyword_values and not getattr(spec, "unsafe_keyword_values", None):
                    live.append(TaintFact(TaintMark(
                        kind="unsafe_configuration", file=frame.file,
                        line=node.lineno, snippet=self._snippet(node))))
                if live:
                    self._record_finding(spec.cwe, spec.severity, name, node,
                                         live, frame)

    def _is_unpinned_remote_weight_load(self, node: ast.Call,
                                         keywords: Optional[Dict[str, Value]] = None,
                                         positional: Optional[List[Value]] = None) -> bool:
        """True if loading a remote ML model without a pinned commit revision or SHA256 integrity hash."""
        model_id = None
        if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            model_id = node.args[0].value.strip()
        elif positional and positional[0].constants:
            for c in positional[0].constants:
                if isinstance(c, str):
                    model_id = c.strip()
                    break

        if not model_id:
            for kw in node.keywords:
                if kw.arg in ("pretrained_model_name_or_path", "pretrained_model_name",
                              "model_name_or_path", "model_name", "model_id", "model",
                              "repo_id", "model_name_or_path_or_dict") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    model_id = kw.value.value.strip()
                    break

        if not model_id and keywords:
            for k in ("pretrained_model_name_or_path", "pretrained_model_name",
                      "model_name_or_path", "model_name", "model_id", "model",
                      "repo_id", "model_name_or_path_or_dict"):
                if k in keywords and keywords[k].constants:
                    for c in keywords[k].constants:
                        if isinstance(c, str):
                            model_id = c.strip()
                            break
                    if model_id:
                        break

        # Check in **kwargs dict literal or heap
        if not model_id and keywords and "**" in keywords and keywords["**"].objs:
            for k in ("pretrained_model_name_or_path", "pretrained_model_name",
                      "model_name_or_path", "model_name", "model_id", "model", "repo_id"):
                val = self._heap_read(keywords["**"].objs, k)
                if val.constants:
                    for c in val.constants:
                        if isinstance(c, str):
                            model_id = c.strip()
                            break
                    if model_id:
                        break

        if not model_id:
            for kw in node.keywords:
                if kw.arg is None and isinstance(kw.value, ast.Dict):
                    for k_node, v_node in zip(kw.value.keys, kw.value.values):
                        if isinstance(k_node, ast.Constant) and k_node.value in (
                            "pretrained_model_name_or_path", "pretrained_model_name",
                            "model_name_or_path", "model_name", "model_id", "model", "repo_id"
                        ) and isinstance(v_node, ast.Constant) and isinstance(v_node.value, str):
                            model_id = v_node.value.strip()
                            break

        if not model_id:
            return False

        if model_id.startswith(("/", "./", "../", "\\", "~")):
            return False
        if os.path.isabs(model_id) or (len(model_id) >= 2 and model_id[1] == ":"):
            return False

        # If timm.create_model is called with pretrained=False / 0, it does not download weights
        if len(node.args) > 1 and isinstance(node.args[1], ast.Constant) and node.args[1].value in (False, 0, None):
            return False
        if positional and len(positional) > 1:
            if any(c in (False, 0, "False", "0", None) for c in positional[1].constants):
                return False
        for kw in node.keywords:
            if kw.arg == "pretrained":
                if isinstance(kw.value, ast.Constant) and kw.value.value in (False, 0, None):
                    return False
        if keywords and "pretrained" in keywords:
            if any(c in (False, 0, "False", "0", None) for c in keywords["pretrained"].constants):
                return False

        # Check local_files_only flag
        for kw in node.keywords:
            if kw.arg == "local_files_only":
                if isinstance(kw.value, ast.Constant) and kw.value.value in (True, 1):
                    return False
        if keywords and "local_files_only" in keywords:
            if any(c in (True, 1, "True", "1") for c in keywords["local_files_only"].constants):
                return False

        # Check for SHA256 / integrity / checksum hash keyword
        hash_keys = ("sha256", "checksum", "integrity_hash", "model_hash", "digest", "expected_sha256")
        for kw in node.keywords:
            if kw.arg in hash_keys:
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str) and kw.value.value.strip():
                    return False
            if kw.arg is None and isinstance(kw.value, ast.Dict):
                for k_node, v_node in zip(kw.value.keys, kw.value.values):
                    if isinstance(k_node, ast.Constant) and k_node.value in hash_keys and isinstance(v_node, ast.Constant) and isinstance(v_node.value, str) and v_node.value.strip():
                        return False
        if keywords:
            for k in hash_keys:
                if k in keywords and any(isinstance(c, str) and c.strip() for c in keywords[k].constants):
                    return False
            if "**" in keywords and keywords["**"].objs:
                for k in hash_keys:
                    val = self._heap_read(keywords["**"].objs, k)
                    if any(isinstance(c, str) and c.strip() for c in val.constants):
                        return False

        # Check for revision / commit hash keyword
        rev_keys = ("revision", "commit_hash", "git_ref")
        rev_vals = []
        for kw in node.keywords:
            if kw.arg in rev_keys:
                if isinstance(kw.value, ast.Constant):
                    if kw.value.value is None or isinstance(kw.value.value, bool):
                        return True
                    rev_vals.append(str(kw.value.value).strip())
                else:
                    return True
            elif kw.arg is None and isinstance(kw.value, ast.Dict):
                for k_node, v_node in zip(kw.value.keys, kw.value.values):
                    if isinstance(k_node, ast.Constant) and k_node.value in rev_keys:
                        if isinstance(v_node, ast.Constant):
                            if v_node.value is None or isinstance(v_node.value, bool):
                                return True
                            rev_vals.append(str(v_node.value).strip())
                        else:
                            return True

        if keywords:
            for k in rev_keys:
                if k in keywords:
                    if keywords[k].constants:
                        for c in keywords[k].constants:
                            if c is None or isinstance(c, bool):
                                return True
                            rev_vals.append(str(c).strip())
                    else:
                        return True
            if "**" in keywords and keywords["**"].objs:
                for k in rev_keys:
                    val = self._heap_read(keywords["**"].objs, k)
                    if val.constants:
                        for c in val.constants:
                            if c is None or isinstance(c, bool):
                                return True
                            rev_vals.append(str(c).strip())

        if not rev_vals:
            return True

        for val in rev_vals:
            if not val or val.lower() in ("main", "master", "latest", "head", "trunk", "default", "dev", "develop", "none", "nightly", "staging", "prod", "production", "test"):
                return True
            # Pinned commit revision or hash must be a hexadecimal commit hash (length 7 to 64)
            if not (7 <= len(val) <= 64 and all(c in "0123456789abcdefABCDEF" for c in val)):
                return True
        return False

    @staticmethod
    def _safe_sink_configuration(node: ast.Call,
                                  safe_values: Dict[str, Tuple[str, ...]]) -> bool:
        """Return true when every modeled safety flag is a literal safe value or safe filter."""
        for keyword, allowed in safe_values.items():
            actual = next((kw.value for kw in node.keywords if kw.arg == keyword), None)
            if actual is None:
                return False
            if isinstance(actual, ast.Constant):
                if repr(actual.value) in allowed or str(actual.value) in allowed:
                    continue
                return False
            attr_name = dotted_name(actual)
            if attr_name and attr_name in ("tarfile.data_filter", "data_filter", "tarfile.tar_filter"):
                continue
            return False
        return True

    @staticmethod
    def _unsafe_sink_configuration(node: ast.Call,
                                   unsafe_values: Dict[str, Tuple[str, ...]]) -> bool:
        """Return true when any modeled keyword, positional index, or dotted dict-literal matches an unsafe literal."""
        for keyword, forbidden in unsafe_values.items():
            if keyword.isdigit():
                pos_idx = int(keyword)
                actual = node.args[pos_idx] if pos_idx < len(node.args) else None
            elif "." in keyword:
                top_key, sub_key = keyword.split(".", 1)
                top_expr = next((kw.value for kw in node.keywords if kw.arg == top_key), None)
                actual = None
                if isinstance(top_expr, ast.Dict):
                    for k_node, v_node in zip(top_expr.keys, top_expr.values):
                        if isinstance(k_node, ast.Constant) and str(k_node.value) == sub_key:
                            actual = v_node
                            break
                elif isinstance(top_expr, ast.Call) and dotted_name(top_expr.func) == "dict":
                    actual = next((kw.value for kw in top_expr.keywords if kw.arg == sub_key), None)
            else:
                actual = next((kw.value for kw in node.keywords if kw.arg == keyword), None)
            if isinstance(actual, ast.Constant):
                if repr(actual.value) in forbidden or str(actual.value) in forbidden:
                    return True
                if isinstance(actual.value, str):
                    lowered_forbidden = {f.strip("'\"").lower() for f in forbidden}
                    if actual.value.strip().lower() in lowered_forbidden:
                        return True
        return False

    @staticmethod
    def _dangerous_values(spec, positional: List[Value],
                          keywords: Dict[str, Value],
                          receiver: Optional[Value],
                          fqn: str = "") -> List[Value]:
        values: List[Value] = []
        dangerous_args = spec.dangerous_args
        # Django ORM sink-argument precision. ``QuerySet.extra`` and
        # ``Manager.raw`` are injectable ONLY through their raw-SQL-fragment
        # arguments; user data passed via ``params=[...]`` / ``select_params``
        # is parameterized by the driver, and a receiver tainted by a prior safe
        # ``.filter(field=user)`` is not SQL. Restrict the dangerous values to
        # the SQL-string arguments so parameterized use is not a false positive.
        tail = fqn.rsplit(".", 1)[-1] if fqn else ""
        if spec.cwe == "CWE-89" and tail in ("extra", "raw"):
            if tail == "extra":
                sql_kw = ("where", "select", "tables", "order_by")
                return [keywords[k] for k in sql_kw if k in keywords]
            picked = []
            if positional:
                picked.append(positional[0])  # raw(sql, params=None)
            for k in ("raw_query", "sql", "query"):
                if k in keywords:
                    picked.append(keywords[k])
            return picked
        # The DBAPI / SQLAlchemy execute family takes the statement first and
        # the *bound parameters* second: ``cursor.execute(sql, params)``,
        # ``session.execute(text(q), parameters)``, ``executemany(sql, seq)``.
        # Only the statement can carry injection -- values in the parameter
        # argument are bound by the driver. Found on chainlit
        # ``data/sql_alchemy.py:85``, where a configured ``user_thread_limit``
        # reaching ``parameters={"limit": ...}`` of a constant query was
        # reported as SQL injection. Dynamic construction of the statement
        # itself is untouched and still reported.
        if spec.cwe == "CWE-89" and tail in ("execute", "executemany",
                                             "executescript", "exec"):
            picked = []
            if positional:
                picked.append(positional[0])
            for k in ("statement", "sql", "query"):
                if k in keywords:
                    picked.append(keywords[k])
            if picked:
                return picked
        # Centralized fallback for multi-argument client methods if not in policy
        if spec.cwe == "CWE-918":
            if fqn in ("requests.request", "httpx.request", "Session.request", "requests.Session.request", "aiohttp.ClientSession.request") or fqn.endswith(".request"):
                dangerous_args = (1,)
            elif not dangerous_args:
                dangerous_args = (0,)

        if dangerous_args:
            values.extend(positional[i] for i in dangerous_args
                          if 0 <= i < len(positional))
        elif not spec.configuration_sink:
            values.extend(positional)
        if spec.dangerous_keywords:
            values.extend(keywords[key] for key in spec.dangerous_keywords
                          if key in keywords)
        elif not spec.dangerous_args and not spec.configuration_sink:
            values.extend(v for k, v in keywords.items()
                          if k not in ("shell", "timeout", "check", "capture_output",
                                       "encoding", "mode", "stdout", "stderr"))
        if spec.receiver_dangerous and receiver is not None:
            values.append(receiver)
        return values

    #: subprocess entry points whose shell interpretation is controlled by the
    #: ``shell=`` keyword (unlike ``os.system``/``os.popen``, which always shell).
    _SUBPROCESS_EXEC_TAILS = frozenset({
        "run", "call", "check_call", "check_output", "Popen",
    })
    #: A constant ``argv[0]`` that is itself a shell or interpreter re-opens the
    #: injection channel through a later argument (``bash -c <x>``, ``python
    #: <file>``), so the argv-list form is NOT safe for these programs.
    _SHELL_OR_INTERPRETER = frozenset({
        "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "ash",
        "python", "python2", "python3", "perl", "ruby", "node", "nodejs",
        "php", "awk", "gawk", "env", "xargs", "Rscript", "lua", "tclsh",
    })
    #: Flags that make a program execute a following argument as code/command.
    _CODE_ARG_FLAGS = frozenset({"-c", "-e", "--command", "-command", "-Command"})
    #: ...of which these carry code only when the argv invokes an interpreter.
    _INTERPRETER_ONLY_CODE_FLAGS = frozenset({"-e"})

    @staticmethod
    def _is_shell_true(node: ast.Call) -> bool:
        for kw in node.keywords:
            if kw.arg == "shell":
                v = kw.value
                if isinstance(v, ast.Constant):
                    return bool(v.value)
                # non-literal shell= -> assume it may be True (stay sound)
                return True
        return False

    def _argv_list_elts(self, arg0: ast.expr, frame: Frame) -> Optional[List[ast.expr]]:
        """Return the argv element nodes if *arg0* is (or resolves to) a single
        literal list/tuple, else None.

        A bare ``Name`` is resolved through its reaching assignments so the very
        common ``cmd = ["gcloud", ...]; subprocess.run(cmd)`` shape is analysed
        with the same constness rule as an inline list; a name with multiple or
        non-list bindings stays unknown (return None) so its taint still flows.
        """
        if isinstance(arg0, (ast.List, ast.Tuple)):
            return list(arg0.elts)
        if isinstance(arg0, ast.BinOp) and isinstance(arg0.op, ast.Add):
            left_elts = self._argv_list_elts(arg0.left, frame)
            if left_elts is not None:
                right_elts = self._argv_list_elts(arg0.right, frame)
                if right_elts is not None:
                    return left_elts + right_elts
                return left_elts + [arg0.right]
        if isinstance(arg0, ast.Name):
            # dedupe by node identity: _reaching_assignments walks both the
            # function body and the enclosing module, so a single assignment
            # inside the function is reported twice (same AST node).
            seen: Dict[int, ast.expr] = {}
            for b in self._reaching_assignments(arg0.id, frame):
                seen[id(b)] = b
            uniq = list(seen.values())
            if len(uniq) == 1 and isinstance(uniq[0], (ast.List, ast.Tuple)):
                return list(uniq[0].elts)
            if len(uniq) == 1 and isinstance(uniq[0], ast.BinOp) and isinstance(uniq[0].op, ast.Add):
                return self._argv_list_elts(uniq[0], frame)
        return None

    #: ``os.exec*``/``os.spawn*`` families, mapped to the index of their
    #: *program path* argument.  ``spawn*`` takes a leading ``mode`` argument,
    #: which shifts every following position by one.
    _OS_EXEC_PROG_INDEX = {
        "execl": 0, "execle": 0, "execlp": 0, "execlpe": 0,
        "execv": 0, "execve": 0, "execvp": 0, "execvpe": 0,
        "posix_spawn": 0, "posix_spawnp": 0,
        "spawnl": 1, "spawnle": 1, "spawnlp": 1, "spawnlpe": 1,
        "spawnv": 1, "spawnve": 1, "spawnvp": 1, "spawnvpe": 1,
    }
    #: ``*v*`` variants take argv as a single list argument right after the
    #: program; ``*l*`` variants spread argv over the remaining positionals.
    _OS_EXEC_VECTOR_FORMS = frozenset({
        "execv", "execve", "execvp", "execvpe", "posix_spawn", "posix_spawnp",
        "spawnv", "spawnve", "spawnvp", "spawnvpe",
    })

    def _const_program_basename(self, expr: ast.expr,
                                frame: Frame) -> Optional[str]:
        """Basename of *expr* if it is (or resolves to) a constant program path."""
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return expr.value.replace("\\", "/").rsplit("/", 1)[-1]
        if isinstance(expr, ast.Name):
            seen: Dict[int, ast.expr] = {}
            for b in self._reaching_assignments(expr.id, frame):
                seen[id(b)] = b
            uniq = list(seen.values())
            if len(uniq) == 1:
                return self._const_program_basename(uniq[0], frame)
        return None

    def _process_exec_danger_positions(
            self, node: ast.Call, name: str,
            frame: Frame) -> Optional[Set[int]]:
        """Dangerous argument positions of an ``os.exec*``/``os.spawn*``/``asyncio`` call.

        Returns ``None`` when *name* is not one of these process-replacement
        entry points (the caller then falls through to the generic handling).
        """
        tail = name.rsplit(".", 1)[-1]

        # asyncio process execution
        if tail in ("create_subprocess_shell", "subprocess_shell"):
            cmd_i = 0 if tail == "create_subprocess_shell" else 1
            return {cmd_i} if len(node.args) > cmd_i else set()

        if tail in ("create_subprocess_exec", "subprocess_exec"):
            prog_i = 0 if tail == "create_subprocess_exec" else 1
            if len(node.args) <= prog_i:
                return set()
            arg = node.args[prog_i]
            elts = self._argv_list_elts(arg, frame)
            if elts is not None:
                if not elts:
                    return set()
                prog = self._const_program_basename(elts[0], frame)
                if prog is None or prog in self._SHELL_OR_INTERPRETER:
                    return {prog_i}
                return set()
            prog = self._const_program_basename(arg, frame)
            if prog is None:
                return {prog_i}
            if prog not in self._SHELL_OR_INTERPRETER:
                return set()
            return set(range(prog_i + 1, len(node.args)))

        if tail not in self._OS_EXEC_PROG_INDEX:
            return None
        if name != tail and not name.endswith("os." + tail):
            return None  # a look-alike method on some other object
        prog_i = self._OS_EXEC_PROG_INDEX[tail]
        if len(node.args) <= prog_i:
            return set()
        dangerous = {prog_i}
        prog = self._const_program_basename(node.args[prog_i], frame)
        if prog is None:
            # dynamic program: the path itself is the injection channel; argv
            # is only argument injection, so keep it out.
            return dangerous
        if prog not in self._SHELL_OR_INTERPRETER:
            # fixed, non-shell binary: argv elements are passed verbatim.
            return set()
        # shell/interpreter: argv carries the command/code.
        if tail in self._OS_EXEC_VECTOR_FORMS:
            argv_i = prog_i + 1
            if argv_i < len(node.args):
                dangerous.add(argv_i)
        else:
            dangerous.update(range(prog_i + 1, len(node.args)))
        return dangerous

    def _report_tainted(self, spec, name: str, node: ast.Call,
                        values: Sequence[Value], frame: Frame) -> None:
        """Emit a finding if any of *values* carries live taint for the CWE."""
        live: List[TaintFact] = []
        for value in values:
            live.extend(value.live_facts(spec.cwe))
        if live:
            self._record_finding(spec.cwe, spec.severity, name, node, live, frame)

    def _is_argv_list_without_shell(self, node: ast.Call, name: str,
                                    frame: Frame) -> bool:
        """True for ``subprocess.<exec>([<const-prog>, ...])`` without ``shell=True``.

        The list/tuple argv form passes each element as a separate argument, so
        tainted data in ``argv[1:]`` is not shell-interpreted -- not command
        injection.  BUT a tainted ``argv[0]`` lets the attacker choose which
        program runs, which *is* command execution, so we require ``argv[0]`` to
        be a constant (a fixed program name), and that program must not be a
        shell/interpreter (``bash -c``, ``python <file>``) nor be handed a
        ``-c``-style code flag.  The argv list may be inline or held in a
        single-assignment variable (see :meth:`_argv_list_elts`).
        """
        tail = name.rsplit(".", 1)[-1]
        if "subprocess" not in name or tail not in self._SUBPROCESS_EXEC_TAILS:
            return False
        if not node.args:
            return False
        elts = self._argv_list_elts(node.args[0], frame)
        if not elts or not isinstance(elts[0], ast.Constant):
            return False  # empty argv, or a dynamic program name (argv[0])
        prog = str(elts[0].value).replace("\\", "/").rsplit("/", 1)[-1]
        if prog in self._SHELL_OR_INTERPRETER:
            return False  # bash -c <x>, python <file>: argv[1:] is code/command
        # ``-e`` is code only for an interpreter (``perl -e``, ``ruby -e``);
        # for anything else it is an ordinary flag -- ``["git", "cat-file",
        # "-e", <ref>]`` merely asks whether an object exists (found on crewai
        # scripts/docs/freeze_historical_versions.py). ``-c`` stays dangerous
        # unconditionally: besides ``sh -c`` / ``python -c`` it is also
        # ``git -c core.pager=<command>``, which executes.
        has_interpreter = any(
            isinstance(e, ast.Constant)
            and str(e.value).replace("\\", "/").rsplit("/", 1)[-1] in self._SHELL_OR_INTERPRETER
            for e in elts[1:])
        for e in elts[1:]:
            if not isinstance(e, ast.Constant):
                continue
            flag = str(e.value)
            if flag in self._INTERPRETER_ONLY_CODE_FLAGS and not has_interpreter:
                continue
            if flag in self._CODE_ARG_FLAGS:
                return False  # e.g. ["uv", "run", "python", "-c", <tainted>]
        return True

    def _record_finding(self, cwe: str, severity: str, sink_name: str,
                        node: ast.Call, facts: Sequence[TaintFact],
                        frame: Frame) -> None:
        key = (frame.file, node.lineno, getattr(node, "col_offset", 0), cwe)
        facts = tuple(set(facts) | self._finding_facts.get(key, set()))
        self._finding_facts[key] = set(facts)
        # A synthetic source is evidence of a candidate, never a proof of input
        # control. Keep independent real paths even when a heuristic fired first.
        heuristic_kinds = {
            "dynamic_sql_construction", "dynamic_code_execution",
            "graph_query_injection", "nonliteral_deserialization",
            "nonliteral_deserialization_hygiene", "TOP",
        }
        def evidence_kind(item):
            kind = item.mark.kind
            if kind in heuristic_kinds:
                return "syntactic_heuristic"
            if kind in {"unsafe_configuration", "unpinned_model_weights"}:
                return "unsafe_configuration"
            if kind.startswith("param:"):
                return "library_precondition"
            return "taint_flow"
        order = {"taint_flow": 0, "library_precondition": 1,
                 "unsafe_configuration": 2, "syntactic_heuristic": 3}
        facts = sorted(facts, key=lambda f: (order[evidence_kind(f)],
                       f.mark.file, f.mark.line, f.mark.kind, f.hops))
        fact = facts[0]
        kinds = {evidence_kind(f) for f in facts}
        tier = ("strict" if "taint_flow" in kinds else
                "conditional" if "library_precondition" in kinds else "audit")
        evidence = [{"kind": evidence_kind(f), "source_kind": f.mark.kind,
                     "file": f.mark.file, "line": f.mark.line,
                     "hops": list(f.hops)} for f in facts]
        source_node = TaintNode(
            node_id=f"src_{fact.mark.file}_{fact.mark.line}",
            node_type=TaintNodeType.TAINT_SOURCE,
            symbol_name=fact.mark.kind,
            file_path=fact.mark.file,
            line_no=fact.mark.line,
            code_snippet=fact.mark.snippet,
        )
        sink_node = TaintNode(
            node_id=f"sink_{frame.file}_{node.lineno}",
            node_type=TaintNodeType.SINK,
            symbol_name=sink_name,
            file_path=frame.file,
            line_no=node.lineno,
            code_snippet=self._snippet(node),
            col_no=getattr(node, "col_offset", 0),
            end_line_no=getattr(node, "end_lineno", node.lineno),
            end_col_no=getattr(node, "end_col_offset", getattr(node, "col_offset", 0)),
        )
        path: List[Dict] = [{
            "step": 1,
            "location": f"{fact.mark.file}:{fact.mark.line}",
            "node": fact.mark.kind,
            "kind": "SOURCE",
        }]
        for hop in fact.hops:
            path.append({"step": len(path) + 1, "location": hop,
                         "node": "call", "kind": "PROPAGATION"})
        path.append({"step": len(path) + 1,
                     "location": f"{frame.file}:{node.lineno}",
                     "node": sink_name, "kind": "SINK"})
        category = ("unsafe_configuration" if any(
            item.mark.kind == "unsafe_configuration" for item in facts)
                    else "dataflow_vulnerability")
        finding = TaintFinding(
            finding_id=f"TAINT-PY-{len(self._findings) + 1:03d}",
            cwe=cwe, severity=severity,
            source_node=source_node, sink_node=sink_node, taint_path=path,
            category=category, tier=tier, evidence=evidence,
        )
        position = self._finding_positions.get(key)
        if position is None:
            self._finding_positions[key] = len(self._findings)
            self._findings.append(finding)
        else:
            finding.finding_id = self._findings[position].finding_id
            self._findings[position] = finding

    _REDOS_FUNCS = frozenset({
        "re.match", "re.search", "re.fullmatch", "re.findall",
        "re.finditer", "re.split", "re.sub", "re.subn",
    })
    _REDOS_METHODS = frozenset({
        "match", "search", "fullmatch", "findall",
        "finditer", "split", "sub", "subn",
    })
    _TAINTED_PRNG_SINKS = frozenset({
        "random.random", "random.randint", "random.randrange", "random.uniform",
        "random.choice", "random.choices", "random.sample", "random.getrandbits",
    })

    def _check_redos_and_rng_sinks(self, node: ast.Call, canon_names: Set[str],
                                   positional: List[Value], keywords: Dict[str, Value],
                                   receiver: Optional[Value], attr: Optional[str],
                                   frame: Frame) -> None:
        """Detect ReDoS evaluation on catastrophic literals and tainted-seed RNG use."""
        matched_redos = next((n for n in canon_names if n in self._REDOS_FUNCS), None)
        if matched_redos:
            pat_val = positional[0] if positional else keywords.get("pattern")
            if matched_redos in ("re.sub", "re.subn"):
                target_val = positional[2] if len(positional) >= 3 else keywords.get("string")
            else:
                target_val = positional[1] if len(positional) >= 2 else keywords.get("string")
            if pat_val and any(isinstance(c, str) and is_catastrophic_regex(c) for c in pat_val.constants):
                if target_val is not None:
                    live = target_val.live_facts("CWE-1333")
                    if live:
                        self._record_finding("CWE-1333", "HIGH", matched_redos, node, live, frame)
        elif receiver is not None and "re.Pattern" in receiver.types and attr in self._REDOS_METHODS:
            if attr in ("sub", "subn"):
                target_val = positional[1] if len(positional) >= 2 else keywords.get("string")
            else:
                target_val = positional[0] if positional else keywords.get("string")
            if any(isinstance(c, str) and is_catastrophic_regex(c) for c in receiver.constants):
                if target_val is not None:
                    live = target_val.live_facts("CWE-1333")
                    if live:
                        self._record_finding("CWE-1333", "HIGH", f"re.Pattern.{attr}", node, live, frame)

        matched_rng = next((n for n in canon_names if n in self._TAINTED_PRNG_SINKS), None)
        if matched_rng and frame.module in self._tainted_rng_modules:
            facts = self._tainted_rng_modules[frame.module]
            if facts:
                self._record_finding("CWE-330", "MEDIUM", matched_rng, node, facts, frame)

    def _record_module_ast_finding(self, file_path: str, cwe: str, severity: str,
                                   symbol_name: str, source_kind: str, category: str,
                                   tier: str, evidence_kind: str,
                                   line: int, col: int, end_line: int, end_col: int,
                                   snippet: str, dedup_id: str = "",
                                   extra_evidence: Optional[Dict[str, Any]] = None) -> None:
        key = (file_path, line, col, cwe, dedup_id) if dedup_id else (file_path, line, col, cwe)
        if key in self._finding_positions:
            return
        source_node = TaintNode(
            node_id=f"src_{file_path}_{line}",
            node_type=TaintNodeType.TAINT_SOURCE,
            symbol_name=symbol_name,
            file_path=file_path,
            line_no=line,
            code_snippet=snippet,
            col_no=col,
            end_line_no=end_line,
            end_col_no=end_col,
        )
        sink_node = TaintNode(
            node_id=f"sink_{file_path}_{line}",
            node_type=TaintNodeType.SINK,
            symbol_name=symbol_name,
            file_path=file_path,
            line_no=line,
            code_snippet=snippet,
            col_no=col,
            end_line_no=end_line,
            end_col_no=end_col,
        )
        ev_item: Dict[str, Any] = {
            "kind": evidence_kind,
            "source_kind": source_kind,
            "file": file_path,
            "line": line,
            "hops": [],
        }
        if extra_evidence:
            ev_item.update(extra_evidence)
        finding = TaintFinding(
            finding_id=f"TAINT-PY-{len(self._findings) + 1:03d}",
            cwe=cwe,
            severity=severity,
            source_node=source_node,
            sink_node=sink_node,
            taint_path=[{
                "step": 1,
                "location": f"{file_path}:{line}",
                "node": symbol_name,
                "kind": "SINK",
            }],
            category=category,
            tier=tier,
            evidence=[ev_item],
        )
        self._finding_positions[key] = len(self._findings)
        self._findings.append(finding)

    def _scan_module_secrets(self, info: FunctionInfo) -> None:
        """Emit deduplicated strict CWE-798 findings for hardcoded AST secrets."""
        if not isinstance(info.node, ast.Module):
            return
        mod = self.index.modules.get(info.module) if self.index else None
        source = mod.source if mod and mod.source else None
        for match in scan_module_secrets(info.node, source=source):
            self._record_module_ast_finding(
                info.file, "CWE-798", match.severity,
                f"hardcoded_secret:{match.rule_id}", match.rule_id,
                "hardcoded_secret", "strict", "hardcoded_secret",
                match.line, match.col, match.end_line, match.end_col,
                match.snippet,
                dedup_id=f"{match.rule_id}:{match.offset}",
                extra_evidence={"secret_digest": match.token_digest} if match.token_digest else None,
            )

    def _scan_module_framework_checks(self, info: FunctionInfo) -> None:
        """Emit deduplicated audit findings for high-precision framework checks."""
        if not isinstance(info.node, ast.Module):
            return
        for match in scan_module_framework_checks(info.node):
            self._record_module_ast_finding(
                info.file, match.cwe, match.severity,
                match.rule_id, match.rule_id,
                "unsafe_configuration", "audit", "unsafe_configuration",
                match.line, match.col, match.end_line, match.end_col,
                match.snippet,
            )

    # ---------------------------------------------------------------- sources
    def _source_mark(self, written: str, canon: str, node: ast.AST,
                     frame: Frame) -> Optional[TaintMark]:
        for candidate in (written, canon):
            if not candidate:
                continue
            hit = self.policy.is_source_expression(candidate)
            if hit:
                return TaintMark(kind=hit, file=frame.file,
                                 line=getattr(node, "lineno", 0),
                                 snippet=self._snippet(node))
            for prefix in self.policy.source_prefixes:
                if candidate.endswith("." + prefix) or \
                        f".{prefix}." in f".{candidate}.":
                    return TaintMark(kind=prefix, file=frame.file,
                                     line=getattr(node, "lineno", 0),
                                     snippet=self._snippet(node))
        return None

    @staticmethod
    def _snippet(node: ast.AST, limit: int = 160) -> str:
        try:
            text = ast.unparse(node)
        except Exception:
            return ""
        text = redact_secrets_in_text(text)
        return text if len(text) <= limit else text[: limit - 3] + "..."

    # ------------------------------------------------------------ diagnostics
    def stats(self) -> Dict[str, object]:
        return {
            **self.completeness(),
            "index": self.index.stats(),
            "aiohttp_route_parameters": self.types.aiohttp_annotation_counts(),
            "parse_errors": dict(self.index.parse_errors),
            "parse_error_count": len(self.index.parse_errors),
            "rounds_used": self.rounds_used,
            "converged": self.converged,
            "max_rounds": self.max_rounds,
            "max_loop_iterations": self.max_loop_iterations,
            "diagnostics": self.diagnostics_as_dicts(),
            "unstable_units": list(self.unstable_units),
            "heap_cells": len(self.heap_in),
            "call_edges": sum(len(v) for v in self.callgraph.edges.values()),
            "summaries": len(self.returns_in),
            "persistent_cells": len(self.persist_in),
            "external_calls": len(self.external_calls),
            "celery_tasks": len(self.task_names),
        }
