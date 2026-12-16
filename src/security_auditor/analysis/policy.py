"""Policy resolution for T6.0.

Fixes three concrete unsoundness/imprecision bugs found in the T5.0 audit:

1. ``_detect_sanitizers_in_ast`` used ``san in func_name`` substring matching,
   so ``print(...)`` matched the ``int`` sanitizer for CWE-78 (only saved by a
   hard-coded special case) and any function whose name *contained* ``escape``
   or ``basename`` silently neutralized findings.
2. Sink matching accepted a bare last segment (``bare_func == sink_fn``), so a
   user-defined ``def open(...)`` or ``obj.raw(...)`` matched a sink.
3. Sanitizers were matched on the *written* name, not the canonical FQN, so
   ``from shlex import quote as q; q(x)`` was missed.

T6.0 matches on the **canonical fully-qualified name** produced by the symbol
resolver, with an explicit allow-list for legitimate bare/attribute forms.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import (Any, Dict, FrozenSet, Iterable, List, Optional, Sequence,
                    Set, Tuple)

import yaml

from .frameworks import DEFAULT_FRAMEWORKS

# ----------------------------------------------------------------- constants

BENIGN_SINKS: FrozenSet[str] = frozenset({
    "print", "builtins.print", "sys.stdout.write", "sys.stderr.write",
    "logger.info", "logger.debug", "logger.error", "logger.warn",
    "logger.warning", "logger.exception", "logger.critical",
    "logging.info", "logging.debug", "logging.error", "logging.warning",
    "logging.exception", "logging.critical",
})

# Canonical sanitizer FQN -> CWEs neutralized.
SANITIZER_TABLE: Dict[str, FrozenSet[str]] = {
    # command injection
    "shlex.quote": frozenset({"CWE-78"}),
    "pipes.quote": frozenset({"CWE-78"}),
    "shlex.split": frozenset({"CWE-78"}),
    # numeric coercion neutralizes shell / sql / path metacharacters
    "builtins.int": frozenset({"CWE-78", "CWE-89", "CWE-22", "CWE-94"}),
    "builtins.float": frozenset({"CWE-78", "CWE-89", "CWE-22", "CWE-94"}),
    "builtins.bool": frozenset({"CWE-78", "CWE-89", "CWE-22", "CWE-94"}),
    "uuid.UUID": frozenset({"CWE-78", "CWE-89", "CWE-22", "CWE-94", "CWE-611"}),
    # path traversal
    "os.path.basename": frozenset({"CWE-22"}),
    "posixpath.basename": frozenset({"CWE-22"}),
    "ntpath.basename": frozenset({"CWE-22"}),
    "os.path.commonpath": frozenset({"CWE-22"}),
    "posixpath.commonpath": frozenset({"CWE-22"}),
    "ntpath.commonpath": frozenset({"CWE-22"}),
    "werkzeug.utils.secure_filename": frozenset({"CWE-22"}),
    "secure_filename": frozenset({"CWE-22"}),
    "security_auditor.runtime.safe_join": frozenset({"CWE-22"}),
    # xss
    "html.escape": frozenset({"CWE-79"}),
    "cgi.escape": frozenset({"CWE-79"}),
    "markupsafe.escape": frozenset({"CWE-79"}),
    "django.utils.html.escape": frozenset({"CWE-79"}),
    "bleach.clean": frozenset({"CWE-79"}),
    # deserialization
    "json.loads": frozenset({"CWE-502"}),
    "yaml.safe_load": frozenset({"CWE-502"}),
    "yaml.safe_load_all": frozenset({"CWE-502"}),
    "ast.literal_eval": frozenset({"CWE-502", "CWE-94"}),
    # regex injection / ReDoS: escaping the pattern makes it literal
    "re.escape": frozenset({"CWE-1333"}),
    # open redirect: Django's reverse()/resolve_url resolve a *named* route to
    # an internal path -- they cannot emit an attacker-controlled host, so a
    # value that has passed through them is not an open-redirect target.
    "django.urls.reverse": frozenset({"CWE-601"}),
    "django.urls.base.reverse": frozenset({"CWE-601"}),
    "django.core.urlresolvers.reverse": frozenset({"CWE-601"}),
    "rest_framework.reverse.reverse": frozenset({"CWE-601"}),
    "django.shortcuts.resolve_url": frozenset({"CWE-601"}),
    "flask.url_for": frozenset({"CWE-601"}),
}

# CWE-94 code-execution sinks that are the *real* dangerous ``eval``. The bare
# ``eval`` entry of the code_execution rule tail-matches every ``*.eval`` -- most
# damagingly ``model.eval()`` (a Torch mode switch) and ``mlx.core.eval`` /
# ``mx.eval`` (tensor-graph evaluation) across the ML corpus. Only these forms
# actually execute a string as code; every other ``.eval`` tail is suppressed.
REAL_EVAL_SINKS: FrozenSet[str] = frozenset({
    "eval", "builtins.eval",
    "ImageMath.eval", "PIL.ImageMath.eval",
    "pandas.eval",
})

#: The only callees the bare ``exec`` entry of the CWE-94 rule may match. A
#: bare policy entry tail-matches any ``*.exec``, which pulled in SQLModel's
#: ``Session.exec`` (an ORM statement executor) and Daytona's
#: ``sandbox.process.exec`` (a remote-sandbox command API). Neither executes
#: Python in this process. They are not thereby *safe* -- they need their own
#: models, and ``Session.exec`` is routed to the CWE-89 rule below -- but they
#: are not this sink.
REAL_EXEC_SINKS: FrozenSet[str] = frozenset({
    "exec", "builtins.exec",
})

# Boolean predicate guards: Canonical FQN -> attached abstract constraint.
#
# Bare keys are intentionally absent: a single-segment key is indistinguishable
# from a tail match, and a repository-defined ``def is_safe_url(u): return True``
# would inherit Django's guard semantics and erase the open-redirect finding.
# Bare written forms resolve through ``BARE_NAME_ALIASES`` instead, which is
# gated on the symbol not being repo-defined.
PREDICATE_GUARDS: Dict[str, str] = {
    "django.utils.http.url_has_allowed_host_and_scheme": "REDIRECT_TARGET_HOST_ALLOWED",
    "django.utils.http.is_safe_url": "REDIRECT_TARGET_HOST_ALLOWED",
    "os.path.commonpath": "PATH_IN_ALLOWLIST",
    "posixpath.commonpath": "PATH_IN_ALLOWLIST",
}

# Attribute-form sanitizers that are safe to match on the trailing segments
# even when the receiver type is unknown (e.g. ``p.relative_to(root)``).
#
# Matching a bare tail is a *soundness hazard*: a repository-defined
# ``def secure_filename(p): return p`` or ``class Box: def relative_to(...)``
# would silently clear taint that was never actually sanitized. Every tail here
# is therefore gated on ``TAIL_SANITIZER_RECEIVERS`` -- the receiver's resolved
# type must be one of the library types the model was written for -- and callers
# must pass ``repo_defined`` so locally defined shadows are excluded.
ATTR_SANITIZERS: Dict[str, FrozenSet[str]] = {
    "path.basename": frozenset({"CWE-22"}),
    "relative_to": frozenset({"CWE-22"}),
    "commonpath": frozenset({"CWE-22"}),
    "resolve": frozenset(),          # resolve() alone is NOT a sanitizer
}

#: tail -> receiver types for which the tail-form sanitizer is valid.
TAIL_SANITIZER_RECEIVERS: Dict[str, FrozenSet[str]] = {
    "relative_to": frozenset({
        "pathlib.Path", "pathlib.PurePath", "pathlib.PurePosixPath",
        "pathlib.PureWindowsPath", "pathlib.PosixPath", "pathlib.WindowsPath",
    }),
}

#: Bare (module-less) names that may be matched on the tail alone, mapped to the
#: library FQN they stand for. A bare name is only honoured when it is *not*
#: defined in the repository under analysis.
BARE_NAME_ALIASES: Dict[str, str] = {
    "secure_filename": "werkzeug.utils.secure_filename",
    "url_has_allowed_host_and_scheme": "django.utils.http.url_has_allowed_host_and_scheme",
    "is_safe_url": "django.utils.http.is_safe_url",
    "commonpath": "os.path.commonpath",
    "reverse": "django.urls.reverse",
    "resolve_url": "django.shortcuts.resolve_url",
}

# Functions that merely forward data; used to keep propagation explicit.
PROPAGATORS: FrozenSet[str] = frozenset({
    "str", "builtins.str", "repr", "builtins.repr", "format", "builtins.format",
    "os.path.join", "posixpath.join", "os.path.abspath", "os.path.normpath",
    "os.path.realpath", "urllib.parse.unquote", "urllib.parse.quote",
    "urllib.parse.quote_plus", "json.dumps", "copy.copy", "copy.deepcopy",
    "base64.b64decode", "b64decode", "base64.b64encode", "b64encode",
    "base64.urlsafe_b64decode", "base64.urlsafe_b64encode",
    # ``compile`` does not run anything -- it returns a code object. Modelling
    # it as a propagator is what keeps ``exec(compile(src, ...))`` a finding
    # while a standalone ``compile`` (a syntax probe) stops claiming execution.
    "compile", "builtins.compile",
    "tarfile.open", "tarfile.TarFile.open", "zipfile.ZipFile",
})


@dataclass(frozen=True)
class SinkSpec:
    category: str
    cwe: str
    severity: str
    fqns: FrozenSet[str]
    #: argument positions that carry the dangerous payload (empty = all)
    dangerous_args: Tuple[int, ...] = ()
    dangerous_keywords: Tuple[str, ...] = ()
    #: receiver of a method call is dangerous too (``tainted_path.open()``)
    receiver_dangerous: bool = False
    suppress_if_capabilities: Tuple[str, ...] = ()
    requires_capabilities: Tuple[str, ...] = ()
    safe_keyword_values: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    unsafe_keyword_values: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    configuration_sink: bool = False
    requires_pinned_revision: bool = False


# Legacy snippets often omit imports and receiver construction. Preserve a
# narrow compatibility fallback by receiver *role*, never by method name alone.
SQL_RECEIVER_HINTS = frozenset({"cursor", "cur", "db", "conn", "connection", "session", "engine"})
#: Substrings that mark a receiver variable as a DB cursor/connection even when
#: it carries a prefix/suffix (``mydbCursor``, ``db_conn``, ``ro_session``).
SQL_RECEIVER_SUBSTRINGS = ("cursor", "conn", "session", "sqlalchemy")


#: Substrings marking a receiver as a graph-database client (Neo4j/Kuzu/Arango/
#: langchain Neo4jGraph), whose ``.query()``/``.execute_query()`` runs an
#: attacker-influenceable Cypher/graph query.
GRAPH_RECEIVER_SUBSTRINGS = ("graph", "neo4j", "kuzu", "arango", "cypher")


def is_graph_receiver_name(receiver_name: str) -> bool:
    """True if *receiver_name*'s trailing segment looks like a graph-DB client."""
    tail = receiver_name.split(".")[-1].lower()
    return any(tok in tail for tok in GRAPH_RECEIVER_SUBSTRINGS)


def is_sql_receiver_name(receiver_name: str) -> bool:
    """True if *receiver_name*'s trailing segment looks like a DB cursor/engine.

    Combined with the engine's raw/dynamic-SQL argument gate, a permissive
    receiver match stays precise: only a query string with a genuine runtime
    component is ever reported, so a non-SQL ``.execute`` on a constant string
    is not flagged.
    """
    tail = receiver_name.split(".")[-1].lower()
    if tail in SQL_RECEIVER_HINTS:
        return True
    return any(tok in tail for tok in SQL_RECEIVER_SUBSTRINGS)
#: SQLAlchemy Query methods that run a raw SQL text fragment; injectable only
#: when the argument is a raw SQL string (enforced in the engine).
SQLA_FRAGMENT_METHODS = frozenset({"filter", "having", "group_by", "order_by", "distinct"})

DEFAULT_POLICY_RELPATH = os.path.join("resources", "policies", "rules.yaml")


class Policy:
    """Loads ``policies/rules.yaml`` and answers canonical-name queries."""

    def __init__(self, policy_path: Optional[str] = None,
                 frameworks: Optional[Any] = None,
                 disable_legacy_tables: bool = False):
        self.policy_path = policy_path or self._default_policy_path()
        self.disable_legacy_tables = disable_legacy_tables
        self.frameworks = frameworks or DEFAULT_FRAMEWORKS
        raw: Dict = {}
        if not self.disable_legacy_tables and self.policy_path and os.path.exists(self.policy_path):
            with open(self.policy_path, "r", encoding="utf-8") as fh:
                raw = yaml.safe_load(fh) or {}
        py = raw.get("python", {}) or {}

        self.source_prefixes: Tuple[str, ...] = tuple(
            sorted({s for s in py.get("sources", []) if s and s != "input"},
                   key=len, reverse=True)
        )
        self.source_calls: FrozenSet[str] = frozenset({
            "input", "builtins.input", "raw_input", "sys.stdin.read",
            "sys.stdin.readline", "flask.request.get_json",
            "flask.request.get_data", "request.get_data", "request.get_json",
        }) if not self.disable_legacy_tables else frozenset()

        self.sinks: List[SinkSpec] = []
        for category, info in (py.get("sinks", {}) or {}).items():
            cwe = info.get("cwe", "")
            arg0_cwes = {"CWE-78", "CWE-94", "CWE-89", "CWE-22", "CWE-502",
                         "CWE-601", "CWE-79", "CWE-918", "CWE-1333"}
            keywords = {
                "CWE-89": ("sql", "query", "statement", "raw_query"),
                "CWE-22": ("path", "filename", "path_or_file"),
                "CWE-601": ("url", "location", "to", "uri"),
                "CWE-918": ("url", "uri", "endpoint"),
                "CWE-1333": ("pattern", "regex"),
            }.get(cwe, ())
            dangerous_args = (0,) if cwe in arg0_cwes else ()
            raw_funcs = info.get("functions", []) or info.get("calls", [])
            self.sinks.append(SinkSpec(
                category=category,
                cwe=cwe,
                severity=info.get("severity", "HIGH"),
                fqns=frozenset(self._expand_sink_fqns(raw_funcs)),
                dangerous_args=dangerous_args,
                dangerous_keywords=keywords,
                receiver_dangerous=(cwe == "CWE-22"),
            ))

    @staticmethod
    def _expand_sink_fqns(functions: Sequence[str]) -> Set[str]:
        """Normalize policy sink names into canonical FQNs."""
        builtins_names = {
            "open", "eval", "exec", "compile", "input", "__import__", "getattr",
        }
        out: Set[str] = set()
        for fn in functions:
            out.add(fn)
            if "." not in fn and fn in builtins_names:
                out.add(f"builtins.{fn}")
        return out

    @staticmethod
    def _default_policy_path() -> Optional[str]:
        current_dir = os.path.dirname(os.path.abspath(__file__))
        root_dir = os.path.dirname(current_dir)
        candidate = os.path.join(root_dir, DEFAULT_POLICY_RELPATH)
        return candidate if os.path.exists(candidate) else None

    # ----------------------------------------------------------------- queries

    def is_source_prefix(self, dotted: str) -> bool:
        return any(dotted.startswith(prefix) for prefix in self.source_prefixes)

    # ------------------------------------------------------- tail-match policy
    @staticmethod
    def _tail_allowed(tail: str, receiver_types: Iterable[str] = (),
                      repo_defined: bool = False) -> bool:
        """Decide whether a bare/attribute tail may stand in for a library FQN.

        Tail matching used to be unconditional, which made the analysis *unsound*
        in two ways that were both reproducible:

        * ``def is_safe_url(u): return True`` in the repository under analysis
          registered as Django's real redirect guard, so the open-redirect
          finding disappeared.
        * ``class Box: def relative_to(self, r): return self.v`` registered as
          ``pathlib.Path.relative_to``, so the traversal finding disappeared.

        A tail is honoured only when it is not shadowed by a repository symbol
        and, where the model demands it, the receiver's resolved type matches.
        """
        if repo_defined:
            return False
        required = TAIL_SANITIZER_RECEIVERS.get(tail)
        if required is None:
            return True
        types = set(receiver_types or ())
        return bool(types & required)

    @staticmethod
    def _lookup(table: Dict[str, Any], fqn: str, tail: str,
                tail_ok: bool) -> Optional[Any]:
        """Look *fqn* up in a table that is indexed by BOTH FQN and bare tail.

        ``ModelRegistry`` stores ``sanitizers["shlex.quote"]`` and
        ``sanitizers["quote"]`` in one dict, so a plain ``table.get(fqn)`` on a
        single-segment name is already a *tail* match in disguise -- which is how
        a repo-defined ``is_safe_url`` kept matching Django's guard even after the
        explicit tail branch was gated. A dotted name is trusted as an exact FQN;
        a bare name is only honoured when tail matching is allowed.
        """
        if "." in fqn:
            hit = table.get(fqn)
            if hit is not None:
                return hit
            return table.get(tail) if tail_ok else None
        return table.get(fqn) if tail_ok else None

    def is_source_call(self, canonical_call: str) -> bool:
        return canonical_call in self.source_calls

    def is_benign_sink(self, fqn: str) -> bool:
        if self.disable_legacy_tables:
            return False
        return fqn in BENIGN_SINKS

    def is_sanitizer(self, fqn: str, receiver_types: Iterable[str] = (),
                     repo_defined: bool = False) -> bool:
        return bool(self.sanitizer_cwes(fqn, receiver_types, repo_defined))

    def sanitizer_cwes(self, fqn: str, receiver_types: Iterable[str] = (),
                       repo_defined: bool = False) -> FrozenSet[str]:
        """CWEs a call to *fqn* neutralizes.

        *receiver_types* and *repo_defined* gate the tail-form fallbacks; see
        :meth:`_tail_allowed`. Passing neither keeps the historical behaviour for
        fully-qualified names, which are matched exactly and need no gating.
        """
        if not fqn:
            return frozenset()
        parts = fqn.split(".")
        tail = parts[-1]
        tail_ok = self._tail_allowed(tail, receiver_types, repo_defined)
        registry = getattr(self.frameworks, "registry", None)
        if registry:
            san = self._lookup(registry.sanitizers, fqn, tail, tail_ok)
            if san:
                return frozenset(san.clears_cwes)
        if not self.disable_legacy_tables:
            if "." in fqn and fqn in SANITIZER_TABLE:
                return SANITIZER_TABLE[fqn]
            for depth in (3, 2):
                if len(parts) >= depth:
                    suffix = ".".join(parts[-depth:])
                    if suffix in SANITIZER_TABLE:
                        return SANITIZER_TABLE[suffix]
            if len(parts) == 1 and tail_ok:
                # Bare library name: resolve through the alias table first so the
                # entry is explicit about which library symbol it stands for.
                alias = BARE_NAME_ALIASES.get(tail)
                if alias and alias in SANITIZER_TABLE:
                    return SANITIZER_TABLE[alias]
                if fqn in ("int", "float", "bool"):
                    return SANITIZER_TABLE[f"builtins.{fqn}"]
                if fqn in SANITIZER_TABLE:
                    return SANITIZER_TABLE[fqn]
            if tail_ok and tail in ATTR_SANITIZERS:
                return ATTR_SANITIZERS[tail]
            if len(parts) >= 2 and ".".join(parts[-2:]) in ATTR_SANITIZERS \
                    and not repo_defined:
                return ATTR_SANITIZERS[".".join(parts[-2:])]
        return frozenset()

    def is_propagator(self, fqn: str) -> bool:
        tail = fqn.split(".")[-1] if fqn else ""
        if hasattr(self.frameworks, "registry") and self.frameworks.registry:
            if fqn in self.frameworks.registry.propagators or tail in self.frameworks.registry.propagators:
                return True
        if not self.disable_legacy_tables:
            return fqn in PROPAGATORS
        return False

    def propagator_from_arg(self, fqn: str) -> Optional[int]:
        tail = fqn.split(".")[-1] if fqn else ""
        if hasattr(self.frameworks, "registry") and self.frameworks.registry:
            prop = self.frameworks.registry.propagators.get(fqn) or self.frameworks.registry.propagators.get(tail)
            if prop:
                return prop.from_arg
        return None

    def predicate_guard_constraint(self, fqn: str,
                                   repo_defined: bool = False) -> Optional[str]:
        """Constraint attached by a known boolean guard, or None.

        A repository-defined ``def is_safe_url(u): return True`` must NOT be
        mistaken for Django's real guard; *repo_defined* suppresses tail matching.
        """
        if not fqn:
            return None
        tail = fqn.split(".")[-1]
        tail_ok = not repo_defined
        registry = getattr(self.frameworks, "registry", None)
        if registry:
            guard = self._lookup(registry.predicate_guards, fqn, tail, tail_ok)
            if guard:
                return guard.constraint
        if not self.disable_legacy_tables:
            if "." in fqn and fqn in PREDICATE_GUARDS:
                return PREDICATE_GUARDS[fqn]
            if tail_ok:
                alias = BARE_NAME_ALIASES.get(tail)
                if alias and alias in PREDICATE_GUARDS:
                    return PREDICATE_GUARDS[alias]
                if fqn in PREDICATE_GUARDS:
                    return PREDICATE_GUARDS[fqn]
        return None

    def predicate_guard_model(self, fqn: str,
                             repo_defined: bool = False) -> Optional[Any]:
        """Return full PredicateGuardModel for an FQN/tail."""
        if not fqn:
            return None
        tail = fqn.split(".")[-1]
        registry = getattr(self.frameworks, "registry", None)
        if registry:
            guard = self._lookup(registry.predicate_guards, fqn, tail,
                                 not repo_defined)
            if guard:
                return guard
        constraint = self.predicate_guard_constraint(fqn, repo_defined)
        if constraint:
            from security_auditor.analysis.models_schema import PredicateGuardModel
            return PredicateGuardModel(
                fqn=fqn,
                constraint=constraint,
                target_arg_pos=0,
                target_kwarg="url",
                allowlist_arg_pos=1,
                allowlist_kwarg="allowed_hosts",
                allows_ssrf_when_concrete=True,
            )
        return None

    def predicate_guard_info(self, name: str,
                             repo_defined: bool = False) -> Optional[Tuple[str, int]]:
        """Return (constraint_name, target_arg_index) for a predicate guard."""
        guard = self.predicate_guard_model(name, repo_defined)
        if guard:
            return (guard.constraint, guard.target_arg_pos)
        return None

    def match_sinks(self, fqn: str, receiver_types: Iterable[str] = (),
                    receiver_name: str = "", method: str = "") -> List[SinkSpec]:
        """Return sink specs matched by a canonical callee name."""
        if not fqn or self.is_benign_sink(fqn):
            return []
        matched: List[SinkSpec] = []
        parts = fqn.split(".")
        tail = parts[-1]
        for spec in self.sinks:
            hit = False
            for sink_fqn in spec.fqns:
                if fqn == sink_fqn:
                    hit = True
                    break
                # dotted policy entries may be written receiver-relative
                # ("cursor.execute"); accept a proper suffix match.
                if "." in sink_fqn and fqn.endswith("." + sink_fqn):
                    hit = True
                    break
                # bare policy entries (open, eval, FileResponse, send_file)
                # match the trailing segment of a canonicalized import, e.g.
                # from fastapi.responses import FileResponse ->
                # fastapi.responses.FileResponse. Repository-defined symbols
                # are filtered out by the caller before this point.
                if "." not in sink_fqn and tail == sink_fqn:
                    hit = True
                    break
            if (not hit and tail in {"execute", "executemany", "executescript", "raw", "extra"}
                    and spec.cwe == "CWE-89"
                    and is_sql_receiver_name(receiver_name)):
                hit = True
            # SQLModel ``session.exec(...)``: the statement executor, not the
            # builtin ``exec``. An ORM expression (``select(M).where(...)``) is
            # parameterized, so the engine gates this on the argument being a
            # raw SQL string -- the same guard the SQLAlchemy fragment methods
            # use.
            if (not hit and tail == "exec"
                    and spec.cwe == "CWE-89"
                    and is_sql_receiver_name(receiver_name)):
                hit = True
            # SQLAlchemy raw-fragment methods (.filter/.having/.group_by/
            # .order_by/.distinct). Matched on the bare tail; the engine gates
            # them on a raw-SQL-string argument so ORM/parameterized use of
            # these very common methods is not a false positive.
            if (not hit and tail in SQLA_FRAGMENT_METHODS and spec.cwe == "CWE-89"):
                hit = True
            # Graph-database query sinks: ``graph.query(...)`` /
            # ``graph.execute_query(...)`` on a graph client (Neo4j/Kuzu/Arango/
            # langchain ``Neo4jGraph``). Cypher/graph-query injection is CWE-89-
            # class. Matched only on a graph-shaped receiver name; the engine
            # gates on a non-constant query argument so a constant query stays
            # clean.
            if (not hit and tail in {"query", "execute_query"}
                    and spec.cwe == "CWE-89"
                    and is_graph_receiver_name(receiver_name)):
                hit = True
            if hit and not self._is_false_sink(fqn, tail, spec.cwe):
                matched.append(spec)
        for effect in self.frameworks.sink_effects({fqn}, receiver_types, method or tail):
            matched = [spec for spec in matched
                       if not (spec.cwe == effect.cwe and spec.category == effect.category)]
            matched.append(SinkSpec(
                category=effect.category, cwe=effect.cwe,
                severity=effect.severity, fqns=frozenset({fqn}),
                dangerous_args=effect.dangerous_args,
                dangerous_keywords=effect.dangerous_keywords,
                receiver_dangerous=effect.receiver_dangerous,
                suppress_if_capabilities=effect.suppress_if_capabilities,
                requires_capabilities=effect.requires_capabilities,
                safe_keyword_values=dict(effect.safe_keyword_values) if isinstance(effect.safe_keyword_values, dict) else {},
                unsafe_keyword_values=dict(effect.unsafe_keyword_values) if isinstance(effect.unsafe_keyword_values, dict) else {},
                configuration_sink=effect.configuration_sink,
                requires_pinned_revision=getattr(effect, "requires_pinned_revision", False),
            ))
        return matched

    @staticmethod
    def _is_false_sink(fqn: str, tail: str, cwe: str = "") -> bool:
        """Known non-dangerous look-alikes (T5.0 had these as ad-hoc ifs).

        The ``re.compile`` suppression exists because the bare ``compile``
        entry of the CWE-94 code_execution rule tail-matches ``re.compile``;
        it must NOT suppress the exact-FQN ``re.*`` CWE-1333 regex-injection
        rule, where ``re.compile`` is the primary sink.
        """
        if cwe == "CWE-1333":
            return False
        if tail == "compile" and (fqn.startswith("re.") or fqn.endswith(".re.compile")):
            return True
        if fqn in ("re.compile", "re.Pattern.compile", "typing.compile"):
            return True
        # ``*.eval`` look-alikes: ``model.eval()`` (Torch mode switch),
        # ``mlx.core.eval`` / ``mx.eval`` (tensor-graph eval), ``numpy`` etc. are
        # not code execution. Only the builtin eval and a short allowlist of real
        # expression evaluators remain live CWE-94 sinks.
        if tail == "eval" and cwe in ("CWE-94", ""):
            if fqn in REAL_EVAL_SINKS or fqn.endswith(".ImageMath.eval"):
                return False
            return True
        # ``*.exec`` look-alikes: SQLModel ``Session.exec`` runs an ORM
        # statement, ``sandbox.process.exec`` runs a command in a remote
        # sandbox. Only the builtin (written bare or as ``builtins.exec``, and
        # via an import alias, which canonicalises to one of those) executes
        # Python here. Repository-defined wrappers never reach this point --
        # the caller filters them so their body is analyzed instead.
        if tail == "exec" and cwe in ("CWE-94", ""):
            return fqn not in REAL_EXEC_SINKS
        # ``compile`` returns a code object; it executes nothing on its own.
        # It is a propagator (see PROPAGATORS), so ``exec(compile(src, ...))``
        # is still reported -- at the ``exec``, which is where execution
        # actually happens.
        if tail == "compile" and cwe in ("CWE-94", ""):
            return True
        return False

    def severity_for(self, cwe: str) -> str:
        """Severity configured for *cwe*, or MEDIUM when the CWE is unmodelled.

        ``_sink_by_cwe`` was never built in ``__init__``, so every call raised
        ``AttributeError``. The index is derived on demand from ``self.sinks`` and
        cached, and the highest configured severity wins when several sink
        categories share a CWE.
        """
        index = getattr(self, "_sink_by_cwe", None)
        if index is None:
            order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
            index = {}
            for spec in self.sinks:
                if not spec.cwe:
                    continue
                current = index.get(spec.cwe)
                if current is None or order.get(spec.severity.upper(), 0) > \
                        order.get(current.severity.upper(), 0):
                    index[spec.cwe] = spec
            self._sink_by_cwe = index
        spec = index.get(cwe)
        return spec.severity if spec else "MEDIUM"

    def is_source_expression(self, dotted: str) -> Optional[str]:
        """Match a dotted expression against configured source prefixes."""
        if not dotted:
            return None
        for prefix in self.source_prefixes:
            if dotted == prefix or dotted.startswith(prefix + ".") or \
                    dotted.startswith(prefix + "["):
                return prefix
        return None
