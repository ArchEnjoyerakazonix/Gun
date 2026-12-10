"""Constraint-aware probe synthesizer for the E5 behavioural sandbox.

Analyzes AST structures, function signatures, and taint sinks to synthesize:

1. Benign probes: type-compatible, non-malicious inputs used to prove that a
   patch preserves observable behaviour.
2. Attack probes: CWE-tailored injection payloads used to prove that a patch
   actually neutralizes the exploit rather than merely moving it.

Two properties matter for soundness of the E5 gate and are enforced here:

* **Reachability.** A probe that cannot even call its target proves nothing. The
  synthesizer therefore emits a dotted ``qualname`` (``Class.method``) so the
  driver can bind methods, not just module-level functions.
* **Type compatibility.** Filling a non-target parameter with the string
  ``"default_n"`` makes an ``int``-annotated function raise ``TypeError`` on both
  the original and the patched source, which the differ reads as "identical".
  Annotations are therefore honoured when choosing filler values.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .transforms import enclosing_function

CWE_ATTACK_PAYLOADS: Dict[str, List[str]] = {
    "CWE-89": ["1' OR '1'='1", "admin'--", "1; DROP TABLE users--"],
    "CWE-78": ["a; id", "file.txt | whoami", "$(whoami)"],
    "CWE-22": ["../../../../etc/passwd", "../secrets.env", "..\\..\\windows\\win.ini"],
    "CWE-918": ["http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:8080/admin"],
    "CWE-94": ["__import__('os').system('id')", "eval('1+1')"],
    "CWE-95": ["__import__('os').system('id')", "eval('1+1')"],
    "CWE-502": ["cos\nsystem\n(S'id'\ntR."],
    "CWE-79": ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"],
    "CWE-601": ["https://evil.com", "//attacker.com"],
    # --- Python & AI/ML security coverage ---
    "CWE-611": ['<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'],
    "CWE-1336": ["{{ 7*7 }}", "{{ ''.__class__.__mro__[1].__subclasses__() }}"],
    "CWE-943": ['{"$ne": null}', '{"$where": "sleep(1000)"}'],
    "CWE-347": ["eyJhbGciOiJub25lIn0.eyJhZG1pbiI6dHJ1ZX0."],  # gitleaks:allow -- unsigned synthetic JWT probe (alg=none)
    "CWE-1321": ["__class__", "__globals__"],
}

#: Annotation text -> (benign filler values, attack-safe filler).
_TYPE_FILLERS: Dict[str, List[Any]] = {
    "str": ["benign_value", "sample_name", "normal_query"],
    "int": [1, 42, 100],
    "float": [1.0, 2.5],
    "bool": [True, False],
    "bytes": [b"benign", b"sample"],
    "dict": [{"key": "value"}],
    "list": [["item1", "item2"]],
    "set": [{"item"}],
    "tuple": [("a", "b")],
    "none": [None],
}

DEFAULT_BENIGN_VALUES = _TYPE_FILLERS  # backwards-compatible alias


@dataclass
class ProbeBundle:
    function_name: str
    benign_probes: List[Dict[str, Any]] = field(default_factory=list)
    attack_probes: List[Dict[str, Any]] = field(default_factory=list)
    #: Dotted path used by the driver to bind the target (``Class.method``).
    qualname: str = ""
    #: Reason the bundle is empty, for the E5 diagnostic.
    unsupported_reason: str = ""

    @property
    def has_probes(self) -> bool:
        return bool(self.benign_probes and self.attack_probes)


def _annotation_text(node: Optional[ast.expr]) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:  # pragma: no cover - exotic annotation
        return ""


def _filler_for(annotation: Optional[ast.expr], index: int, name: str) -> Any:
    """Pick a type-compatible filler for a non-target parameter."""
    text = _annotation_text(annotation).strip().lower()
    if text:
        # Strip Optional[...] / Union[...] wrappers down to the first member.
        for wrapper in ("optional[", "union["):
            if text.startswith(wrapper):
                text = text[len(wrapper):].rstrip("]").split(",")[0].strip()
                break
        base = text.split("[")[0].strip()
        base = {"builtins.str": "str", "builtins.int": "int"}.get(base, base)
        if base in _TYPE_FILLERS:
            values = _TYPE_FILLERS[base]
            return values[index % len(values)]
    return "default_%s" % name


class ProbeSynthesizer:
    """Synthesizes benign and attack probes for a source snippet and finding."""

    @classmethod
    def synthesize(cls, source_code: str, cwe: str, line: int) -> ProbeBundle:
        try:
            tree = ast.parse(source_code)
        except SyntaxError:
            return ProbeBundle(function_name="",
                               unsupported_reason="source does not parse")

        func = enclosing_function(tree, line)
        if func is None or not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return ProbeBundle(
                function_name="",
                unsupported_reason="no enclosing function at line %d" % line)

        if isinstance(func, ast.AsyncFunctionDef):
            # Calling a coroutine function returns a coroutine without running
            # the body, so effects are never observed and the differ would see
            # two empty traces as "identical". Refuse rather than mislead.
            return ProbeBundle(
                function_name=func.name,
                qualname=cls._qualname(tree, func),
                unsupported_reason="async def target: the probe driver cannot "
                                   "observe effects without an event loop")

        func_name = func.name
        qualname = cls._qualname(tree, func)
        args = func.args
        positional = [a for a in list(args.posonlyargs) + list(args.args)
                      if a.arg not in ("self", "cls")]
        use_kwonly = not positional and args.kwonlyargs
        target_args = list(args.kwonlyargs) if use_kwonly else positional
        params = [a.arg for a in target_args]

        if not params:
            return ProbeBundle(
                function_name=func_name, qualname=qualname,
                unsupported_reason="target takes no injectable parameter")

        target_idx = cls._identify_target_param(func, line, params)
        payloads = CWE_ATTACK_PAYLOADS.get(
            cwe, ["' OR '1'='1", "a; id", "../../etc/passwd"])

        def build(value: Any) -> Dict[str, Any]:
            filled: List[Any] = []
            kwargs: Dict[str, Any] = {}
            for i, arg in enumerate(target_args):
                chosen = value if i == target_idx else _filler_for(
                    arg.annotation, i, arg.arg)
                if use_kwonly:
                    kwargs[arg.arg] = chosen
                else:
                    filled.append(chosen)
            return {"function": func_name, "qualname": qualname,
                    "args": filled, "kwargs": kwargs}

        benign_probes = [build(v) for v in ("safe_item", "test_param", "normal_val")]
        attack_probes = [build(p) for p in payloads]

        return ProbeBundle(
            function_name=func_name,
            qualname=qualname,
            benign_probes=benign_probes,
            attack_probes=attack_probes,
        )

    @staticmethod
    def _qualname(tree: ast.AST, func: ast.AST) -> str:
        """Dotted path from module root to *func* (``Class.method``)."""
        path: List[str] = []

        def walk(node: ast.AST, trail: List[str]) -> bool:
            for child in ast.iter_child_nodes(node):
                if child is func:
                    path.extend(trail + [getattr(func, "name", "")])
                    return True
                if isinstance(child, (ast.ClassDef, ast.FunctionDef,
                                      ast.AsyncFunctionDef)):
                    if walk(child, trail + [child.name]):
                        return True
                elif walk(child, trail):
                    return True
            return False

        walk(tree, [])
        return ".".join(p for p in path if p) or getattr(func, "name", "")

    @staticmethod
    def _identify_target_param(func: ast.AST, line: int,
                               params: List[str]) -> int:
        for node in ast.walk(func):
            if getattr(node, "lineno", None) == line:
                for child in ast.walk(node):
                    if isinstance(child, ast.Name) and child.id in params:
                        return params.index(child.id)
        return 0


def synthesize_probes(source_code: str, cwe: str, line: int) -> ProbeBundle:
    return ProbeSynthesizer.synthesize(source_code, cwe, line)
