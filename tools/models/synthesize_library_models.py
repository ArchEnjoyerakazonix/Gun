#!/usr/bin/env python3
"""LLM-Synthesizer: generate YAML model packs from PyPI library .pyi stubs.

Pipeline (7 stages):
  1. StubResolver       -- .pyi from: --stub-file | typeshed | PEP-561 package | stubgen | runtime inspect
  2. StubParser         -- ast.parse -> ModuleIR (classes/functions/signatures)
  3. HeuristicClassifier-- deterministic pre-filter (parameter-name taxonomies)
  4. LLMClassifier      -- abstraction; backends: null (offline), cache, openai-compatible
  5. PackEmitter        -- IR + classifications + RecipeMerger -> pack dict (canonical style)
  6. SchemaGate         -- Stage A: load_pack_dict(strict=True);
                           Stage A2: tail collisions, capabilities/constraints allowlist;
                           Stage B: smoke cases through CrossModuleTaintEngine
  7. AtomicWriter       -- tmp + os.replace + sidecar <pkg>.prov.json

Safety guarantee: the pack is NOT written to disk until stages A/A2/B pass.

CLI:
  python -m tools.models.synthesize_library_models httpx --stub-file tests/fixtures/library_stubs/httpx.pyi \
      --out src/security_auditor/resources/rules/models/generated --compare src/security_auditor/resources/rules/models/http_clients.yaml
  python -m tools.models.synthesize_library_models boto3 --stub-file tests/fixtures/library_stubs/boto3.pyi \
      --recipes-dir src/security_auditor/resources/recipes --out src/security_auditor/resources/rules/models/generated
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Optional, Tuple

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PROMPT_VERSION = "1"
KNOWN_CAPABILITIES = frozenset({"FILE_LIKE", "PATH_LIKE"})
KNOWN_CONSTRAINTS = frozenset({"REDIRECT_TARGET_HOST_ALLOWED"})
VALID_ROLES = frozenset({
    "sink", "source", "sanitizer", "propagator", "predicate_guard", "type_model", "none",
})
CWE_RE = re.compile(r"^CWE-\d+$")
VALID_SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
DEFAULT_LLM_BATCH = 40
LLM_MAX_ATTEMPTS = 3
CONFIDENCE_FLOOR = 0.85


# ============================================================================
# IR: normalized representation of stubs
# ============================================================================

@dataclass(frozen=True)
class ParamIR:
    name: str
    position: Optional[int]          # None for kw-only / *args / **kwargs
    kind: str                        # POS_ONLY | POS_OR_KW | KW_ONLY | VAR_POS | VAR_KW
    annotation: Optional[str]
    has_default: bool


@dataclass(frozen=True)
class CallableIR:
    fqn: str                         # "httpx.Client.request" | "httpx.get"
    params: tuple                    # tuple[ParamIR, ...]; self/cls are already excluded
    returns: Optional[str]
    is_async: bool
    is_method: bool
    decorators: tuple
    docstring: str


@dataclass
class ClassIR:
    fqn: str
    bases: list = field(default_factory=list)
    methods: dict = field(default_factory=dict)   # name -> CallableIR
    attrs: dict = field(default_factory=dict)     # name -> annotation str


@dataclass
class ModuleIR:
    package: str
    version: str                     # from importlib.metadata; "unknown" for external stubs
    stub_origin: str                 # stub_file | typeshed | pep561 | stubgen | runtime
    stub_hash: str                   # sha256 of combined .pyi files (cache/drift)
    classes: dict = field(default_factory=dict)    # fqn -> ClassIR
    functions: dict = field(default_factory=dict)  # fqn -> CallableIR

    def all_callables(self):
        for fn in self.functions.values():
            yield fn
        for cls in self.classes.values():
            for m in cls.methods.values():
                yield m


@dataclass
class Classification:
    fqn: str
    role: str                        # see VALID_ROLES
    confidence: float
    rationale: str = ""
    cwe: Optional[str] = None
    category: Optional[str] = None
    severity: Optional[str] = None
    dangerous_args: tuple = ()
    dangerous_keywords: tuple = ()
    clears_cwes: tuple = ()
    from_arg: Optional[int] = None
    to_result: bool = True
    wrapper_type: Optional[str] = None
    proven_capabilities: tuple = ()
    source_kind: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict) -> "Classification":
        """Parse an LLM response tolerantly, discarding invalid fields."""
        role = str(d.get("role", "none"))
        if role not in VALID_ROLES:
            role = "none"
        cwe = d.get("cwe")
        if cwe is not None:
            cwe = str(cwe).strip()
            if not CWE_RE.match(cwe):
                cwe = None
        sev = d.get("severity")
        sev = str(sev).strip().upper() if sev else None
        if sev not in VALID_SEVERITIES:
            sev = None
        try:
            conf = float(d.get("confidence", 0.0))
        except (TypeError, ValueError):
            conf = 0.0
        d_args = tuple(sorted({
            i for i in (d.get("dangerous_args") or [])
            if isinstance(i, int) and not isinstance(i, bool) and i >= 0
        }))
        from_arg = d.get("from_arg")
        if isinstance(from_arg, bool) or not isinstance(from_arg, int) or from_arg < 0:
            from_arg = None
        caps = tuple(c for c in (d.get("proven_capabilities") or ()) if c in KNOWN_CAPABILITIES)
        return cls(
            fqn=str(d.get("fqn", "")).strip(),
            role=role,
            confidence=conf,
            rationale=str(d.get("rationale", ""))[:200],
            cwe=cwe,
            category=str(d["category"]).strip() if d.get("category") else None,
            severity=sev,
            dangerous_args=d_args,
            dangerous_keywords=tuple(str(k) for k in (d.get("dangerous_keywords") or ())),
            clears_cwes=tuple(c for c in (d.get("clears_cwes") or ()) if CWE_RE.match(str(c))),
            from_arg=from_arg,
            to_result=bool(d.get("to_result", True)),
            wrapper_type=d.get("wrapper_type") or None,
            proven_capabilities=caps,
            source_kind=d.get("source_kind") or None,
        )


# ============================================================================
# Stage 1. StubResolver
# ============================================================================

class StubResolver:
    """Signature source priority:
    (a) --stub-file / stub directory (explicit, reproducible source);
    (b) --typeshed <dir>: <dir>/stubs/<pkg>/**/*.pyi;
    (c) PEP 561 inline stubs from the installed package (*.pyi alongside code);
    (d) mypy.stubgen for the installed package (if mypy is available);
    (e) runtime inspect.signature as a last resort, origin='runtime' (degraded).
    """

    def resolve(self, package: str, stub_file: Optional[str] = None,
                typeshed_dir: Optional[str] = None):
        if stub_file:
            if os.path.isfile(stub_file):
                return [stub_file], "stub_file"
            if os.path.isdir(stub_file):
                paths = self._collect_pyi(stub_file)
                if paths:
                    return paths, "stub_file"
            raise SystemExit(f"[StubResolver] --stub-file not found: {stub_file}")

        if typeshed_dir:
            cand = os.path.join(typeshed_dir, "stubs", package)
            if os.path.isdir(cand):
                paths = self._collect_pyi(cand)
                if paths:
                    return paths, "typeshed"

        paths = self._pep561_stubs(package)
        if paths:
            return paths, "pep561"

        paths = self._stubgen(package)
        if paths:
            return paths, "stubgen"

        return None, "runtime"

    @staticmethod
    def _collect_pyi(root: str):
        out = []
        for dirpath, _dirs, files in os.walk(root):
            for f in sorted(files):
                if f.endswith(".pyi"):
                    out.append(os.path.join(dirpath, f))
        return sorted(out)

    @staticmethod
    def _pep561_stubs(package: str):
        import importlib.util
        spec = importlib.util.find_spec(package)
        if spec is None:
            return []
        roots = []
        if spec.submodule_search_locations:
            roots = list(spec.submodule_search_locations)
        elif spec.origin:
            sibling = os.path.splitext(spec.origin)[0] + ".pyi"
            if os.path.isfile(sibling):
                return [sibling]
        paths = []
        for r in roots:
            paths.extend(StubResolver._collect_pyi(r))
        return sorted(set(paths))

    @staticmethod
    def _stubgen(package: str):
        try:
            import mypy  # noqa: F401
        except ImportError:
            return []
        import subprocess
        import tempfile
        out_dir = tempfile.mkdtemp(prefix=f"stubgen_{package}_")
        res = subprocess.run(
            [sys.executable, "-m", "mypy.stubgen", "-p", package, "-o", out_dir],
            capture_output=True, text=True, timeout=600,
        )
        if res.returncode != 0:
            return []
        return StubResolver._collect_pyi(out_dir)

    @staticmethod
    def package_version(package: str) -> str:
        try:
            import importlib.metadata
            return importlib.metadata.version(package)
        except Exception:
            return "unknown"


# ============================================================================
# Stage 2. StubParser (ast -> ModuleIR)
# ============================================================================

class StubParser:
    def parse(self, paths, package: str, origin: str, version: str = "unknown") -> ModuleIR:
        ir = ModuleIR(
            package=package, version=version, stub_origin=origin,
            stub_hash=self._hash_files(paths),
        )
        for path in paths:
            module = self._module_name(path, package, origin)
            with open(path, "r", encoding="utf-8") as f:
                src = f.read()
            tree = ast.parse(src, filename=path)
            self._visit_module(tree, module, ir)
        return ir

    @staticmethod
    def _hash_files(paths) -> str:
        h = hashlib.sha256()
        for p in sorted(paths):
            with open(p, "rb") as f:
                h.update(f.read())
        return h.hexdigest()

    @staticmethod
    def _module_name(path: str, package: str, origin: str) -> str:
        if origin == "stub_file" and os.path.isfile(path):
            return package
        stem = os.path.splitext(os.path.basename(path))[0]
        if stem == "__init__":
            return package
        return f"{package}.{stem}"

    def _visit_module(self, tree: ast.Module, module: str, ir: ModuleIR) -> None:
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.name.startswith("_"):
                    continue
                fn = self._callable(node, f"{module}.{node.name}", is_method=False)
                self._merge_overload(ir.functions, node.name, fn)
            elif isinstance(node, ast.ClassDef):
                cls = ClassIR(
                    fqn=f"{module}.{node.name}",
                    bases=[self._unparse(b) for b in node.bases],
                )
                for item in node.body:
                    if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
                        cls.attrs[item.target.id] = self._unparse(item.annotation)
                    elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        if item.name.startswith("_") and item.name != "__init__":
                            continue
                        m = self._callable(item, f"{cls.fqn}.{item.name}", is_method=True)
                        self._merge_overload(cls.methods, item.name, m)
                ir.classes[cls.fqn] = cls

    @staticmethod
    def _merge_overload(table: dict, name: str, fn: CallableIR) -> None:
        if name not in table:
            table[name] = fn
            return
        existing = table[name]
        if "overload" in existing.decorators and "overload" not in fn.decorators:
            table[name] = fn

    def _callable(self, node, fqn: str, is_method: bool) -> CallableIR:
        args = node.args
        orig_pos = list(args.posonlyargs) + list(args.args)
        n_defaults = len(args.defaults)
        dropped = 0
        if is_method and orig_pos and orig_pos[0].arg in ("self", "cls"):
            dropped = 1
        params = []
        pos_idx = 0
        for i, a in enumerate(orig_pos):
            if i < dropped:
                continue
            kind = "POS_ONLY" if i < len(args.posonlyargs) else "POS_OR_KW"
            params.append(ParamIR(
                name=a.arg,
                position=pos_idx,
                kind=kind,
                annotation=self._unparse(a.annotation) if a.annotation else None,
                has_default=i >= len(orig_pos) - n_defaults,
            ))
            pos_idx += 1
        for a, d in zip(args.kwonlyargs, args.kw_defaults):
            params.append(ParamIR(
                name=a.arg,
                position=None,
                kind="KW_ONLY",
                annotation=self._unparse(a.annotation) if a.annotation else None,
                has_default=d is not None,
            ))
        if args.vararg:
            params.append(ParamIR(args.vararg.arg, None, "VAR_POS", None, False))
        if args.kwarg:
            params.append(ParamIR(args.kwarg.arg, None, "VAR_KW", None, False))
        return CallableIR(
            fqn=fqn,
            params=tuple(params),
            returns=self._unparse(node.returns) if node.returns else None,
            is_async=isinstance(node, ast.AsyncFunctionDef),
            is_method=is_method,
            decorators=tuple(self._unparse(d) for d in node.decorator_list),
            docstring=ast.get_docstring(node) or "",
        )

    @staticmethod
    def _unparse(node) -> str:
        try:
            return ast.unparse(node)
        except Exception:
            return ""


# ============================================================================
# Stage 3. HeuristicClassifier: deterministic pre-filter
# ============================================================================

class HeuristicClassifier:
    SINK_PARAM_TAXONOMY = {
        ("url", "uri", "endpoint", "str_or_url"): ("CWE-918", "ssrf", "HIGH"),
        ("sql", "query", "statement"): ("CWE-89", "sqli", "CRITICAL"),
        ("cmd", "command", "shell_cmd"): ("CWE-78", "cmdi", "CRITICAL"),
        ("path", "filename", "filepath"): ("CWE-22", "path_traversal", "HIGH"),
        ("redirect", "next", "return_url"): ("CWE-601", "open_redirect", "MEDIUM"),
        ("markup", "html"): ("CWE-79", "xss", "HIGH"),
        ("payload", "pickle_data"): ("CWE-502", "deserialization", "CRITICAL"),
    }
    NAME_DENYLIST = frozenset({
        "urlparse", "urljoin", "urlencode", "quote", "unquote", "parse_qs",
    })
    SANITIZER_NAME_RE = re.compile(r"(escape|sanitize|clean)[a-z_]*$", re.I)
    GUARD_NAME_RE = re.compile(r"^(is_|check_|verify_|validate_|ensure_)")

    def classify(self, ir: ModuleIR):
        decisions, unresolved = [], []
        for fn in ir.all_callables():
            c = self._classify_one(fn)
            if c is not None:
                decisions.append(c)
            else:
                unresolved.append(fn)
        return decisions, unresolved

    def _classify_one(self, fn: CallableIR) -> Optional[Classification]:
        tail = fn.fqn.split(".")[-1]
        low = tail.lower()

        if low not in self.NAME_DENYLIST:
            for p in fn.params:
                if p.position is None:
                    continue
                for names, (cwe, cat, sev) in self.SINK_PARAM_TAXONOMY.items():
                    if p.name.lower() in names:
                        return Classification(
                            fqn=fn.fqn, role="sink", confidence=0.9,
                            rationale=f"heuristic: param '{p.name}' ~ {cat}",
                            cwe=cwe, category=cat, severity=sev,
                            dangerous_args=(p.position,),
                            dangerous_keywords=(p.name,),
                        )

        if self.SANITIZER_NAME_RE.search(low):
            return Classification(
                fqn=fn.fqn, role="sanitizer", confidence=0.8,
                rationale=f"heuristic: name '{tail}'",
                clears_cwes=(),
            )

        if self.GUARD_NAME_RE.match(low) and (fn.returns or "").strip() == "bool":
            for p in fn.params:
                if p.name and p.name.lower() in ("url", "uri", "redirect", "next"):
                    return Classification(
                        fqn=fn.fqn, role="predicate_guard", confidence=0.8,
                        rationale=f"heuristic: guard '{tail}' over '{p.name}'",
                        dangerous_keywords=(p.name,),
                    )
        return None


# ============================================================================
# Stage 4. LLMClassifier: abstraction and backends
# ============================================================================

SYSTEM_PROMPT = """You are a taint-model synthesizer for a Python SAST engine.
You classify library callables into taint roles and output STRICT JSON only.

ROLES (exact enum): sink | source | sanitizer | propagator | predicate_guard | type_model | none

HARD RULES (violations are rejected by a schema gate):
- "cwe" must match ^CWE-\\d+$ (only for sink role)
- "severity" in {LOW, MEDIUM, HIGH, CRITICAL}
- "dangerous_args" are 0-based indices over PUBLIC parameters (self/cls excluded)
- Use ONLY these capabilities: FILE_LIKE, PATH_LIKE
- Use ONLY these guard constraints: REDIRECT_TARGET_HOST_ALLOWED
- "from_arg" (propagator) is a non-negative integer or null
- Set "confidence" 0..1; if unsure, prefer role "none" over guessing
"""

RESPONSE_JSON_SCHEMA = {
    "type": "object",
    "required": ["entries"],
    "additionalProperties": False,
    "properties": {
        "entries": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["fqn", "role", "confidence", "rationale"],
                "additionalProperties": False,
                "properties": {
                    "fqn": {"type": "string"},
                    "role": {"enum": sorted(VALID_ROLES)},
                    "cwe": {"type": "string", "pattern": "^CWE-[0-9]+$"},
                    "category": {"enum": [
                        "ssrf", "sqli", "cmdi", "path_traversal", "open_redirect",
                        "xss", "deserialization", "xxe", "ssti", "code_exec",
                    ]},
                    "severity": {"enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                    "dangerous_args": {"type": "array", "items": {"type": "integer", "minimum": 0}},
                    "dangerous_keywords": {"type": "array", "items": {"type": "string"}},
                    "clears_cwes": {"type": "array", "items": {"type": "string", "pattern": "^CWE-[0-9]+$"}},
                    "from_arg": {"type": ["integer", "null"], "minimum": 0},
                    "to_result": {"type": "boolean"},
                    "wrapper_type": {"type": ["string", "null"]},
                    "proven_capabilities": {"type": "array", "items": {"enum": sorted(KNOWN_CAPABILITIES)}},
                    "source_kind": {"type": "string"},
                    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
                    "rationale": {"type": "string", "maxLength": 200},
                },
            },
        },
    },
}


class LLMClassifier:
    name = "abstract"

    def classify(self, batch, ir: ModuleIR, feedback: Optional[str] = None):
        raise NotImplementedError

    def classify_all(self, fns, ir: ModuleIR, feedback: Optional[str] = None):
        out = []
        for i in range(0, len(fns), DEFAULT_LLM_BATCH):
            out.extend(self.classify(fns[i:i + DEFAULT_LLM_BATCH], ir, feedback=feedback))
        return out


class NullLLMClassifier(LLMClassifier):
    name = "null"

    def classify(self, batch, ir: ModuleIR, feedback: Optional[str] = None):
        return []


class CachedLLMClassifier(LLMClassifier):
    name = "cache"

    def __init__(self, cache_path: str):
        self.cache_path = cache_path
        self._entries = {}
        if os.path.isfile(cache_path):
            with open(cache_path, "r", encoding="utf-8") as f:
                for line in f:
                    rec = json.loads(line)
                    self._entries[rec["key"]] = rec["entries"]

    @staticmethod
    def key(ir: ModuleIR, fqns) -> str:
        h = hashlib.sha256()
        h.update(ir.stub_hash.encode())
        h.update(PROMPT_VERSION.encode())
        for q in sorted(fqns):
            h.update(q.encode())
        return h.hexdigest()

    def classify(self, batch, ir: ModuleIR, feedback: Optional[str] = None):
        key = self.key(ir, [f.fqn for f in batch])
        raw = self._entries.get(key, [])
        return [Classification.from_dict(d) for d in raw]


class OpenAICompatClassifier(LLMClassifier):
    name = "openai"

    def __init__(self):
        self.base_url = os.environ.get(
            "SECURITY_AUDITOR_LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
        self.api_key = os.environ.get("SECURITY_AUDITOR_LLM_API_KEY", "")
        self.model = os.environ.get("SECURITY_AUDITOR_LLM_MODEL", "gpt-4o-mini")
        if not self.api_key:
            raise SystemExit(
                "[LLMClassifier] SECURITY_AUDITOR_LLM_API_KEY is not set; "
                "use --llm-backend null (offline) or cache")

    def classify(self, batch, ir: ModuleIR, feedback: Optional[str] = None):
        payload = {
            "model": self.model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": self._user_prompt(batch, ir, feedback)},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "taint_model_batch",
                    "strict": True,
                    "schema": RESPONSE_JSON_SCHEMA,
                },
            },
        }
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=300) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        content = body["choices"][0]["message"]["content"]
        data = json.loads(content)
        return [Classification.from_dict(d) for d in data.get("entries", [])]

    @staticmethod
    def _user_prompt(batch, ir: ModuleIR, feedback: Optional[str]) -> str:
        sigs = []
        for fn in batch:
            sigs.append({
                "fqn": fn.fqn,
                "params": [
                    {"name": p.name, "position": p.position, "kind": p.kind,
                     "annotation": p.annotation, "has_default": p.has_default}
                    for p in fn.params
                ],
                "returns": fn.returns,
                "is_async": fn.is_async,
                "docstring": (fn.docstring or "")[:400],
            })
        prompt = json.dumps({
            "package": ir.package,
            "version": ir.version,
            "stub_origin": ir.stub_origin,
            "signatures": sigs,
        }, ensure_ascii=False, indent=2)
        if feedback:
            prompt += (
                "\n\nPREVIOUS OUTPUT WAS REJECTED BY THE SCHEMA GATE. "
                "Fix these errors and regenerate:\n" + feedback
            )
        return prompt


def build_llm_backend(name: str, cache_path: Optional[str]) -> LLMClassifier:
    if name == "null":
        return NullLLMClassifier()
    if name == "cache":
        return CachedLLMClassifier(cache_path or ".cache/llm_models.jsonl")
    if name == "openai":
        return OpenAICompatClassifier()
    raise SystemExit(f"[LLMClassifier] unknown backend: {name}")


# ============================================================================
# Recipe Loader & Merger (Phase 2 Overlay System)
# ============================================================================

class RecipeLoader:
    def __init__(self, recipes_dir: Optional[str] = None):
        self.recipes_dir = recipes_dir

    def load(self, package: str) -> Tuple[Optional[dict], Optional[str], Optional[str]]:
        if not self.recipes_dir:
            return None, None, None
        path = os.path.join(self.recipes_dir, f"{package}.yaml")
        if not os.path.isfile(path):
            return None, None, None
        import yaml
        with open(path, "r", encoding="utf-8") as f:
            content = f.read()
        rec = yaml.safe_load(content) or {}
        h = hashlib.sha256(content.encode("utf-8")).hexdigest()
        return rec, path, h


class RecipeMerger:
    @staticmethod
    def merge(pack: dict, recipe: dict) -> dict:
        pack_types = pack.setdefault("types", {})
        for t_name, t_val in recipe.get("types", {}).items():
            if t_name not in pack_types:
                pack_types[t_name] = t_val
            else:
                tgt = pack_types[t_name]
                tgt_m = tgt.setdefault("methods", {})
                for m_name, m_val in t_val.get("methods", {}).items():
                    tgt_m[m_name] = m_val
                tgt_a = tgt.setdefault("attributes", {})
                for a_name, a_val in t_val.get("attributes", {}).items():
                    tgt_a[a_name] = a_val
                if "proven_capabilities" in t_val:
                    tgt["proven_capabilities"] = list(set(
                        tgt.get("proven_capabilities", []) + t_val["proven_capabilities"]))

        recipe_sinks = recipe.get("sinks", [])
        if recipe_sinks:
            recipe_fqns = {fqn for s in recipe_sinks for fqn in s.get("fqns", [])}
            filtered_sinks = []
            for s in pack.get("sinks", []):
                new_fqns = [f for f in s.get("fqns", []) if f not in recipe_fqns]
                if new_fqns:
                    filtered_sinks.append({**s, "fqns": new_fqns})
            pack["sinks"] = PackEmitter._merge_sinks(filtered_sinks + recipe_sinks)

        if "sources" in recipe:
            pack["sources"] = pack.get("sources", []) + recipe["sources"]
        if "sanitizers" in recipe:
            pack["sanitizers"] = pack.get("sanitizers", []) + recipe["sanitizers"]
        if "propagators" in recipe:
            pack["propagators"] = pack.get("propagators", []) + recipe["propagators"]
        if "predicate_guards" in recipe:
            pack["predicate_guards"] = pack.get("predicate_guards", []) + recipe["predicate_guards"]

        return pack


# ============================================================================
# Stage 5. PackEmitter: canonical rules/models style
# ============================================================================

class PackEmitter:
    def emit(self, ir: ModuleIR, decisions, version: str = "0.1.0") -> dict:
        types_map: dict = {}
        sinks: list = []
        sources: list = []
        sanitizers: list = []
        propagators: list = []
        guards: list = []

        for c in sorted(decisions, key=lambda x: x.fqn):
            if c.role == "none" or c.confidence < CONFIDENCE_FLOOR:
                continue
            if c.role == "sink":
                if not c.cwe:
                    continue
                if self._is_method_fqn(ir, c.fqn):
                    cls_fqn, m_name = c.fqn.rsplit(".", 1)
                    t = types_map.setdefault(cls_fqn, {"methods": {}})
                    t["methods"][m_name] = {
                        "is_sink": True,
                        "cwe": c.cwe,
                        "dangerous_args": list(c.dangerous_args),
                        "dangerous_keywords": list(c.dangerous_keywords),
                    }
                else:
                    sinks.append({
                        "cwe": c.cwe,
                        "category": c.category or "",
                        "severity": c.severity or "HIGH",
                        "fqns": [c.fqn],
                        "dangerous_args": list(c.dangerous_args),
                        "dangerous_keywords": list(c.dangerous_keywords),
                    })
            elif c.role == "sanitizer":
                sanitizers.append({
                    "fqn": c.fqn,
                    "clears_cwes": list(c.clears_cwes),
                    "target_arg": c.from_arg if c.from_arg is not None else 0,
                })
            elif c.role == "propagator":
                entry = {"fqn": c.fqn, "from_arg": c.from_arg, "to_result": c.to_result}
                if c.wrapper_type:
                    entry["wrapper_type"] = c.wrapper_type
                propagators.append(entry)
            elif c.role == "predicate_guard":
                guards.append({
                    "fqn": c.fqn,
                    "constraint": "REDIRECT_TARGET_HOST_ALLOWED",
                    "target_kwarg": c.dangerous_keywords[0] if c.dangerous_keywords else "url",
                })
            elif c.role == "source":
                sources.append({
                    "entrypoint_annotations": [c.fqn],
                    "mark_kind": c.source_kind or f"{ir.package}.request",
                })

        return {
            "name": ir.package,
            "version": str(version),
            "framework": ir.package,
            "description": (
                f"Auto-synthesized model pack for {ir.package} "
                f"(stub_origin={ir.stub_origin}, prompt_v{PROMPT_VERSION})."
            ),
            "types": types_map,
            "sinks": self._merge_sinks(sinks),
            "sources": sources,
            "sanitizers": sanitizers,
            "propagators": propagators,
            "predicate_guards": guards,
        }

    @staticmethod
    def _is_method_fqn(ir: ModuleIR, fqn: str) -> bool:
        if "." not in fqn:
            return False
        cls_fqn, m_name = fqn.rsplit(".", 1)
        cls = ir.classes.get(cls_fqn)
        return bool(cls and m_name in cls.methods)

    @staticmethod
    def _merge_sinks(sinks):
        groups: dict = {}
        for s in sinks:
            key = (s["cwe"], s.get("category", ""), s.get("severity", "HIGH"),
                   tuple(s.get("dangerous_args", ())), tuple(s.get("dangerous_keywords", ())))
            groups.setdefault(key, {**s, "fqns": []})["fqns"].extend(s["fqns"])
        out = []
        for g in groups.values():
            g["fqns"] = sorted(set(g["fqns"]))
            out.append(g)
        out.sort(key=lambda g: (g["cwe"], g.get("dangerous_args", ())))
        return out


# ============================================================================
# Stage 6. SchemaGate: validate packs before they reach the engine
# ============================================================================

@dataclass
class SmokeCase:
    name: str
    code: str
    expected_cwes: list


class SchemaGate:
    def __init__(self, allow_new_capabilities: bool = False, skip_smoke: bool = False):
        from security_auditor.analysis.models_loader import create_default_registry
        self._builtin = create_default_registry()
        self._allow_new_caps = allow_new_capabilities
        self._skip_smoke = skip_smoke

    def validate(self, pack: dict, smokes) -> list:
        from security_auditor.analysis.models_loader import ModelRegistry
        reg = ModelRegistry()
        reg.load_pack_dict(pack, origin="synthesizer://" + pack.get("name", "?"), strict=True)
        warnings = self._stage_a2(pack)
        if not self._skip_smoke and smokes:
            self._run_smokes(reg, smokes)
        return warnings

    def _stage_a2(self, pack: dict) -> list:
        from security_auditor.analysis.models_schema import SchemaValidationError

        warnings = []
        name = pack.get("name", "")
        if name in self._builtin.packs:
            warnings.append(
                f"A2 WARN: package name '{name}' conflicts with a built-in package; "
                f"loading both into one registry will COMPLETELY replace the built-in package "
                f"(register_pack semantics). Check that this is intentional.")

        seen_fqns = set()
        for sink in pack.get("sinks", []):
            for fqn in sink["fqns"]:
                if fqn in seen_fqns:
                    raise SchemaValidationError(
                        f"A2: duplicate FQN '{fqn}' within package '{name}'")
                seen_fqns.add(fqn)
                if "." not in fqn:
                    raise SchemaValidationError(
                        f"A2: bare FQN '{fqn}' without a module hijacks "
                        f"sinks_by_tail for ALL '*.{fqn}' calls in the analysis.")
                tail = fqn.split(".")[-1]
                builtin_tails = self._builtin.sinks_by_tail.get(tail, [])
                if builtin_tails and fqn not in self._builtin.sinks_by_fqn:
                    builtin_cwes = {s.cwe for s in builtin_tails}
                    if sink["cwe"] not in builtin_cwes:
                        raise SchemaValidationError(
                            f"A2: semantic tail conflict '{fqn}' ({sink['cwe']}): "
                            f"tail '{tail}' is already indexed by a built-in with CWE "
                            f"{sorted(builtin_cwes)} — ambiguous matching.")
                    warnings.append(
                        f"A2 WARN: tail overlap '{fqn}' with built-in (tail '{tail}', "
                        f"matching CWE: {sorted(builtin_cwes)}) — allowed, review recommended.")
                if fqn in self._builtin.sinks_by_fqn:
                    warnings.append(
                        f"A2 WARN: FQN '{fqn}' is already declared in a built-in package "
                        f"(duplicate registration when loaded together).")
            for cap in sink.get("suppress_if_capabilities", []) + sink.get("requires_capabilities", []):
                self._check_capability(cap, warnings)

        for t_fqn, t in (pack.get("types") or {}).items():
            for cap in t.get("proven_capabilities", []) or []:
                self._check_capability(cap, warnings)
            for attr in (t.get("attributes") or {}).values():
                if isinstance(attr, dict):
                    for cap in attr.get("proven_capabilities", []) or []:
                        self._check_capability(cap, warnings)

        for g in pack.get("predicate_guards", []):
            constraint = g.get("constraint", "")
            if constraint not in KNOWN_CONSTRAINTS:
                raise SchemaValidationError(
                    f"A2: unknown constraint '{constraint}' in guard '{g.get('fqn')}'; "
                    f"the engine will not execute it (the guard will be inert). "
                    f"Known: {sorted(KNOWN_CONSTRAINTS)}")
        return warnings

    def _check_capability(self, cap: str, warnings: list) -> None:
        from security_auditor.analysis.models_schema import SchemaValidationError
        if cap not in KNOWN_CAPABILITIES:
            if self._allow_new_caps:
                warnings.append(f"A2 WARN: new capability '{cap}' (--allow-new-capabilities)")
            else:
                raise SchemaValidationError(
                    f"A2: unknown capability '{cap}'; known: {sorted(KNOWN_CAPABILITIES)}. "
                    f"A typo here would silently disable suppression. "
                    f"If the capability is intentional, use --allow-new-capabilities.")

    def _run_smokes(self, reg, smokes) -> None:
        from security_auditor.analysis.engine import CrossModuleTaintEngine
        from security_auditor.analysis.frameworks import FrameworkSummaryRegistry
        from security_auditor.analysis.models_schema import SchemaValidationError

        for case in smokes:
            engine = CrossModuleTaintEngine(
                assume_params_tainted=True,
                frameworks=FrameworkSummaryRegistry(registry=reg, disable_legacy_tables=True),
                disable_legacy_tables=True,
            )
            got = sorted({f.cwe for f in engine.analyze_source_code(case.code)})
            want = sorted(case.expected_cwes)
            if got != want:
                raise SchemaValidationError(
                    f"Stage B smoke '{case.name}': expected {want}, got {got}.\n"
                    f"--- case code ---\n{case.code}")


# --- Smoke-case generator with support for keyword-only sinks ---

def build_smoke_cases(pack: dict, ir: ModuleIR) -> list:
    cases = []
    for sink in pack.get("sinks", []):
        cwe = sink["cwe"]
        args = sink.get("dangerous_args") or []
        kws = sink.get("dangerous_keywords") or []
        for fqn in sink["fqns"]:
            mod, fn = fqn.rsplit(".", 1)
            if args:
                pos = args[0]
                vals = ['"safe"'] * (pos + 1)
                vals[pos] = "tainted"
                call_t = f"{mod}.{fn}({', '.join(vals)})"
                safe_vals = ['"safe"'] * (pos + 1)
                call_s = f"{mod}.{fn}({', '.join(safe_vals)})"
            elif kws:
                kw = kws[0]
                call_t = f"{mod}.{fn}({kw}=tainted)"
                call_s = f"{mod}.{fn}({kw}=\"safe\")"
            else:
                continue
            cases.append(SmokeCase(
                name=f"sink:{fqn}:tainted",
                code=f"import {mod}\ndef handler(tainted):\n    {call_t}\n",
                expected_cwes=[cwe],
            ))
            cases.append(SmokeCase(
                name=f"sink:{fqn}:const",
                code=f"import {mod}\ndef handler(tainted):\n    {call_s}\n",
                expected_cwes=[],
            ))
    for t_fqn, t in (pack.get("types") or {}).items():
        mod, cls = t_fqn.rsplit(".", 1)
        for m_name, m in (t.get("methods") or {}).items():
            if not m.get("is_sink"):
                continue
            cwe = m["cwe"]
            args = m.get("dangerous_args") or []
            kws = m.get("dangerous_keywords") or []
            if args:
                pos = args[0]
                vals = ['"safe"'] * (pos + 1)
                vals[pos] = "tainted"
                call_t = f"_c.{m_name}({', '.join(vals)})"
                safe_vals = ['"safe"'] * (pos + 1)
                call_s = f"_c.{m_name}({', '.join(safe_vals)})"
            elif kws:
                kw = kws[0]
                call_t = f"_c.{m_name}({kw}=tainted)"
                call_s = f"_c.{m_name}({kw}=\"safe\")"
            else:
                continue
            cases.append(SmokeCase(
                name=f"method-sink:{t_fqn}.{m_name}:tainted",
                code=f"import {mod}\ndef handler(tainted):\n    _c = {mod}.{cls}()\n    {call_t}\n",
                expected_cwes=[cwe],
            ))
            cases.append(SmokeCase(
                name=f"method-sink:{t_fqn}.{m_name}:const",
                code=f"import {mod}\ndef handler(tainted):\n    _c = {mod}.{cls}()\n    {call_s}\n",
                expected_cwes=[],
            ))
    return cases


# ============================================================================
# Stage 7. AtomicWriter + provenance
# ============================================================================

class _FlowListDumper(__import__("yaml").SafeDumper):
    """Render short scalar lists in flow style ([url], [1]), as in gold packs."""


def _repr_list(dumper, data):
    flow = bool(data) and all(isinstance(x, (str, int)) for x in data) and len(data) <= 6
    return dumper.represent_sequence("tag:yaml.org,2002:seq", data, flow_style=flow)


_FlowListDumper.add_representer(list, _repr_list)


class AtomicWriter:
    def write(self, pack: dict, out_dir: str, ir: ModuleIR, llm_backend: str,
              warnings: list, recipe_path: Optional[str] = None,
              recipe_hash: Optional[str] = None) -> str:
        import yaml

        os.makedirs(out_dir, exist_ok=True)
        text = yaml.dump(pack, Dumper=_FlowListDumper, sort_keys=False,
                         allow_unicode=True, width=120)
        text = re.sub(r'^version: (.+)$', 'version: "\\1"', text, flags=re.M)

        out_path = os.path.join(out_dir, f"{pack['name']}.yaml")
        fd, tmp = tempfile.mkstemp(dir=out_dir, suffix=".yaml.tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(text)
            os.replace(tmp, out_path)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)

        prov = {
            "package": ir.package,
            "package_version": ir.version,
            "stub_origin": ir.stub_origin,
            "stub_hash": ir.stub_hash,
            "recipe_path": recipe_path,
            "recipe_hash": recipe_hash,
            "llm_backend": llm_backend,
            "prompt_version": PROMPT_VERSION,
            "gate_warnings": warnings,
        }
        with open(os.path.join(out_dir, f"{pack['name']}.prov.json"), "w",
                  encoding="utf-8") as f:
            json.dump(prov, f, indent=2, ensure_ascii=False)
        return out_path


# ============================================================================
# Compare with the gold pack (--compare)
# ============================================================================

def compare_with_gold(pack: dict, gold_path: str, package: str) -> int:
    from security_auditor.analysis.models_loader import ModelRegistry

    reg = ModelRegistry()
    reg.load_file(gold_path)

    gold_sinks, gold_methods = {}, {}
    for s in reg.sinks:
        for fqn in s.fqns:
            if fqn.split(".")[0] == package:
                gold_sinks[fqn] = (s.cwe, tuple(s.dangerous_args), tuple(sorted(s.dangerous_keywords)))
    for t_fqn, t in reg.types.items():
        if t_fqn.split(".")[0] == package:
            for m_name, ms in t.methods.items():
                if ms.is_sink and ms.sink_cwe:
                    gold_methods[f"{t_fqn}.{m_name}"] = (
                        ms.sink_cwe, tuple(ms.dangerous_args), tuple(sorted(ms.dangerous_keywords)))

    gen_sinks, gen_methods = {}, {}
    for s in pack.get("sinks", []):
        for fqn in s["fqns"]:
            gen_sinks[fqn] = (s["cwe"], tuple(s.get("dangerous_args", ())),
                              tuple(sorted(s.get("dangerous_keywords", ()))))
    for t_fqn, t in (pack.get("types") or {}).items():
        for m_name, m in (t.get("methods") or {}).items():
            if m.get("is_sink"):
                gen_methods[f"{t_fqn}.{m_name}"] = (
                    m["cwe"], tuple(m.get("dangerous_args", ())),
                    tuple(sorted(m.get("dangerous_keywords", ()))))

    rc = 0
    for label, gold, gen in (("module sinks", gold_sinks, gen_sinks),
                             ("type methods", gold_methods, gen_methods)):
        print(f"\n=== compare[{label}] gold={len(gold)} generated={len(gen)} ===")
        for fqn in sorted(gold):
            if fqn not in gen:
                print(f"  MISSING   {fqn}: gold={gold[fqn]}")
                rc = 1
            else:
                g, n = gold[fqn], gen[fqn]
                if g[0] != n[0] or g[1] != n[1]:
                    print(f"  MISMATCH  {fqn}: gold={g} gen={n}")
                    rc = 1
                elif g[2] != n[2]:
                    print(f"  INFO-KW   {fqn}: gold_kw={g[2]} gen_kw={n[2]} (args/cwe match)")
                else:
                    print(f"  MATCH     {fqn}")
        for fqn in sorted(set(gen) - set(gold)):
            print(f"  EXTRA     {fqn}: gen={gen[fqn]} (coverage beyond gold)")
    return rc


# ============================================================================
# Drift detection (--check-drift)
# ============================================================================

def check_drift(out_dir: str, package: str, current_hash: str) -> int:
    prov_path = os.path.join(out_dir, f"{package}.prov.json")
    if not os.path.isfile(prov_path):
        print(f"[drift] prov.json missing: {prov_path}")
        return 3
    with open(prov_path, "r", encoding="utf-8") as f:
        prov = json.load(f)
    old = prov.get("stub_hash")
    if old != current_hash:
        print(f"[drift] stub_hash changed: {old[:12]} -> {current_hash[:12]}; resynthesis required")
        return 3
    print(f"[drift] OK: stubs for {package} have not changed ({old[:12]})")
    return 0


# ============================================================================
# CLI
# ============================================================================

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="LLM-Synthesizer: YAML model packs from PyPI library .pyi stubs")
    ap.add_argument("packages", nargs="+", help="Target packages (boto3 httpx aiohttp ...)")
    ap.add_argument("--stub-file", help="Explicit .pyi file/directory (one package at a time)")
    ap.add_argument("--recipes-dir", help="Recipe directory (recipes/*.yaml)")
    ap.add_argument("--typeshed", help="Path to the typeshed root (stubs/<pkg>/...)")
    ap.add_argument("--out", default=os.path.join("rules", "models", "generated"))
    ap.add_argument("--pack-version", default="0.1.0")
    ap.add_argument("--compare", help="Gold YAML for coverage comparison (verification mode)")
    ap.add_argument("--smoke", dest="smoke", action="store_true", default=True,
                    help="Stage-B smoke tests through the engine (default: on)")
    ap.add_argument("--no-smoke", dest="smoke", action="store_false")
    ap.add_argument("--llm-backend", choices=["null", "cache", "openai"], default="null",
                    help="null=offline heuristics only; cache=replay; openai=live LLM")
    ap.add_argument("--cache", help="Path to the .jsonl cache of LLM responses")
    ap.add_argument("--allow-new-capabilities", action="store_true")
    ap.add_argument("--check-drift", action="store_true",
                    help="Compare stub_hash with prov.json and exit (RC=3 on drift)")
    args = ap.parse_args(argv)

    if args.stub_file and len(args.packages) != 1:
        ap.error("--stub-file supports exactly one package per run")

    resolver = StubResolver()
    parser = StubParser()
    heur = HeuristicClassifier()
    llm = build_llm_backend(args.llm_backend, args.cache)
    emitter = PackEmitter()
    recipe_loader = RecipeLoader(args.recipes_dir)
    gate = SchemaGate(allow_new_capabilities=args.allow_new_capabilities,
                      skip_smoke=not args.smoke)
    writer = AtomicWriter()

    rc = 0
    for package in args.packages:
        print(f"\n########## {package} ##########")
        paths, origin = resolver.resolve(
            package, stub_file=args.stub_file, typeshed_dir=args.typeshed)
        version = resolver.package_version(package)

        if paths is None:
            print(f"[1] StubResolver: stubs not found; fallback to runtime inspect "
                  f"is NOT implemented in offline mode — skipping {package}")
            rc = 4
            continue
        print(f"[1] StubResolver: origin={origin}, files={len(paths)}")

        ir = parser.parse(paths, package, origin, version)
        print(f"[2] StubParser: classes={len(ir.classes)}, functions={len(ir.functions)}, "
              f"stub_hash={ir.stub_hash[:12]}")

        if args.check_drift:
            rc = max(rc, check_drift(args.out, package, ir.stub_hash))
            continue

        decisions, unresolved = heur.classify(ir)
        print(f"[3] HeuristicClassifier: resolved={len(decisions)}, queued for LLM={len(unresolved)}")

        recipe, recipe_path, recipe_hash = recipe_loader.load(package)
        if recipe:
            print(f"[3.5] RecipeLoader: loaded recipe {recipe_path} (hash={recipe_hash[:12]})")

        feedback = None
        pack = None
        llm_decisions = []
        attempts = LLM_MAX_ATTEMPTS if args.llm_backend != "null" else 1
        for attempt in range(1, attempts + 1):
            if unresolved and args.llm_backend != "null":
                llm_decisions = llm.classify_all(unresolved, ir, feedback=feedback)
                print(f"[4] LLMClassifier({llm.name}): attempt {attempt}, "
                      f"classified={len(llm_decisions)}")
            pack = emitter.emit(ir, decisions + llm_decisions, version=args.pack_version)
            if recipe:
                pack = RecipeMerger.merge(pack, recipe)
            smokes = build_smoke_cases(pack, ir) if args.smoke else []
            try:
                warnings = gate.validate(pack, smokes)
                for w in warnings:
                    print(f"[6] {w}")
                print(f"[6] SchemaGate: Stage A/A2/B passed "
                      f"(smoke cases: {len(smokes)})")
                break
            except Exception as ex:
                feedback = str(ex)
                print(f"[6] SchemaGate REJECT (attempt {attempt}/{attempts}): {ex}")
                if attempt == attempts:
                    print(f"[6] Gate failed — pack NOT written.")
                    rc = 2
                    pack = None
        if pack is None:
            continue

        out_path = writer.write(pack, args.out, ir, llm.name, warnings,
                                recipe_path=recipe_path, recipe_hash=recipe_hash)
        print(f"[7] AtomicWriter: wrote {out_path} (+ .prov.json)")

        if args.compare:
            rc = max(rc, compare_with_gold(pack, args.compare, package))

    return rc


if __name__ == "__main__":
    sys.exit(main())
