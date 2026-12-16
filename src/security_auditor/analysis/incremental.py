"""Safe incremental repository analysis backed by a SQLite summary cache.

The cache stores only JSON and scalar data (never pickle), so a tampered cache
cannot trigger code execution.  Source and semantic AST hashes are tracked per
module. A change invalidates its conservative connected component across both
imports and the previous call graph; unaffected components are represented by
cached symbol metadata and immutable return summaries.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import sqlite3
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from .engine import CrossModuleTaintEngine
from .fingerprint import AnalysisFingerprint
from .symbols import (MODULE_FUNC_SUFFIX, CallGraph, ClassInfo, FunctionInfo,
                      ModuleInfo, RepositoryIndex)
from .values import TaintFact, TaintMark, UrlShape, Value
from .v2 import HardenedASTTestClassifier

try:  # normal package import
    from security_auditor.taint.ir import TaintFinding, TaintNode, TaintNodeType
except Exception:
    try:
        from security_auditor.taint.ir import TaintFinding, TaintNode, TaintNodeType
    except Exception:  # pragma: no cover - relative fallback
        from ..taint.ir import TaintFinding, TaintNode, TaintNodeType

CACHE_SCHEMA = 8
CACHE_DIRNAME = ".sec-audit"
CACHE_FILENAME = "analysis-cache.sqlite3"
SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "venv", "node_modules", ".tox", CACHE_DIRNAME})


def _digest(data: bytes) -> str:
    return hashlib.blake2b(data, digest_size=20).hexdigest()


def _semantic_ast_hash(source: str) -> str:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return "syntax:" + _digest(source.encode("utf-8", "surrogatepass"))
    payload = ast.dump(tree, annotate_fields=True, include_attributes=False)
    return _digest(payload.encode("utf-8"))


def _json_dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def value_to_data(value: Value) -> Dict[str, Any]:
    return {
        "facts": [{
            "mark": {"kind": f.mark.kind, "file": f.mark.file, "line": f.mark.line,
                     "snippet": f.mark.snippet},
            "sanitized": sorted(f.sanitized), "hops": list(f.hops),
        } for f in sorted(value.facts)],
        "objs": sorted(value.objs), "callables": sorted(value.callables),
        "types": sorted(value.types),
        "constraints": sorted(value.constraints),
        "constants": sorted(value.constants),
        "constants_widened": value.constants_widened,
        "urls": [{"scheme": u.scheme, "host": u.host,
                  "path_tainted": u.path_tainted, "raw_host": u.raw_host} for u in sorted(value.urls)],
    }


def value_from_data(data: Mapping[str, Any]) -> Value:
    facts = []
    for item in data.get("facts", ()):
        mark_data = item["mark"]
        mark = TaintMark(kind=str(mark_data["kind"]), file=str(mark_data["file"]),
                         line=int(mark_data["line"]), snippet=str(mark_data.get("snippet", "")))
        facts.append(TaintFact(mark=mark,
                               sanitized=frozenset(map(str, item.get("sanitized", ()))),
                               hops=tuple(map(str, item.get("hops", ())))))
    urls = [UrlShape(scheme=str(u.get("scheme", "")),
                     host=str(u.get("host", "unknown")),
                     path_tainted=bool(u.get("path_tainted", False)),
                     raw_host=str(u.get("raw_host", "")))
            for u in data.get("urls", ()) if isinstance(u, dict)]
    return Value(facts=frozenset(facts),
                 objs=frozenset(map(str, data.get("objs", ()))),
                 callables=frozenset(map(str, data.get("callables", ()))),
                 types=frozenset(map(str, data.get("types", ()))),
                 constraints=frozenset(map(str, data.get("constraints", ()))),
                 constants=frozenset(map(str, data.get("constants", ()))),
                 constants_widened=bool(data.get("constants_widened", False)),
                 urls=frozenset(urls))


def finding_to_data(finding: TaintFinding) -> Dict[str, Any]:
    return finding.to_dict()


def finding_from_data(data: Mapping[str, Any]) -> TaintFinding:
    def node(raw: Mapping[str, Any]) -> TaintNode:
        return TaintNode(str(raw["node_id"]), TaintNodeType(str(raw["node_type"])),
                         str(raw["symbol_name"]), str(raw["file_path"]),
                         int(raw["line_no"]), str(raw.get("code_snippet", "")),
                         int(raw.get("col_no", 0) or 0),
                         int(raw.get("end_line_no", raw["line_no"]) or raw["line_no"]),
                         int(raw.get("end_col_no", raw.get("col_no", 0)) or 0))
    result = TaintFinding(str(data["finding_id"]), str(data["cwe"]),
                          str(data["severity"]), node(data["source"]),
                          node(data["sink"]), list(data.get("taint_path", ())),
                           list(data.get("sanitizers_found", ())),
                           str(data.get("category", "dataflow_vulnerability")),
                           tier=str(data.get("tier", "strict")),
                           evidence=list(data.get("evidence", ())))
    result.confidence = float(data.get("confidence", result.confidence))
    return result


@dataclass
class IncrementalResult:
    findings: List[TaintFinding]
    stats: Dict[str, Any]


class _Cache:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
        self.degraded: Optional[str] = None
        self.db = self._open(path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    #: Bump whenever the *table shape* below changes.
    TABLE_VERSION = 1

    _DDL = """
            CREATE TABLE IF NOT EXISTS kv (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS modules (
                path TEXT PRIMARY KEY,
                module_name TEXT NOT NULL,
                mtime_ns INTEGER NOT NULL,
                size INTEGER NOT NULL,
                source_hash TEXT NOT NULL,
                ast_hash TEXT NOT NULL,
                metadata TEXT NOT NULL
            );
    """

    _EXPECTED = {
        "kv": {"key", "value"},
        "modules": {"path", "module_name", "mtime_ns", "size",
                    "source_hash", "ast_hash", "metadata"},
    }

    def _connect(self, path: Path) -> sqlite3.Connection:
        db = sqlite3.connect(str(path), timeout=30.0,
                             isolation_level="DEFERRED")
        # WAL lets one writer coexist with concurrent readers, which is the
        # normal shape of a CI fleet sharing a warm cache volume.
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        # Long timeout: a cold monorepo scan can hold the write lock for
        # seconds, and failing the build over lock contention is worse
        # than waiting for it.
        db.execute("PRAGMA busy_timeout=30000")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def _open(self, path: Path) -> sqlite3.Connection:
        """Open the cache, migrating or rebuilding it as required.

        A cache is an optimisation, never a source of truth, so every
        failure mode degrades to a rebuilt empty cache (and records the
        reason in ``self.degraded``) rather than aborting the scan.
        """
        try:
            db = self._connect(path)
            db.executescript(self._DDL)
            db.commit()
            if self._schema_matches(db):
                return db
            self.degraded = "cache table shape mismatch; rebuilt"
            db.close()
        except sqlite3.DatabaseError as exc:
            self.degraded = "cache unreadable (%s); rebuilt" % exc
        return self._rebuild(path)

    def _schema_matches(self, db: sqlite3.Connection) -> bool:
        try:
            for table, expected in self._EXPECTED.items():
                cols = {row[1] for row in
                        db.execute("PRAGMA table_info(%s)" % table)}
                if not expected.issubset(cols):
                    return False
            row = db.execute(
                "SELECT value FROM kv WHERE key='table_version'").fetchone()
        except sqlite3.DatabaseError:
            return False
        if row is None:
            return True  # fresh cache; replace() stamps the version
        try:
            return int(json.loads(row[0])) == self.TABLE_VERSION
        except (TypeError, ValueError):
            return False

    def _rebuild(self, path: Path) -> sqlite3.Connection:
        for suffix in ("", "-wal", "-shm"):
            try:
                Path(str(path) + suffix).unlink()
            except (FileNotFoundError, OSError):
                pass
        db = self._connect(path)
        db.executescript(self._DDL)
        db.commit()
        return db

    def close(self) -> None:
        self.db.close()

    def get_json(self, key: str, default: Any) -> Any:
        row = self.db.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row[0])
        except (TypeError, ValueError):
            return default

    def modules(self) -> Dict[str, Dict[str, Any]]:
        rows = self.db.execute(
            "SELECT path,module_name,mtime_ns,size,source_hash,ast_hash,metadata FROM modules"
        ).fetchall()
        out = {}
        for path, module, mtime, size, source_hash, ast_hash, metadata in rows:
            try:
                decoded = json.loads(metadata)
            except (TypeError, ValueError):
                decoded = {}
            out[path] = {"path": path, "module_name": module, "mtime_ns": mtime,
                         "size": size, "source_hash": source_hash,
                         "ast_hash": ast_hash, "metadata": decoded}
        return out

    def replace(self, kv: Mapping[str, Any],
                modules: Mapping[str, Mapping[str, Any]]) -> bool:
        """Atomically swap the whole cache contents.

        Uses ``BEGIN IMMEDIATE`` so the write lock is taken *before* the
        first DELETE. Under a DEFERRED transaction two concurrent CI jobs
        can both enter the block and the loser fails mid-write, leaving a
        cache whose ``kv`` no longer agrees with ``modules`` -- a torn
        cache that would be silently trusted on the next run.

        Returns:
            True if the swap committed; False if another writer held the
            lock. A lost race is benign: the winner's cache is equally
            valid, so we simply skip persisting ours.
        """
        payload = dict(kv)
        payload["table_version"] = self.TABLE_VERSION
        try:
            self.db.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as exc:
            self.degraded = "cache write lock unavailable: %s" % exc
            return False
        try:
            self.db.execute("DELETE FROM kv")
            self.db.executemany(
                "INSERT INTO kv(key,value) VALUES(?,?)",
                [(key, _json_dumps(value)) for key, value in payload.items()])
            self.db.execute("DELETE FROM modules")
            self.db.executemany(
                "INSERT INTO modules(path,module_name,mtime_ns,size,source_hash,ast_hash,metadata) "
                "VALUES(?,?,?,?,?,?,?)",
                [(path, rec["module_name"], int(rec["mtime_ns"]), int(rec["size"]),
                  rec["source_hash"], rec["ast_hash"],
                  _json_dumps(rec.get("metadata", {})))
                 for path, rec in modules.items()])
        except (sqlite3.DatabaseError, TypeError, ValueError) as exc:
            self.db.rollback()
            self.degraded = "cache write failed: %s" % exc
            return False
        self.db.commit()
        return True


class IncrementalAnalyzer:
    """Whole-repository scanner with sound component-level invalidation."""

    def __init__(self, policy_path: Optional[str] = None,
                 assume_params_tainted: bool = False,
                 cache_path: Optional[str] = None,
                 max_incremental_fraction: float = 0.70,
                 models_dir: Optional[str] = None,
                 max_files: int = 20000,
                 max_file_bytes: int = 8 << 20,
                 ffi_targets=None) -> None:
        self.policy_path = policy_path
        self.assume_params_tainted = assume_params_tainted
        self.cache_path = cache_path
        self.max_incremental_fraction = max(0.05, min(1.0, max_incremental_fraction))
        self.models_dir = models_dir
        self.max_files = max(1, int(max_files))
        self.max_file_bytes = max(1, int(max_file_bytes))
        self.ffi_targets = tuple(ffi_targets or ())
        self.last_engine: Optional[CrossModuleTaintEngine] = None

    def _engine(self) -> CrossModuleTaintEngine:
        return CrossModuleTaintEngine(policy_path=self.policy_path,
                                      assume_params_tainted=self.assume_params_tainted,
                                      models_dir=self.models_dir,
                                      ffi_targets=self.ffi_targets)

    def analysis_fingerprint(self) -> AnalysisFingerprint:
        """Structured digest of every semantic input to this analysis.

        Includes the declarative model packs (built-in ``rules/models`` plus any
        ``--models-dir`` overlay) and the recipe overlay. Omitting them used to
        make the cache serve stale verdicts after a rule change -- silently
        keeping a deleted finding and silently dropping a newly added one.
        """
        return AnalysisFingerprint.compute(
            schema_version=CACHE_SCHEMA,
            policy_path=self.policy_path,
            models_dir=self.models_dir,
            assume_params_tainted=self.assume_params_tainted,
            extra_options={
                "max_files": self.max_files,
                "max_file_bytes": self.max_file_bytes,
            },
        )

    def _fingerprint(self) -> str:
        return self.analysis_fingerprint().cache_key()

    def _discover(self, root: Path, cached: Mapping[str, Mapping[str, Any]]) -> Dict[str, Dict[str, Any]]:
        manifest: Dict[str, Dict[str, Any]] = {}
        discovered = 0
        self._discovery_skips: List[Dict[str, str]] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for filename in sorted(filenames):
                if not filename.endswith(".py"):
                    continue
                path = Path(dirpath) / filename
                if discovered >= self.max_files:
                    self._discovery_skips.append({"path": str(path), "reason": "max_files"})
                    continue
                try:
                    stat = path.stat()
                except OSError as exc:
                    self._discovery_skips.append({"path": str(path), "reason": str(exc)})
                    continue
                discovered += 1
                if stat.st_size > self.max_file_bytes:
                    self._discovery_skips.append({"path": str(path), "reason": "max_file_bytes"})
                    continue
                rel = path.relative_to(root).as_posix()
                old = cached.get(rel)
                if (old and old.get("ast_test_classified") is True
                        and int(old["mtime_ns"]) == stat.st_mtime_ns
                        and int(old["size"]) == stat.st_size):
                    manifest[rel] = dict(old)
                    continue
                try:
                    source = path.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    self._discovery_skips.append({"path": str(path), "reason": str(exc)})
                    continue
                try:
                    if HardenedASTTestClassifier().is_test(
                            ast.parse(source, filename=str(path))):
                        self._discovery_skips.append({"path": str(path),
                                                      "reason": "ast_test_classifier"})
                        continue
                except (SyntaxError, RecursionError):
                    pass
                source_hash = _digest(source.encode("utf-8", "surrogatepass"))
                if old and source_hash == old["source_hash"]:
                    ast_hash = old["ast_hash"]
                    metadata = old.get("metadata", {})
                else:
                    ast_hash = _semantic_ast_hash(source)
                    metadata = old.get("metadata", {}) if old and ast_hash == old["ast_hash"] else {}
                manifest[rel] = {
                    "path": rel,
                    "module_name": RepositoryIndex.module_name_for(str(path), str(root)),
                    "mtime_ns": stat.st_mtime_ns, "size": stat.st_size,
                    "source_hash": source_hash, "ast_hash": ast_hash,
                    "ast_test_classified": True,
                    "metadata": metadata,
                }
        return manifest

    @staticmethod
    def _module_metadata(index: RepositoryIndex, module: str, root: Path) -> Dict[str, Any]:
        mod = index.modules[module]
        functions = []
        for info in sorted((f for f in index.functions.values() if f.module == module),
                           key=lambda f: f.fqn):
            functions.append({
                "fqn": info.fqn, "name": info.name, "lineno": info.lineno,
                "class_fqn": info.class_fqn, "is_method": info.is_method,
                "is_static": info.is_static, "is_classmethod": info.is_classmethod,
                "is_module": info.is_module, "posonly": list(info.posonly),
                "params": list(info.params), "kwonly": list(info.kwonly),
                "vararg": info.vararg, "kwarg": info.kwarg,
                "decorators": list(info.decorators),
                "param_annotations": info.param_annotations,
                "return_annotation": info.return_annotation,
                "dependency_params": sorted(info.dependency_params),
                "param_roles": info.param_roles,
                "dependency_calls": info.dependency_calls,
            })
        classes = []
        for info in sorted((c for c in index.classes.values() if c.module == module),
                           key=lambda c: c.fqn):
            classes.append({"fqn": info.fqn, "name": info.name,
                            "bases": list(info.bases), "methods": info.methods,
                            "class_attrs": list(info.class_attrs),
                            "annotated_fields": list(info.annotated_fields),
                            "field_annotations": info.field_annotations})
        return {"name": mod.name, "imports": mod.imports,
                "star_imports": list(mod.star_imports),
                "module_functions": mod.functions, "module_classes": mod.classes,
                "functions": functions, "classes": classes}

    @staticmethod
    def _add_cached_module(index: RepositoryIndex, metadata: Mapping[str, Any],
                           file_path: str) -> None:
        name = str(metadata["name"])
        mod = ModuleInfo(name=name, file=file_path, tree=ast.Module(body=[], type_ignores=[]),
                         imports=dict(metadata.get("imports", {})),
                         star_imports=tuple(metadata.get("star_imports", ())),
                         functions=dict(metadata.get("module_functions", {})),
                         classes=dict(metadata.get("module_classes", {})))
        index.modules[name] = mod
        index.file_to_module[os.path.normpath(file_path)] = name
        for raw in metadata.get("classes", ()):
            node = ast.ClassDef(name=raw["name"], bases=[], keywords=[], body=[], decorator_list=[])
            node.lineno = 0
            info = ClassInfo(fqn=raw["fqn"], module=name, name=raw["name"], node=node,
                             file=file_path, bases=tuple(raw.get("bases", ())),
                             methods=dict(raw.get("methods", {})),
                             class_attrs=tuple(raw.get("class_attrs", ())),
                             annotated_fields=tuple(raw.get("annotated_fields", ())),
                             field_annotations=dict(raw.get("field_annotations", {})))
            index.classes[info.fqn] = info
        for raw in metadata.get("functions", ()):
            node: ast.AST = ast.Module(body=[], type_ignores=[])
            info = FunctionInfo(
                fqn=raw["fqn"], module=name, name=raw["name"], node=node,
                file=file_path, lineno=int(raw.get("lineno", 0)),
                class_fqn=raw.get("class_fqn"), is_method=bool(raw.get("is_method")),
                is_static=bool(raw.get("is_static")),
                is_classmethod=bool(raw.get("is_classmethod")),
                is_module=bool(raw.get("is_module")),
                posonly=tuple(raw.get("posonly", ())), params=tuple(raw.get("params", ())),
                kwonly=tuple(raw.get("kwonly", ())), vararg=raw.get("vararg"),
                kwarg=raw.get("kwarg"), decorators=tuple(raw.get("decorators", ())),
                param_annotations=dict(raw.get("param_annotations", {})),
                return_annotation=str(raw.get("return_annotation", "")),
                dependency_params=frozenset(raw.get("dependency_params", ())),
                param_roles=dict(raw.get("param_roles", {})),
                dependency_calls=dict(raw.get("dependency_calls", {})),
            )
            index.functions[info.fqn] = info

    @staticmethod
    def _module_graph(manifest: Mapping[str, Mapping[str, Any]],
                      call_edges: Iterable[Tuple[str, str]]) -> Dict[str, Set[str]]:
        modules = {str(rec["module_name"]) for rec in manifest.values()}
        graph: Dict[str, Set[str]] = {m: set() for m in modules}
        function_module: Dict[str, str] = {}
        for rec in manifest.values():
            meta = rec.get("metadata", {})
            module = str(rec["module_name"])
            for fn in meta.get("functions", ()):
                function_module[str(fn["fqn"])] = module
            for target in meta.get("imports", {}).values():
                candidates = [m for m in modules if target == m or target.startswith(m + ".")]
                if candidates:
                    other = max(candidates, key=len)
                    if other != module:
                        graph[module].add(other)
                        graph[other].add(module)
        for caller, callee in call_edges:
            a, b = function_module.get(caller), function_module.get(callee)
            if a and b and a != b:
                graph[a].add(b)
                graph[b].add(a)
        return graph

    @staticmethod
    def _closure(graph: Mapping[str, Set[str]], roots: Set[str]) -> Set[str]:
        out = set(roots)
        work = list(roots)
        while work:
            current = work.pop()
            for neighbor in graph.get(current, ()):
                if neighbor not in out:
                    out.add(neighbor)
                    work.append(neighbor)
        return out

    def analyze_repository(self, repo_path: str, use_cache: bool = True) -> IncrementalResult:
        started = time.perf_counter()
        root = Path(repo_path).resolve()
        if not root.is_dir():
            raise ValueError(f"repository path is not a directory: {root}")
        cache_file = Path(self.cache_path).resolve() if self.cache_path else root / CACHE_DIRNAME / CACHE_FILENAME
        cache = _Cache(cache_file) if use_cache else None
        try:
            cached_modules = cache.modules() if use_cache else {}
            manifest = self._discover(root, cached_modules)
            fingerprint = self._fingerprint()
            meta = cache.get_json("meta", {}) if use_cache else {}
            cache_valid = (meta.get("schema") == CACHE_SCHEMA and
                           meta.get("fingerprint") == fingerprint and
                           meta.get("root") == str(root))
            cached_findings = [finding_from_data(x) for x in cache.get_json("findings", [])] if cache_valid else []
            cached_returns = {(item["function"], item["context"]): value_from_data(item["value"])
                              for item in cache.get_json("returns", [])} if cache_valid else {}
            call_edges = [tuple(x) for x in cache.get_json("call_edges", [])] if cache_valid else []

            old_paths, new_paths = set(cached_modules), set(manifest)
            deleted = old_paths - new_paths
            changed_paths = {path for path in new_paths
                             if path not in cached_modules or
                             manifest[path]["source_hash"] != cached_modules[path]["source_hash"]}

            if cache_valid and not changed_paths and not deleted:
                stats = dict(cache.get_json("stats", {}))
                stats.update({"mode": "cache-hit", "cache_hit": True,
                              "changed_modules": 0, "invalidated_modules": 0,
                              "elapsed_seconds": time.perf_counter() - started})
                engine = self._engine()
                rebuilt = RepositoryIndex()
                for path, rec in manifest.items():
                    if rec.get("metadata"):
                        self._add_cached_module(rebuilt, rec["metadata"], str(root / path))
                rebuilt.parse_errors = dict(stats.get("parse_errors", {}))
                engine.index = rebuilt
                graph = CallGraph()
                for caller, callee in call_edges:
                    graph.add_edge(caller, callee)
                engine.callgraph = graph
                engine.external_calls = [tuple(x) for x in cache.get_json("external_calls", [])]
                raw_diag = cache.get_json("diagnostics", [])
                from .engine import Diagnostic
                engine.diagnostics = [
                    Diagnostic(code=d["code"], severity=d["severity"],
                               message=d["message"], details=d.get("details", {}))
                    if isinstance(d, dict) else d for d in raw_diag
                ]
                engine.converged = bool(cache.get_json("converged", stats.get("converged", True)))
                engine.unstable_units = set(cache.get_json("unstable_units", []))
                stats["diagnostics"] = [d.to_dict() if hasattr(d, "to_dict") else d for d in engine.diagnostics]
                stats["converged"] = engine.converged
                for skip in getattr(self, "_discovery_skips", ()):
                    if skip["reason"] != "ast_test_classifier":
                        engine.index.parse_errors[skip["path"]] = "discovery: " + skip["reason"]
                stats.update(engine.completeness())
                if not engine.converged:
                    stats["incomplete"] = True
                self.last_engine = engine
                return IncrementalResult(cached_findings, stats)

            must_full = (not cache_valid or bool(deleted) or
                         any(not rec.get("metadata") for path, rec in manifest.items()
                             if path not in changed_paths))
            active_modules: Set[str] = set()
            if not must_full:
                changed_modules = {str(manifest[path]["module_name"]) for path in changed_paths}
                graph = self._module_graph(manifest, call_edges)
                active_modules = self._closure(graph, changed_modules)
                if len(active_modules) > max(1, int(len(manifest) * self.max_incremental_fraction)):
                    must_full = True

            engine = self._engine()
            if must_full:
                findings = engine.analyze_repository(
                    str(root), max_files=self.max_files,
                    max_file_bytes=self.max_file_bytes)
                mode = "full"
                active_modules = set(engine.index.modules)
            else:
                index = RepositoryIndex()
                for path, rec in manifest.items():
                    abs_path = str(root / path)
                    if rec["module_name"] in active_modules:
                        try:
                            source = Path(abs_path).read_text(encoding="utf-8", errors="replace")
                        except OSError:
                            continue
                        index.add_source(abs_path, source, root=str(root),
                                         module_name=str(rec["module_name"]))
                    else:
                        self._add_cached_module(index, rec["metadata"], abs_path)
                active_fqns = {fqn for fqn, info in index.functions.items()
                               if info.module in active_modules}
                graph = CallGraph()
                for caller, callee in call_edges:
                    if caller not in active_fqns:
                        graph.add_edge(caller, callee)
                new_findings = engine.analyze_index(index, active_fqns=active_fqns,
                                                    seed_returns=cached_returns,
                                                    callgraph=graph)
                path_to_module = {os.path.normpath(str(root / p)): rec["module_name"]
                                  for p, rec in manifest.items()}
                kept = [f for f in cached_findings
                        if path_to_module.get(os.path.normpath(f.sink_node.file_path))
                        not in active_modules]
                findings = kept + new_findings
                findings.sort(key=lambda f: (f.sink_node.file_path, f.sink_node.line_no, f.cwe))
                for number, finding in enumerate(findings, 1):
                    finding.finding_id = f"TAINT-PY-{number:03d}"
                mode = "incremental"

            for skip in getattr(self, "_discovery_skips", ()):
                if skip["reason"] != "ast_test_classifier":
                    engine.index.parse_errors[skip["path"]] = "discovery: " + skip["reason"]
            self.last_engine = engine
            # Refresh metadata and file stats after analysis.
            for path, rec in manifest.items():
                module = str(rec["module_name"])
                if module in engine.index.modules:
                    rec["metadata"] = self._module_metadata(engine.index, module, root)
                elif path in cached_modules:
                    rec["metadata"] = cached_modules[path].get("metadata", {})
            edges = sorted((caller, callee) for caller, targets in engine.callgraph.edges.items()
                           for callee in targets)
            stats = engine.stats()
            stats.update({"mode": mode, "cache_hit": False,
                          "changed_modules": len(changed_paths) + len(deleted),
                          "invalidated_modules": len(active_modules),
                          "total_modules": len(manifest),
                          "max_files": self.max_files,
                          "max_file_bytes": self.max_file_bytes,
                          "discovery_skips": list(getattr(self, "_discovery_skips", ()))[:1000],
                          "elapsed_seconds": time.perf_counter() - started})
            if cache is not None and cache.degraded:
                stats["cache_degraded"] = cache.degraded
            if use_cache:
                cache.replace({
                    "meta": {"schema": CACHE_SCHEMA, "fingerprint": fingerprint,
                             "root": str(root), "created_at": time.time()},
                    "findings": [finding_to_data(f) for f in findings],
                    "returns": [{"function": k[0], "context": k[1], "value": value_to_data(v)}
                                for k, v in sorted(engine.returns_in.items())],
                    "call_edges": edges, "stats": stats,
                    "external_calls": [list(x) for x in engine.external_calls],
                    "diagnostics": [d.to_dict() if hasattr(d, "to_dict") else d for d in engine.diagnostics],
                    "converged": engine.converged,
                    "unstable_units": list(engine.unstable_units),
                }, manifest)
                if cache.degraded:
                    stats["cache_degraded"] = cache.degraded
            return IncrementalResult(findings, stats)
        finally:
            if cache is not None:
                cache.close()

    def clear_cache(self, repo_path: str) -> None:
        root = Path(repo_path).resolve()
        path = Path(self.cache_path).resolve() if self.cache_path else root / CACHE_DIRNAME / CACHE_FILENAME
        for suffix in ("", "-wal", "-shm"):
            try:
                Path(str(path) + suffix).unlink()
            except FileNotFoundError:
                pass
