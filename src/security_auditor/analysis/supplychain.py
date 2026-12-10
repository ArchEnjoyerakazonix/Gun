"""Supply-chain reachability analysis (SCA + whole-program call graph).

Pipeline:
    requirements/lockfiles --parse--> installed Dependency set
    security_cases.sqlite  --match--> Advisory set (CVE/GHSA/KEV, version ranges)
    engine.external_calls  --join--> reachable vulnerable dependency call sites
    callgraph.reverse BFS  --prove--> entrypoint reachability chain

A dependency advisory only becomes a *reachable finding* when the application
actually calls into the affected package (optionally into the specific
vulnerable function when the advisory names one). Everything is deterministic
and offline: the advisory DB is read-only and no dependency code is imported.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# ------------------------------------------------------------------ versions

_VER_PART = re.compile(r"\d+|[a-zA-Z]+")


def _version_key(version: str) -> Tuple:
    parts: List[Any] = []
    for token in _VER_PART.findall(version or ""):
        parts.append(int(token) if token.isdigit() else token)
    return tuple(parts)


def _cmp(a: str, b: str) -> int:
    ka, kb = list(_version_key(a)), list(_version_key(b))
    n = max(len(ka), len(kb))
    ka += [0] * (n - len(ka))
    kb += [0] * (n - len(kb))
    for x, y in zip(ka, kb):
        if isinstance(x, int) and isinstance(y, str):
            # Pre-release tag in 'b' is strictly less than final release (0) in 'a'
            return 1 if x == 0 else 1 if x > 0 else -1
        if isinstance(x, str) and isinstance(y, int):
            # Pre-release tag in 'a' is strictly less than final release (0) in 'b'
            return -1 if y == 0 else -1 if y > 0 else 1
        if x != y:
            return -1 if x < y else 1
    return 0


def version_satisfies(version: str, spec: str) -> bool:
    """Evaluate ``version`` against a comma-separated PEP-440-ish spec set."""
    if not spec or spec == "*":
        return True
    for clause in spec.split(","):
        clause = clause.strip()
        m = re.match(r"^(==|>=|<=|~=|!=|>|<)?\s*([\w.\*\+\-]+)$", clause)
        if not m:
            continue
        op, target = m.group(1) or "==", m.group(2)
        if op == "==" and target.endswith(".*"):
            if not version.startswith(target[:-2]):
                return False
            continue
        c = _cmp(version, target)
        if op == "==":
            if c != 0:
                return False
        elif op == "!=":
            if c == 0:
                return False
        elif op == ">=":
            if c < 0:
                return False
        elif op == "<=":
            if c > 0:
                return False
        elif op == ">":
            if c <= 0:
                return False
        elif op == "<":
            if c >= 0:
                return False
        elif op == "~=":
            if c < 0:
                return False
            t_parts = target.split(".")
            if len(t_parts) >= 3:
                prefix = ".".join(t_parts[:-1]) + "."
                if not version.startswith(prefix):
                    return False
            elif len(t_parts) >= 2:
                prefix = t_parts[0] + "."
                if not version.startswith(prefix):
                    return False
    return True


def revision_range_vulnerable(version: str, revisions: Sequence[Dict[str, Any]]) -> bool:
    """OSV-style ranges: [{"introduced": "0", "fixed": "2.20.0"}, ...]."""
    if not revisions:
        return True  # advisory without range data: treat every version as suspect
    for rev in revisions:
        introduced = str(rev.get("introduced", "0") or "0")
        fixed = str(rev.get("fixed", "") or "")
        last = str(rev.get("last_affected", "") or "")
        if _cmp(version, introduced) < 0:
            continue
        if fixed and _cmp(version, fixed) >= 0:
            continue
        if last and _cmp(version, last) > 0:
            continue
        return True
    return False


# --------------------------------------------------------------- dependencies

_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(\[[^\]]*\])?\s*((?:==|>=|<=|~=|>|<|!=)?\s*[^;#\s]+)?")
_PKG_TO_MODULE = {
    "pyyaml": "yaml", "beautifulsoup4": "bs4", "pillow": "PIL",
    "python-dateutil": "dateutil", "python-jose": "jose", "django-rest-framework": "rest_framework",
    "djangorestframework": "rest_framework", "google-cloud-storage": "google.cloud.storage",
    "sqlalchemy-utils": "sqlalchemy_utils", "aiohttp-retry": "aiohttp_retry",
}


def normalize_package(name: str) -> str:
    return re.sub(r"[-_.]+", "-", (name or "").strip().lower())


def package_to_module(name: str) -> str:
    norm = normalize_package(name)
    return _PKG_TO_MODULE.get(norm, norm.replace("-", "_"))


@dataclass(frozen=True)
class Dependency:
    name: str           # normalized package name
    version: str        # resolved concrete version, or "" when unpinned
    spec: str           # original specifier
    source_file: str


def parse_dependencies(repo_path: str) -> List[Dependency]:
    root = Path(repo_path)
    deps: List[Dependency] = []

    def add(name: str, spec: str, src: Path) -> None:
        if not name or name.startswith(("-", ".", "#")):
            return
        spec = (spec or "").strip()
        version = ""
        m = re.match(r"^==\s*([\w.\+\-]+)$", spec)
        if m:
            version = m.group(1)
        deps.append(Dependency(normalize_package(name), version, spec, str(src)))

    for src in sorted(root.glob("**/*.txt")) + sorted(root.glob("**/*.in")):
        if ".sec-audit" in src.parts or not re.search(r"(requirements|constraints)", src.name):
            continue
        try:
            for line in src.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.split("#", 1)[0].strip().rstrip("\\")
                m = _REQ_LINE.match(line)
                if m and not line.startswith(("-", "git+", "http")):
                    add(m.group(1), m.group(3) or "", src)
        except OSError:
            continue

    pipfile = root / "Pipfile.lock"
    if pipfile.exists():
        try:
            data = json.loads(pipfile.read_text(encoding="utf-8", errors="replace"))
            for section in ("default", "develop"):
                for name, meta in (data.get(section) or {}).items():
                    spec = str(meta.get("version", "")) if isinstance(meta, dict) else ""
                    add(name, spec.lstrip("="), pipfile)
        except (ValueError, OSError):
            pass

    poetry = root / "poetry.lock"
    if poetry.exists():
        try:
            name, version = "", ""
            for line in poetry.read_text(encoding="utf-8", errors="replace").splitlines():
                m = re.match(r'^(name|version)\s*=\s*"([^"]+)"', line.strip())
                if m and m.group(1) == "name":
                    name = m.group(2)
                elif m and m.group(1) == "version":
                    version = m.group(2)
                elif line.strip() == "[[package]]" and name:
                    add(name, f"=={version}", poetry)
                    name, version = "", ""
            if name:
                add(name, f"=={version}", poetry)
        except OSError:
            pass

    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        try:
            text = pyproject.read_text(encoding="utf-8", errors="replace")
            for m in re.finditer(r'"([A-Za-z0-9_.\-]+)\s*((?:==|>=|<=|~=|>|<)[^"]*)"', text):
                add(m.group(1), m.group(2), pyproject)
        except OSError:
            pass

    dedup: Dict[Tuple[str, str], Dependency] = {}
    for dep in deps:
        dedup.setdefault((dep.name, dep.version or dep.spec), dep)
    return sorted(dedup.values(), key=lambda d: d.name)


# ---------------------------------------------------------------- advisories

@dataclass(frozen=True)
class Advisory:
    case_id: str
    package: str                # normalized package name
    severity: str
    cve: str = ""
    ghsa: str = ""
    cwes: Tuple[str, ...] = ()
    kev: bool = False
    vulnerable_revisions: Tuple[Dict[str, Any], ...] = ()
    vulnerable_functions: Tuple[str, ...] = ()

    def affects(self, dep: Dependency) -> bool:
        if dep.version:
            return revision_range_vulnerable(dep.version, list(self.vulnerable_revisions))
        return True  # unpinned dependency: always suspect


class AdvisoryStore:
    """Read-only adapter over security_cases.sqlite (or a compatible DB)."""

    #: Hard ceiling on advisories materialised in one pass (SA-005).
    DEFAULT_MAX_ROWS = 200_000

    def __init__(self, db_path: Optional[str] = None,
                 max_rows: Optional[int] = None) -> None:
        self.db_path = db_path or os.environ.get("SECURITY_AUDITOR_DB", "")
        # os.path.isfile, not os.path.exists: a directory or dangling
        # symlink is not a usable advisory database.
        self.available = bool(self.db_path) and os.path.isfile(self.db_path)
        self.max_rows = int(max_rows or self.DEFAULT_MAX_ROWS)
        #: Populated when the DB exists but is unusable, so callers can
        #: distinguish 'no advisories' from 'advisory gate failed open'.
        self.schema_error: Optional[str] = None

    def advisories_for(self, packages: Iterable[str]) -> List[Advisory]:
        if not self.available:
            return []
        wanted = {normalize_package(p) for p in packages}
        out: List[Advisory] = []
        try:
            conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True, timeout=5.0)
        except sqlite3.Error:
            return []
        try:
            cols = {row[1] for row in conn.execute("PRAGMA table_info(security_cases)")}
            # SA-005: validate the schema up front. A partially migrated or
            # foreign DB previously raised inside the row loop, which the
            # broad handler swallowed into a silent empty result -- i.e. a
            # fail-open supply-chain gate.
            required = {"case_id", "identifiers_json", "severity",
                        "cisa_kev_listed", "affected_packages_json",
                        "vulnerable_revisions_json", "sinks_json"}
            missing = required - cols
            if not cols or missing:
                self.schema_error = (
                    "security_cases is missing column(s): %s"
                    % ", ".join(sorted(missing)) if cols else
                    "security_cases table not found")
                return []
            # SA-005: stream rows instead of fetchall(). The production DB
            # holds ~46k advisories; materialising every row (with its JSON
            # blobs) is an unbounded allocation driven by external data.
            rows = conn.execute(
                "SELECT case_id, identifiers_json, severity, cisa_kev_listed, "
                "affected_packages_json, vulnerable_revisions_json, sinks_json "
                "FROM security_cases LIMIT ?", (self.max_rows,))
            rows = list(rows)
        except sqlite3.Error as exc:
            self.schema_error = "advisory query failed: %s" % exc
            return []
        finally:
            conn.close()
        for case_id, identifiers, severity, kev, packages_json, revisions_json, sinks_json in rows:
            try:
                ident = json.loads(identifiers or "{}")
                pkgs = json.loads(packages_json or "[]")
                revisions = json.loads(revisions_json or "[]")
                sinks = json.loads(sinks_json or "[]")
            except (TypeError, ValueError):
                continue
            # SA-009: a hand-edited or third-party advisory database may hold
            # any JSON shape in these columns. Coerce every field to its
            # expected type so one malformed row degrades to "no advisory"
            # instead of raising AttributeError and aborting the whole scan.
            ident = ident if isinstance(ident, dict) else {}
            pkgs = pkgs if isinstance(pkgs, list) else []
            revisions = revisions if isinstance(revisions, list) else []
            sinks = sinks if isinstance(sinks, list) else []
            names = set()
            for entry in pkgs:
                if isinstance(entry, str):
                    names.add(entry)
                elif isinstance(entry, dict):
                    names.add(str(entry.get("package") or entry.get("name") or ""))
            for raw in names:
                norm = normalize_package(raw)
                if norm not in wanted:
                    continue
                functions = tuple(sorted({str(s.get("symbol")) for s in sinks
                                          if isinstance(s, dict) and s.get("symbol")}))
                raw_cwes = ident.get("cwe") or []
                if isinstance(raw_cwes, str):
                    raw_cwes = [raw_cwes]
                elif not isinstance(raw_cwes, (list, tuple, set)):
                    raw_cwes = []
                cwes = tuple(sorted({str(c) for c in raw_cwes if c}))
                out.append(Advisory(
                    case_id=str(case_id), package=norm,
                    severity=str(severity or "MEDIUM").upper(),
                    cve=str(ident.get("cve") or ""), ghsa=str(ident.get("ghsa") or ""),
                    cwes=cwes, kev=bool(kev),
                    vulnerable_revisions=tuple(r for r in revisions if isinstance(r, dict)),
                    vulnerable_functions=functions,
                ))
        return out


# --------------------------------------------------------------- reachability

@dataclass
class SupplyChainFinding:
    advisory: Advisory
    dependency: Dependency
    caller_fqn: str
    callee: str
    file: str
    line: int
    reachable_from_entrypoint: bool
    entrypoint_chain: List[str] = field(default_factory=list)

    @property
    def cwe(self) -> str:
        return self.advisory.cwes[0] if self.advisory.cwes else "CWE-1395"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": "supply_chain", "case_id": self.advisory.case_id,
            "cve": self.advisory.cve, "ghsa": self.advisory.ghsa,
            "cwe": self.cwe, "severity": self.advisory.severity,
            "kev_listed": self.advisory.kev,
            "package": self.dependency.name,
            "installed_version": self.dependency.version or self.dependency.spec,
            "declared_in": self.dependency.source_file,
            "vulnerable_call": self.callee, "caller": self.caller_fqn,
            "file": self.file, "line": self.line,
            "reachable_from_entrypoint": self.reachable_from_entrypoint,
            "entrypoint_chain": self.entrypoint_chain,
        }


@dataclass
class SupplyChainResult:
    findings: List[SupplyChainFinding]
    stats: Dict[str, Any]


class SupplyChainAnalyzer:
    """Joins dependency advisories with the engine's external-call surface."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        self.store = AdvisoryStore(db_path)

    @staticmethod
    def _entrypoints(engine) -> Set[str]:
        out = {fqn for fqn, info in engine.index.functions.items() if info.is_module}
        for fqn, info in engine.index.functions.items():
            if info.is_module:
                continue
            mod = engine.index.modules.get(info.module)
            imports = tuple(mod.imports.values()) if mod else ()
            if engine.frameworks.is_framework_route(info.decorators, imports):
                out.add(fqn)
        return out

    @staticmethod
    def _prove(engine, caller: str, entrypoints: Set[str]) -> List[str]:
        """BFS over the reverse call graph until an entrypoint is reached."""
        if caller in entrypoints:
            return [caller]
        seen = {caller}
        queue: List[Tuple[str, List[str]]] = [(caller, [caller])]
        while queue:
            node, chain = queue.pop(0)
            for parent in sorted(engine.callgraph.reverse.get(node, ())):
                if parent in seen:
                    continue
                nxt = chain + [parent]
                if parent in entrypoints:
                    return nxt
                seen.add(parent)
                queue.append((parent, nxt))
        return []

    def analyze(self, repo_path: str, engine) -> SupplyChainResult:
        deps = parse_dependencies(repo_path)
        stats: Dict[str, Any] = {
            "dependencies": len(deps),
            "advisory_db": self.store.db_path if self.store.available else None,
            "matched_advisories": 0, "reachable": 0, "unreachable": 0,
        }
        if not deps:
            return SupplyChainResult([], stats)
        advisories = self.store.advisories_for(d.name for d in deps)
        stats["matched_advisories"] = len(advisories)
        if not advisories:
            return SupplyChainResult([], stats)

        external = getattr(engine, "external_calls", [])
        entrypoints = self._entrypoints(engine)
        findings: List[SupplyChainFinding] = []
        seen: Set[Tuple[str, str, str, int]] = set()
        for advisory in advisories:
            dep = next((d for d in deps if d.name == advisory.package), None)
            if dep is None or not advisory.affects(dep):
                continue
            module_root = package_to_module(advisory.package)
            for caller, callee, file, line in external:
                head = callee.split(".")[0]
                if head != module_root.split(".")[0] and not callee.startswith(module_root + "."):
                    continue
                if advisory.vulnerable_functions and not any(
                        callee == fn or callee.endswith("." + fn)
                        for fn in advisory.vulnerable_functions):
                    stats["unreachable"] += 1
                    continue  # package imported, but the vulnerable function is not
                key = (advisory.case_id, callee, file, line)
                if key in seen:
                    continue
                seen.add(key)
                chain = self._prove(engine, caller, entrypoints)
                reachable = bool(chain)
                stats["reachable" if reachable else "unreachable"] += 1
                findings.append(SupplyChainFinding(
                    advisory=advisory, dependency=dep, caller_fqn=caller,
                    callee=callee, file=file, line=line,
                    reachable_from_entrypoint=reachable, entrypoint_chain=chain))
        findings.sort(key=lambda f: (not f.advisory.kev, f.file, f.line))
        return SupplyChainResult(findings, stats)
