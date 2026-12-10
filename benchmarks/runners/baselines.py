"""Multi-Tier Baseline Comparison Engine for Security Auditor.

Implements finding normalization, AST sink symbol canonicalization, multi-tier
matching matrices (Exact, Near +-3, Sink-Match), and comparative overlap analytics.
"""

from __future__ import annotations

import ast
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple


# ---------------------------------------------------------------------------
# Normalization Helpers
# ---------------------------------------------------------------------------

def normalize_path(path: Any, root: Optional[str] = None) -> str:
    """Normalize file path to POSIX relative path, stripping root and './'."""
    if not path:
        return ""
    p = str(path).strip()
    if root and p:
        try:
            p = os.path.relpath(p, root)
        except ValueError:
            pass
    p = os.path.normpath(p).replace("\\", "/")
    if p.startswith("./"):
        p = p[2:]
    return p


BANDIT_TEST_TO_CWE: Dict[str, str] = {
    "B101": "CWE-703", "B102": "CWE-94", "B103": "CWE-732", "B104": "CWE-200",
    "B105": "CWE-798", "B106": "CWE-798", "B107": "CWE-798", "B108": "CWE-377",
    "B110": "CWE-391", "B112": "CWE-391", "B201": "CWE-94",
    "B301": "CWE-502", "B302": "CWE-502", "B303": "CWE-327", "B304": "CWE-327",
    "B305": "CWE-327", "B306": "CWE-327", "B307": "CWE-94", "B308": "CWE-79",
    "B310": "CWE-22", "B311": "CWE-330", "B312": "CWE-327",
    "B313": "CWE-611", "B314": "CWE-611", "B315": "CWE-611", "B316": "CWE-611",
    "B317": "CWE-611", "B318": "CWE-611", "B319": "CWE-611", "B320": "CWE-611",
    "B321": "CWE-319", "B324": "CWE-327",
    "B403": "CWE-502", "B404": "CWE-78", "B405": "CWE-611", "B410": "CWE-611",
    "B501": "CWE-327", "B502": "CWE-327", "B503": "CWE-327", "B504": "CWE-327",
    "B505": "CWE-327", "B506": "CWE-502", "B507": "CWE-295",
    "B601": "CWE-78", "B602": "CWE-78", "B603": "CWE-78", "B604": "CWE-78",
    "B605": "CWE-78", "B606": "CWE-78", "B607": "CWE-78", "B608": "CWE-89",
    "B609": "CWE-78", "B610": "CWE-89", "B611": "CWE-89",
    "B701": "CWE-79", "B702": "CWE-79", "B703": "CWE-79",
}


def normalize_cwe(cwe: Any) -> str:
    """Extract canonical CWE ID like 'CWE-78' from any format."""
    if not cwe:
        return "CWE-UNKNOWN"
    if isinstance(cwe, (list, tuple, set)):
        cwe = next(iter(cwe), "") if cwe else ""
    s = str(cwe).strip().upper()
    if not s:
        return "CWE-UNKNOWN"

    match = re.search(r"CWE-(\d+)", s)
    if match:
        return f"CWE-{match.group(1)}"

    if s.isdigit():
        return f"CWE-{s}"

    if s.startswith("B") and s in BANDIT_TEST_TO_CWE:
        return BANDIT_TEST_TO_CWE[s]

    return s


SQL_RECEIVERS = frozenset({"cursor", "cur", "conn", "connection", "db", "session", "self", "models", "objects"})


def extract_sink_from_code(code_snippet: str) -> Optional[str]:
    """Parse code snippet via Python AST to extract invoked call sink symbol."""
    if not code_snippet or not str(code_snippet).strip():
        return None
    try:
        tree = ast.parse(str(code_snippet).strip())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    return func.id
                elif isinstance(func, ast.Attribute):
                    parts = []
                    curr = func
                    while isinstance(curr, ast.Attribute):
                        parts.append(curr.attr)
                        curr = curr.value
                    if isinstance(curr, ast.Name):
                        parts.append(curr.id)
                    return ".".join(reversed(parts))
    except Exception:
        pass
    return None


EXACT_SINK_MAP: Dict[str, str] = {
    # Command Injection (CWE-78)
    "subprocess.run": "subprocess.run",
    "subprocess.Popen": "subprocess.run",
    "subprocess.call": "subprocess.run",
    "subprocess.check_call": "subprocess.run",
    "subprocess.check_output": "subprocess.run",
    "subprocess": "subprocess.run",
    "os.system": "os.system",
    "os.popen": "os.system",
    "os.popen2": "os.system",
    "os.popen3": "os.system",
    "os.popen4": "os.system",
    "posix.system": "os.system",
    "system": "os.system",
    "popen": "os.system",
    "asyncio.create_subprocess_shell": "subprocess.run",
    "asyncio.create_subprocess_exec": "subprocess.run",

    # SQL Injection (CWE-89)
    "execute": "execute",
    "executemany": "execute",
    "raw": "raw",
    "extra": "extra",

    # Path Traversal (CWE-22)
    "open": "open",
    "builtins.open": "open",
    "io.open": "open",
    "codecs.open": "open",
    "fopen": "open",
    "read_text": "open",
    "Path.read_text": "open",
    "pathlib.Path.read_text": "open",
    "read_bytes": "open",
    "Path.read_bytes": "open",
    "pathlib.Path.read_bytes": "open",
    "Path.open": "open",
    "pathlib.Path.open": "open",
    "send_file": "send_file",
    "flask.send_file": "send_file",
    "send_from_directory": "send_file",
    "flask.send_from_directory": "send_file",
    "FileResponse": "FileResponse",
    "django.http.FileResponse": "FileResponse",

    # Code Execution (CWE-94)
    "eval": "eval",
    "builtins.eval": "eval",
    "exec": "eval",
    "builtins.exec": "eval",
    "compile": "eval",
    "builtins.compile": "eval",
    "ImageMath.eval": "eval",

    # Deserialization (CWE-502)
    "pickle.loads": "pickle.loads",
    "pickle.load": "pickle.loads",
    "_pickle.loads": "pickle.loads",
    "_pickle.load": "pickle.loads",
    "cPickle.loads": "pickle.loads",
    "cPickle.load": "pickle.loads",
    "yaml.load": "yaml.load",
    "yaml.unsafe_load": "yaml.load",
    "ruamel.yaml.load": "yaml.load",
    "shelve.open": "shelve.open",

    # SSRF (CWE-918)
    "requests.get": "requests.get",
    "requests.post": "requests.get",
    "requests.put": "requests.get",
    "requests.delete": "requests.get",
    "requests.patch": "requests.get",
    "requests.head": "requests.get",
    "requests.options": "requests.get",
    "requests.request": "requests.get",
    "requests.Session.get": "requests.get",
    "session.get": "requests.get",
    "httpx.get": "httpx.get",
    "httpx.post": "httpx.get",
    "httpx.put": "httpx.get",
    "httpx.delete": "httpx.get",
    "httpx.request": "httpx.get",
    "httpx.Client.get": "httpx.get",
    "httpx.AsyncClient.get": "httpx.get",
    "urllib.request.urlopen": "urllib.request.urlopen",
    "urllib.request.urlretrieve": "urllib.request.urlopen",
    "urllib.request.Request": "urllib.request.urlopen",

    # Open Redirect (CWE-601)
    "redirect": "redirect",
    "flask.redirect": "redirect",
    "django.shortcuts.redirect": "redirect",
    "HttpResponseRedirect": "redirect",
    "RedirectResponse": "redirect",
    "fastapi.responses.RedirectResponse": "redirect",

    # XSS (CWE-79)
    "mark_safe": "mark_safe",
    "django.utils.safestring.mark_safe": "mark_safe",
    "render_template_string": "mark_safe",
}


def normalize_sink(symbol: Optional[str]) -> str:
    """Normalize a sink symbol string or AST call expression to canonical form."""
    if not symbol:
        return "unknown"
    s = str(symbol).strip()
    if "(" in s:
        s = s.split("(")[0].strip()
    s = s.strip(".")

    if s in EXACT_SINK_MAP:
        return EXACT_SINK_MAP[s]

    # Check prefix receivers
    for prefix in ("cursor.", "cur.", "conn.", "connection.", "db.", "session.", "self."):
        if s.startswith(prefix):
            method = s[len(prefix):]
            if method in ("execute", "executemany"):
                return "execute"
            if method in ("raw", "extra"):
                return method
            if method in EXACT_SINK_MAP:
                return EXACT_SINK_MAP[method]

    if "." in s:
        parts = s.split(".")
        method = parts[-1]
        recv = parts[-2].lower()
        if method in ("execute", "executemany") and recv in SQL_RECEIVERS:
            return "execute"
        if method in ("raw", "extra") and recv in SQL_RECEIVERS:
            return method
        if method in ("read_text", "read_bytes", "open"):
            return "open"
        if method in ("get", "post", "put", "delete", "request"):
            if recv in ("requests", "session"):
                return "requests.get"
            if recv in ("httpx", "client"):
                return "httpx.get"
        if method in EXACT_SINK_MAP:
            return EXACT_SINK_MAP[method]

    return s


SONARQUBE_PYTHON_RULE_TO_CWE: Dict[str, str] = {
    "python:S2068": "CWE-798",   # Hard-coded credentials
    "python:S2092": "CWE-614",   # Cookie without secure flag
    "python:S3330": "CWE-1004",  # Cookie without HttpOnly flag
    "python:S4502": "CWE-352",   # CSRF protections disabled
    "python:S3752": "CWE-352",   # HTTP routes allow unsafe methods
    "python:S4790": "CWE-327",   # Weak hashing algorithms
    "python:S5332": "CWE-319",   # Clear-text protocols
    "python:S4507": "CWE-215",   # Debugging features in production
    "python:S2755": "CWE-611",   # XML parsers XXE
    "python:S2245": "CWE-330",   # Weak PRNG
    "python:S8392": "CWE-200",   # Binding to 0.0.0.0
    "python:S5754": "CWE-703",   # Catching BaseException / broad except
    "python:S5144": "CWE-918",   # Server-Side Request Forgery
    "python:S3649": "CWE-89",    # SQL Injection
    "python:S2076": "CWE-78",    # OS Command Injection
    "python:S5131": "CWE-79",    # Cross-Site Scripting (XSS)
    "python:S5147": "CWE-94",    # Code Injection
    "python:S2083": "CWE-22",    # Path Traversal
    "python:S5135": "CWE-502",   # Insecure Deserialization
    "python:S5334": "CWE-943",   # NoSQL Injection
}


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class NormalizedFinding:
    """Universal normalized representation of a static analysis finding."""
    tool: str
    cwe: str
    file: str
    line: int
    normalized_sink: str
    severity: str = "MEDIUM"
    rule_id: str = ""
    message: str = ""
    raw_record: Dict[str, Any] = field(default_factory=dict, hash=False, compare=False)

    @classmethod
    def from_auditor(cls, finding: Any, root: Optional[str] = None) -> "NormalizedFinding":
        cwe = getattr(finding, "cwe", "")
        severity = getattr(finding, "severity", "MEDIUM")
        rule_id = getattr(finding, "finding_id", f"SEC-AUDIT-{cwe}")
        sink_node = getattr(finding, "sink_node", None)
        file_path = getattr(sink_node, "file_path", "") if sink_node else ""
        line_no = getattr(sink_node, "line_no", 1) if sink_node else 1
        symbol = getattr(sink_node, "symbol_name", "") if sink_node else ""
        raw = finding.to_dict() if hasattr(finding, "to_dict") else {}
        return cls(
            tool="sec-audit",
            cwe=normalize_cwe(cwe),
            file=normalize_path(file_path, root),
            line=max(1, int(line_no or 1)),
            normalized_sink=normalize_sink(symbol),
            severity=str(severity).upper(),
            rule_id=str(rule_id),
            message=f"{normalize_cwe(cwe)} flow reaching {symbol}",
            raw_record=raw,
        )

    @classmethod
    def from_bandit(cls, record: Dict[str, Any], root: Optional[str] = None) -> "NormalizedFinding":
        issue_cwe = record.get("issue_cwe", {})
        cwe_raw = f"CWE-{issue_cwe['id']}" if issue_cwe and "id" in issue_cwe else record.get("test_id", "")
        code = record.get("code", "")
        parsed_sink = extract_sink_from_code(code) or record.get("test_name", "")
        return cls(
            tool="bandit",
            cwe=normalize_cwe(cwe_raw),
            file=normalize_path(record.get("filename", ""), root),
            line=max(1, int(record.get("line_number", 1))),
            normalized_sink=normalize_sink(parsed_sink),
            severity=str(record.get("issue_severity", "MEDIUM")).upper(),
            rule_id=str(record.get("test_id", "")),
            message=str(record.get("issue_text", "")),
            raw_record=record,
        )

    @classmethod
    def from_semgrep(cls, record: Dict[str, Any], root: Optional[str] = None) -> "NormalizedFinding":
        extra = record.get("extra", {})
        metadata = extra.get("metadata", {})
        cwe_entry = metadata.get("cwe", [])
        cwe_raw = cwe_entry[0] if isinstance(cwe_entry, list) and cwe_entry else metadata.get("cwe", "")
        lines = extra.get("lines", "")
        check_id = str(record.get("check_id", ""))
        parsed_sink = extract_sink_from_code(lines) or check_id
        start_dict = record.get("start", {})
        start_line = start_dict.get("line", 1) if isinstance(start_dict, dict) else 1
        raw_sev = str(extra.get("severity", "WARNING")).upper()
        severity = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(raw_sev, "MEDIUM")

        return cls(
            tool="semgrep",
            cwe=normalize_cwe(cwe_raw),
            file=normalize_path(record.get("path", ""), root),
            line=max(1, int(start_line or 1)),
            normalized_sink=normalize_sink(parsed_sink),
            severity=severity,
            rule_id=check_id,
            message=str(extra.get("message", "")),
            raw_record=record,
        )

    @classmethod
    def from_codeql(cls, result: Dict[str, Any], rule_dict: Optional[Dict[str, Any]] = None, root: Optional[str] = None) -> "NormalizedFinding":
        rule_id = str(result.get("ruleId", ""))
        rule_meta = (rule_dict or {}).get(rule_id, {})
        props = rule_meta.get("properties", {})
        tags = props.get("tags", [])
        
        # Extract CWE from tags like "external/cwe/cwe-089"
        cwe_raw = "CWE-UNKNOWN"
        for tag in tags:
            tag_str = str(tag).lower()
            if "external/cwe/cwe-" in tag_str:
                cwe_num = tag_str.split("external/cwe/cwe-")[-1]
                cwe_raw = f"CWE-{int(cwe_num)}" if cwe_num.isdigit() else f"CWE-{cwe_num.upper()}"
                break
            elif "cwe-" in tag_str:
                parts = [p for p in tag_str.split("-") if p.isdigit()]
                if parts:
                    cwe_raw = f"CWE-{int(parts[0])}"
                    break

        # Extract file and line
        locs = result.get("locations", [])
        primary_loc = locs[0] if locs else {}
        phys = primary_loc.get("physicalLocation", {})
        artifact_loc = phys.get("artifactLocation", {})
        file_path = str(artifact_loc.get("uri", ""))
        region = phys.get("region", {})
        line = max(1, int(region.get("startLine", 1)))

        # Extract code flow / trace data if present
        trace = []
        code_flows = result.get("codeFlows", [])
        for cf in code_flows:
            for tf in cf.get("threadFlows", []):
                for step in tf.get("locations", []):
                    step_loc = step.get("location", {})
                    step_phys = step_loc.get("physicalLocation", {})
                    step_uri = step_phys.get("artifactLocation", {}).get("uri", "")
                    step_line = step_phys.get("region", {}).get("startLine", 1)
                    step_msg = step_loc.get("message", {}).get("text", "")
                    trace.append({
                        "file": step_uri,
                        "line": step_line,
                        "message": step_msg
                    })

        # Canonicalize sink from ruleId or last step
        sink_hint = rule_id.split("/")[-1] if "/" in rule_id else rule_id
        if "sql" in sink_hint:
            canonical_sink = "execute"
        elif "command" in sink_hint or "exec" in sink_hint:
            canonical_sink = "subprocess.run"
        elif "path" in sink_hint or "traversal" in sink_hint or "open" in sink_hint:
            canonical_sink = "open"
        elif "ssrf" in sink_hint or "request" in sink_hint:
            canonical_sink = "requests.get"
        elif "redirect" in sink_hint:
            canonical_sink = "redirect"
        else:
            canonical_sink = normalize_sink(sink_hint)

        # Severity
        sev_raw = str(props.get("problem.severity", "warning")).lower()
        severity = {"error": "HIGH", "warning": "MEDIUM", "recommendation": "LOW"}.get(sev_raw, "MEDIUM")

        msg = result.get("message", {}).get("text", "")

        return cls(
            tool="codeql",
            cwe=normalize_cwe(cwe_raw),
            file=normalize_path(file_path, root),
            line=line,
            normalized_sink=canonical_sink,
            severity=severity,
            rule_id=rule_id,
            message=msg,
            raw_record={**result, "codeFlow_trace": trace},
        )

    @classmethod
    def from_sonarqube(cls, issue: Dict[str, Any], rule_dict: Optional[Dict[str, Any]] = None, root: Optional[str] = None) -> "NormalizedFinding":
        rule_id = str(issue.get("rule", ""))
        component = str(issue.get("component", ""))
        if ":" in component:
            file_path = component.split(":", 1)[1]
        else:
            file_path = component

        line_val = issue.get("line") or issue.get("textRange", {}).get("startLine", 1)
        line = max(1, int(line_val or 1))

        # CWE lookup from metadata or built-in table
        meta = (rule_dict or {}).get(rule_id, {})
        cwe_raw = "CWE-UNKNOWN"
        if meta and meta.get("cwes"):
            cwe_raw = meta["cwes"][0]
        elif rule_id in SONARQUBE_PYTHON_RULE_TO_CWE:
            cwe_raw = SONARQUBE_PYTHON_RULE_TO_CWE[rule_id]

        # Severity
        sev_raw = str(issue.get("severity", "MAJOR")).upper()
        severity = {
            "BLOCKER": "CRITICAL",
            "CRITICAL": "HIGH",
            "MAJOR": "MEDIUM",
            "MINOR": "LOW",
            "INFO": "LOW"
        }.get(sev_raw, "MEDIUM")

        # Sink normalization
        sink_hint = rule_id.split(":")[-1] if ":" in rule_id else rule_id
        if "S2068" in rule_id or "S2092" in rule_id or "S3330" in rule_id or "S4502" in rule_id:
            canonical_sink = sink_hint
        else:
            canonical_sink = normalize_sink(sink_hint)

        msg = str(issue.get("message", ""))

        return cls(
            tool="sonarqube",
            cwe=normalize_cwe(cwe_raw),
            file=normalize_path(file_path, root),
            line=line,
            normalized_sink=canonical_sink,
            severity=severity,
            rule_id=rule_id,
            message=msg,
            raw_record=issue,
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any], root: Optional[str] = None) -> "NormalizedFinding":
        return cls(
            tool=str(data.get("tool", "unknown")),
            cwe=normalize_cwe(data.get("cwe", "")),
            file=normalize_path(data.get("file", data.get("file_path", data.get("filename", data.get("path", "")))), root),
            line=max(1, int(data.get("line", data.get("line_no", data.get("line_number", 1))))),
            normalized_sink=normalize_sink(data.get("normalized_sink", data.get("sink", data.get("symbol_name", "")))),
            severity=str(data.get("severity", data.get("issue_severity", "MEDIUM"))).upper(),
            rule_id=str(data.get("rule_id", data.get("test_id", data.get("check_id", "")))),
            message=str(data.get("message", data.get("issue_text", ""))),
            raw_record=data,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": self.tool,
            "cwe": self.cwe,
            "file": self.file,
            "line": self.line,
            "normalized_sink": self.normalized_sink,
            "severity": self.severity,
            "rule_id": self.rule_id,
            "message": self.message,
            "raw_record": self.raw_record,
        }


# Alias for contract compatibility
BaselineFinding = NormalizedFinding


# ---------------------------------------------------------------------------
# Multi-Tier Match Matrix Data Structures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MatchPair:
    """Paired match between findings from two tools."""
    finding_a: NormalizedFinding
    finding_b: NormalizedFinding
    tier: str
    line_delta: int


@dataclass
class TierMatches:
    """Matched pairs and index sets for a specific matching tier."""
    tier_name: str
    pairs: List[MatchPair] = field(default_factory=list)
    matched_a_indices: Set[int] = field(default_factory=set)
    matched_b_indices: Set[int] = field(default_factory=set)

    @property
    def count(self) -> int:
        return len(self.pairs)


@dataclass
class PairwiseMatchReport:
    """Pairwise comparison report across all three matching tiers."""
    tool_a: str
    tool_b: str
    total_a: int
    total_b: int
    exact_matches: TierMatches
    near_matches: TierMatches
    sink_matches: TierMatches
    unique_a_exact: List[NormalizedFinding] = field(default_factory=list)
    unique_b_exact: List[NormalizedFinding] = field(default_factory=list)
    unique_a_near: List[NormalizedFinding] = field(default_factory=list)
    unique_b_near: List[NormalizedFinding] = field(default_factory=list)
    unique_a_sink: List[NormalizedFinding] = field(default_factory=list)
    unique_b_sink: List[NormalizedFinding] = field(default_factory=list)

    @property
    def exact_overlap_pct(self) -> float:
        union = self.total_a + self.total_b - self.exact_matches.count
        return round(100.0 * self.exact_matches.count / union, 1) if union > 0 else 0.0

    @property
    def near_overlap_pct(self) -> float:
        union = self.total_a + self.total_b - self.near_matches.count
        return round(100.0 * self.near_matches.count / union, 1) if union > 0 else 0.0

    @property
    def sink_overlap_pct(self) -> float:
        union = self.total_a + self.total_b - self.sink_matches.count
        return round(100.0 * self.sink_matches.count / union, 1) if union > 0 else 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_a": self.tool_a,
            "tool_b": self.tool_b,
            "total_a": self.total_a,
            "total_b": self.total_b,
            "exact_matches_count": self.exact_matches.count,
            "exact_overlap_pct": self.exact_overlap_pct,
            "near_matches_count": self.near_matches.count,
            "near_overlap_pct": self.near_overlap_pct,
            "sink_matches_count": self.sink_matches.count,
            "sink_overlap_pct": self.sink_overlap_pct,
            "unique_a_count": len(self.unique_a_near),
            "unique_b_count": len(self.unique_b_near),
        }


# ---------------------------------------------------------------------------
# Matching Algorithms
# ---------------------------------------------------------------------------

def _match_tier(findings_a: Sequence[NormalizedFinding],
                findings_b: Sequence[NormalizedFinding],
                tier: str,
                max_line_delta: Optional[int] = None) -> TierMatches:
    """Compute 1-to-1 greedy minimal-distance matching for a specific tier."""
    candidates = []
    for i, a in enumerate(findings_a):
        for j, b in enumerate(findings_b):
            if tier in ("EXACT", "NEAR"):
                if a.cwe != b.cwe or a.file != b.file:
                    continue
                delta = abs(a.line - b.line)
                if max_line_delta is not None and delta > max_line_delta:
                    continue
                candidates.append((delta, i, j, a, b))
            elif tier == "SINK":
                if a.file != b.file:
                    continue
                if a.normalized_sink != b.normalized_sink:
                    continue
                delta = abs(a.line - b.line)
                candidates.append((delta, i, j, a, b))

    # Sort by minimum line delta, then deterministic index order
    candidates.sort(key=lambda item: (item[0], item[1], item[2]))

    pairs: List[MatchPair] = []
    matched_a: Set[int] = set()
    matched_b: Set[int] = set()

    for delta, i, j, a, b in candidates:
        if i not in matched_a and j not in matched_b:
            matched_a.add(i)
            matched_b.add(j)
            pairs.append(MatchPair(finding_a=a, finding_b=b, tier=tier, line_delta=delta))

    return TierMatches(tier_name=tier.lower(), pairs=pairs,
                       matched_a_indices=matched_a, matched_b_indices=matched_b)


def _to_normalized(f: Any, root: Optional[str] = None) -> NormalizedFinding:
    """Safely convert any finding object, dict, or duck-typed finding to NormalizedFinding."""
    if isinstance(f, NormalizedFinding):
        return f
    if hasattr(f, "tool") and hasattr(f, "cwe") and hasattr(f, "file") and hasattr(f, "line") and hasattr(f, "normalized_sink") and not hasattr(f, "sink_node"):
        return NormalizedFinding(
            tool=str(getattr(f, "tool", "unknown")),
            cwe=normalize_cwe(getattr(f, "cwe", "")),
            file=normalize_path(getattr(f, "file", ""), root),
            line=max(1, int(getattr(f, "line", 1))),
            normalized_sink=normalize_sink(getattr(f, "normalized_sink", "")),
            severity=str(getattr(f, "severity", "MEDIUM")).upper(),
            rule_id=str(getattr(f, "rule_id", "")),
            message=str(getattr(f, "message", "")),
            raw_record=getattr(f, "raw_record", {}) if isinstance(getattr(f, "raw_record", {}), dict) else {},
        )
    if isinstance(f, dict):
        return NormalizedFinding.from_dict(f, root)
    return NormalizedFinding.from_auditor(f, root)


def compute_matches(findings_a: Sequence[Any],
                    findings_b: Sequence[Any],
                    root: Optional[str] = None,
                    tool_a_name: str = "tool_a",
                    tool_b_name: str = "tool_b") -> PairwiseMatchReport:
    """Compute Exact, Near (+-3), and Sink matches between two finding collections."""
    norm_a: List[NormalizedFinding] = [_to_normalized(f, root) for f in findings_a]
    norm_b: List[NormalizedFinding] = [_to_normalized(f, root) for f in findings_b]

    exact = _match_tier(norm_a, norm_b, tier="EXACT", max_line_delta=0)
    near = _match_tier(norm_a, norm_b, tier="NEAR", max_line_delta=3)
    sink = _match_tier(norm_a, norm_b, tier="SINK")

    return PairwiseMatchReport(
        tool_a=tool_a_name,
        tool_b=tool_b_name,
        total_a=len(norm_a),
        total_b=len(norm_b),
        exact_matches=exact,
        near_matches=near,
        sink_matches=sink,
        unique_a_exact=[norm_a[i] for i in range(len(norm_a)) if i not in exact.matched_a_indices],
        unique_b_exact=[norm_b[j] for j in range(len(norm_b)) if j not in exact.matched_b_indices],
        unique_a_near=[norm_a[i] for i in range(len(norm_a)) if i not in near.matched_a_indices],
        unique_b_near=[norm_b[j] for j in range(len(norm_b)) if j not in near.matched_b_indices],
        unique_a_sink=[norm_a[i] for i in range(len(norm_a)) if i not in sink.matched_a_indices],
        unique_b_sink=[norm_b[j] for j in range(len(norm_b)) if j not in sink.matched_b_indices],
    )


# Alias for contract compatibility
compute_match_matrices = compute_matches


# ---------------------------------------------------------------------------
# Multi-Tool Matrix Aggregation
# ---------------------------------------------------------------------------

@dataclass
class MatchMatrix:
    """Target-level matrix comparing all tools evaluated against a codebase."""
    target: str
    tool_findings: Dict[str, List[NormalizedFinding]]
    pairwise_reports: Dict[Tuple[str, str], PairwiseMatchReport]
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        matrices: Dict[str, Dict[str, int]] = {
            "exact_matches": {},
            "near_matches": {},
            "sink_matches": {},
        }
        for (ta, tb), rep in self.pairwise_reports.items():
            key = f"{ta}_vs_{tb}"
            matrices["exact_matches"][key] = rep.exact_matches.count
            matrices["near_matches"][key] = rep.near_matches.count
            matrices["sink_matches"][key] = rep.sink_matches.count

        tools_summary = {}
        for tool, findings in self.tool_findings.items():
            tools_summary[tool] = {
                "findings_count": len(findings),
            }

        return {
            "target": self.target,
            "tools": tools_summary,
            "matrices": matrices,
            "pairwise_reports": {f"{ta}_vs_{tb}": rep.to_dict() for (ta, tb), rep in self.pairwise_reports.items()},
            "metadata": self.metadata,
        }

    def to_markdown(self) -> str:
        lines = [
            f"# Multi-Tier Baseline Comparison: {self.target or 'Unified Benchmark'}",
            "",
            "| Tool Comparison | Total A | Total B | Exact Match | Near Match (±3) | Sink Match | Exact Overlap % |",
            "|---|---|---|---|---|---|---|",
        ]
        for (ta, tb), rep in self.pairwise_reports.items():
            lines.append(
                f"| {ta} vs {tb} | {rep.total_a} | {rep.total_b} | "
                f"{rep.exact_matches.count} | {rep.near_matches.count} | "
                f"{rep.sink_matches.count} | {rep.exact_overlap_pct}% |"
            )
        return "\n".join(lines)


def compute_multi_tool_matrix(tool_findings: Dict[str, Sequence[Any]],
                              target: str = "",
                              root: Optional[str] = None,
                              metadata: Optional[Dict[str, Any]] = None) -> MatchMatrix:
    """Compute pairwise match reports across all provided tools."""
    normalized: Dict[str, List[NormalizedFinding]] = {}
    for tool_name, findings in tool_findings.items():
        normalized[tool_name] = [_to_normalized(f, root) for f in findings]

    pairwise: Dict[Tuple[str, str], PairwiseMatchReport] = {}
    tools = list(normalized.keys())
    for i in range(len(tools)):
        for j in range(i + 1, len(tools)):
            ta, tb = tools[i], tools[j]
            report = compute_matches(normalized[ta], normalized[tb], root, tool_a_name=ta, tool_b_name=tb)
            pairwise[(ta, tb)] = report

    return MatchMatrix(
        target=target,
        tool_findings=normalized,
        pairwise_reports=pairwise,
        metadata=metadata or {},
    )
