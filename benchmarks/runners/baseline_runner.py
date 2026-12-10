"""SAST baseline runner and metadata orchestrator for Bandit and Semgrep."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence


@dataclass(frozen=True)
class BaselineFinding:
    """Normalized security finding representation across baseline tools."""
    tool: str
    cwe: str
    file: str
    line: int
    normalized_sink: str
    severity: str = "MEDIUM"
    rule_id: str = ""
    message: str = ""
    raw_record: Dict[str, Any] = field(default_factory=dict, hash=False, compare=False)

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
NormalizedFinding = BaselineFinding


@dataclass
class BaselineResult:
    """Execution telemetry, metadata, and normalized findings from a SAST run."""
    tool_name: str
    version: str
    ruleset_hash: str
    duration_seconds: float
    findings: List[BaselineFinding]
    raw_output_path: Optional[str] = None
    status: str = "success"
    error_message: Optional[str] = None
    raw_output: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "version": self.version,
            "ruleset_hash": self.ruleset_hash,
            "duration_seconds": self.duration_seconds,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "raw_output_path": self.raw_output_path,
            "status": self.status,
            "error_message": self.error_message,
        }


# Bandit test_id fallback mapping table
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

# SonarQube Python rule to CWE mapping table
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


def normalize_sink_symbol(symbol: Optional[str]) -> str:
    """Normalize raw symbol / call expression into canonical sink symbol."""
    if not symbol:
        return "unknown"
    sym = str(symbol).strip()
    if "(" in sym:
        sym = sym.split("(")[0].strip()
    sym = sym.strip(".")

    # Strip common receiver prefixes
    for receiver in ("cursor.", "cur.", "conn.", "connection.", "db.", "session.", "request.", "req.", "self."):
        if sym.startswith(receiver):
            sym = sym[len(receiver):]

    # Canonical mappings
    if any(k in sym for k in ("subprocess.Popen", "subprocess.call", "subprocess.check_call",
                              "subprocess.check_output", "subprocess.run", "subprocess",
                              "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec")):
        return "subprocess.run"
    if any(k in sym for k in ("os.system", "os.popen", "os.popen2", "os.popen3", "os.popen4",
                              "posix.system", "system", "popen")):
        return "os.system"
    if any(k in sym for k in ("execute", "executemany", "rawsql")):
        return "execute"
    if sym in ("eval", "exec", "builtins.eval", "builtins.exec", "compile", "builtins.compile"):
        return "eval"
    if any(k in sym for k in ("open", "builtins.open", "io.open", "codecs.open", "read_text",
                              "Path.read_text", "pathlib.Path.read_text", "read_bytes",
                              "Path.read_bytes", "pathlib.Path.read_bytes", "Path.open",
                              "pathlib.Path.open", "os.remove", "unlink")):
        return "open"
    if any(k in sym for k in ("requests.get", "requests.post", "requests.put", "requests.delete",
                              "requests.request", "requests.Session.get", "session.get",
                              "httpx.get", "httpx.post", "httpx.put", "httpx.Client.get",
                              "httpx.AsyncClient.get", "fetch")):
        if "httpx" in sym:
            return "httpx.get"
        return "requests.get"
    if "urllib" in sym:
        return "urllib.request.urlopen"
    if "redirect" in sym:
        return "redirect"
    if "mark_safe" in sym:
        return "mark_safe"
    if "pickle" in sym or "loads" in sym:
        return "pickle.loads"
    if "yaml" in sym:
        return "yaml.load"
    return sym


def normalize_bandit_findings(results: List[Dict[str, Any]], base_dir: Optional[str] = None) -> List[BaselineFinding]:
    """Normalize raw Bandit result dictionaries into BaselineFinding records."""
    findings: List[BaselineFinding] = []
    for r in results:
        issue_cwe = r.get("issue_cwe", {})
        cwe_id = issue_cwe.get("id") if isinstance(issue_cwe, dict) else None
        if cwe_id is not None:
            cwe = f"CWE-{cwe_id}"
        else:
            test_id = r.get("test_id", "")
            cwe = BANDIT_TEST_TO_CWE.get(test_id, "CWE-UNKNOWN")

        fname = r.get("filename", "")
        if base_dir and fname:
            try:
                fname = os.path.relpath(fname, base_dir).replace(os.sep, "/")
            except ValueError:
                fname = fname.replace(os.sep, "/")
        else:
            fname = fname.replace(os.sep, "/")
        fname = os.path.normpath(fname).replace(os.sep, "/")
        if fname.startswith("./"):
            fname = fname[2:]

        code = r.get("code", "")
        test_name = r.get("test_name", "")
        sink_raw = test_name
        if "subprocess" in code:
            sink_raw = "subprocess.run"
        elif "os.system" in code:
            sink_raw = "os.system"
        elif "execute" in code or "SELECT" in code or "cursor" in code:
            sink_raw = "execute"
        elif "open" in code:
            sink_raw = "open"

        findings.append(BaselineFinding(
            tool="bandit",
            cwe=cwe,
            file=fname,
            line=max(1, int(r.get("line_number", 1))),
            normalized_sink=normalize_sink_symbol(sink_raw),
            severity=str(r.get("issue_severity", "MEDIUM")).upper(),
            rule_id=str(r.get("test_id", "")),
            message=str(r.get("issue_text", "")),
            raw_record=r,
        ))
    return findings


def normalize_semgrep_findings(results: List[Dict[str, Any]], base_dir: Optional[str] = None) -> List[BaselineFinding]:
    """Normalize raw Semgrep result dictionaries into BaselineFinding records."""
    findings: List[BaselineFinding] = []
    for r in results:
        extra = r.get("extra", {})
        metadata = extra.get("metadata", {})
        
        cwe_entry = metadata.get("cwe", [])
        cwe_str = cwe_entry[0] if isinstance(cwe_entry, list) and cwe_entry else str(cwe_entry or "")
        match = re.search(r"CWE-(\d+)", cwe_str)
        if match:
            cwe = f"CWE-{match.group(1)}"
        else:
            check_id = str(r.get("check_id", "")).lower()
            if "sql" in check_id:
                cwe = "CWE-89"
            elif any(k in check_id for k in ("command-injection", "subprocess", "exec")):
                cwe = "CWE-78"
            elif any(k in check_id for k in ("path-traversal", "open")):
                cwe = "CWE-22"
            elif "redirect" in check_id:
                cwe = "CWE-601"
            elif "ssrf" in check_id:
                cwe = "CWE-918"
            elif any(k in check_id for k in ("pickle", "deserialization")):
                cwe = "CWE-502"
            else:
                cwe = "CWE-UNKNOWN"

        fname = r.get("path", "")
        if base_dir and fname:
            try:
                fname = os.path.relpath(fname, base_dir).replace(os.sep, "/")
            except ValueError:
                fname = fname.replace(os.sep, "/")
        else:
            fname = fname.replace(os.sep, "/")
        fname = os.path.normpath(fname).replace(os.sep, "/")
        if fname.startswith("./"):
            fname = fname[2:]

        lines = extra.get("lines", "")
        check_id_full = str(r.get("check_id", ""))
        sink_raw = check_id_full
        if "subprocess" in lines or "subprocess" in check_id_full:
            sink_raw = "subprocess.run"
        elif "os.system" in lines:
            sink_raw = "os.system"
        elif "execute" in lines or "sql" in check_id_full.lower():
            sink_raw = "execute"
        elif "open" in lines:
            sink_raw = "open"

        raw_sev = str(extra.get("severity", "WARNING")).upper()
        severity = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(raw_sev, "MEDIUM")

        start_dict = r.get("start", {})
        line_no = start_dict.get("line", 1) if isinstance(start_dict, dict) else 1

        findings.append(BaselineFinding(
            tool="semgrep",
            cwe=cwe,
            file=fname,
            line=max(1, int(line_no or 1)),
            normalized_sink=normalize_sink_symbol(sink_raw),
            severity=severity,
            rule_id=check_id_full,
            message=str(extra.get("message", "")),
            raw_record=r,
        ))
    return findings


def normalize_codeql_findings(sarif_data: Dict[str, Any], base_dir: Optional[str] = None) -> List[BaselineFinding]:
    """Normalize CodeQL SARIF output into BaselineFinding records."""
    findings: List[BaselineFinding] = []
    runs = sarif_data.get("runs", [])
    for run in runs:
        rules_list = run.get("tool", {}).get("driver", {}).get("rules", [])
        rule_dict = {r.get("id", ""): r for r in rules_list if isinstance(r, dict)}
        
        for res in run.get("results", []):
            rule_id = str(res.get("ruleId", ""))
            rule_meta = rule_dict.get(rule_id, {})
            props = rule_meta.get("properties", {})
            tags = props.get("tags", [])

            cwe_str = "CWE-UNKNOWN"
            for tag in tags:
                tag_str = str(tag).lower()
                if "external/cwe/cwe-" in tag_str:
                    cwe_num = tag_str.split("external/cwe/cwe-")[-1]
                    cwe_str = f"CWE-{int(cwe_num)}" if cwe_num.isdigit() else f"CWE-{cwe_num.upper()}"
                    break
                elif "cwe-" in tag_str:
                    parts = [p for p in tag_str.split("-") if p.isdigit()]
                    if parts:
                        cwe_str = f"CWE-{int(parts[0])}"
                        break

            locs = res.get("locations", [])
            primary_loc = locs[0] if locs else {}
            phys = primary_loc.get("physicalLocation", {})
            artifact_loc = phys.get("artifactLocation", {})
            fname = str(artifact_loc.get("uri", ""))
            if base_dir and fname:
                try:
                    fname = os.path.relpath(fname, base_dir).replace(os.sep, "/")
                except ValueError:
                    fname = fname.replace(os.sep, "/")
            else:
                fname = fname.replace(os.sep, "/")
            fname = os.path.normpath(fname).replace(os.sep, "/")
            if fname.startswith("./"):
                fname = fname[2:]

            region = phys.get("region", {})
            line_no = max(1, int(region.get("startLine", 1)))

            trace = []
            for cf in res.get("codeFlows", []):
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

            sink_hint = rule_id.split("/")[-1] if "/" in rule_id else rule_id
            if "sql" in sink_hint:
                sink_raw = "execute"
            elif "command" in sink_hint or "exec" in sink_hint:
                sink_raw = "subprocess.run"
            elif "path" in sink_hint or "traversal" in sink_hint or "open" in sink_hint:
                sink_raw = "open"
            elif "ssrf" in sink_hint or "request" in sink_hint:
                sink_raw = "requests.get"
            elif "redirect" in sink_hint:
                sink_raw = "redirect"
            else:
                sink_raw = normalize_sink_symbol(sink_hint)

            sev_raw = str(props.get("problem.severity", "warning")).lower()
            severity = {"error": "HIGH", "warning": "MEDIUM", "recommendation": "LOW"}.get(sev_raw, "MEDIUM")
            msg = res.get("message", {}).get("text", "")

            findings.append(BaselineFinding(
                tool="codeql",
                cwe=cwe_str,
                file=fname,
                line=line_no,
                normalized_sink=normalize_sink_symbol(sink_raw),
                severity=severity,
                rule_id=rule_id,
                message=msg,
                raw_record={**res, "codeFlow_trace": trace},
            ))
    return findings


def normalize_auditor_findings(findings: List[Any], base_dir: Optional[str] = None) -> List[BaselineFinding]:
    """Normalize native Security Auditor findings into BaselineFinding records."""
    normalized: List[BaselineFinding] = []
    for f in findings:
        file_path = getattr(getattr(f, "sink_node", None), "file_path", "") or ""
        if base_dir and file_path:
            try:
                file_path = os.path.relpath(file_path, base_dir).replace(os.sep, "/")
            except ValueError:
                file_path = file_path.replace(os.sep, "/")
        else:
            file_path = file_path.replace(os.sep, "/")
        file_path = os.path.normpath(file_path).replace(os.sep, "/")
        if file_path.startswith("./"):
            file_path = file_path[2:]

        line_no = getattr(getattr(f, "sink_node", None), "line_no", 1) or 1
        raw_sink = getattr(getattr(f, "sink_node", None), "symbol_name", "") or ""
        cwe_str = getattr(f, "cwe", "CWE-UNKNOWN") or "CWE-UNKNOWN"
        severity_str = getattr(f, "severity", "MEDIUM") or "MEDIUM"
        finding_id_str = getattr(f, "finding_id", f"SEC-AUDIT-{cwe_str}") or f"SEC-AUDIT-{cwe_str}"

        normalized.append(BaselineFinding(
            tool="sec-audit",
            cwe=cwe_str,
            file=file_path,
            line=max(1, int(line_no)),
            normalized_sink=normalize_sink_symbol(raw_sink),
            severity=str(severity_str).upper(),
            rule_id=str(finding_id_str),
            message=f"{cwe_str} flow reaching {raw_sink}",
            raw_record=f.to_dict() if hasattr(f, "to_dict") else {},
        ))
    return normalized


def normalize_sonarqube_findings(issues: List[Dict[str, Any]],
                                 base_dir: Optional[str] = None,
                                 rule_meta: Optional[Dict[str, Any]] = None) -> List[BaselineFinding]:
    """Normalize raw SonarQube issue dictionaries into BaselineFinding records."""
    findings: List[BaselineFinding] = []
    for issue in issues:
        rule_id = str(issue.get("rule", ""))
        component = str(issue.get("component", ""))
        if ":" in component:
            file_path = component.split(":", 1)[1]
        else:
            file_path = component

        if base_dir and file_path:
            try:
                file_path = os.path.relpath(file_path, base_dir).replace(os.sep, "/")
            except ValueError:
                file_path = file_path.replace(os.sep, "/")
        else:
            file_path = file_path.replace(os.sep, "/")
        file_path = os.path.normpath(file_path).replace(os.sep, "/")
        if file_path.startswith("./"):
            file_path = file_path[2:]

        line_val = issue.get("line") or issue.get("textRange", {}).get("startLine", 1)
        line_no = max(1, int(line_val or 1))

        # CWE mapping
        meta = (rule_meta or {}).get(rule_id, {})
        if meta and meta.get("cwes"):
            cwe_str = meta["cwes"][0]
        elif rule_id in SONARQUBE_PYTHON_RULE_TO_CWE:
            cwe_str = SONARQUBE_PYTHON_RULE_TO_CWE[rule_id]
        else:
            cwe_str = "CWE-UNKNOWN"

        # Severity mapping
        sev_raw = str(issue.get("severity", "MAJOR")).upper()
        severity = {
            "BLOCKER": "CRITICAL",
            "CRITICAL": "HIGH",
            "MAJOR": "MEDIUM",
            "MINOR": "LOW",
            "INFO": "LOW"
        }.get(sev_raw, "MEDIUM")

        # Sink symbol
        sink_hint = rule_id.split(":")[-1] if ":" in rule_id else rule_id
        if "S2068" in rule_id or "S2092" in rule_id or "S3330" in rule_id or "S4502" in rule_id:
            canonical_sink = sink_hint
        else:
            canonical_sink = normalize_sink_symbol(sink_hint)

        msg = str(issue.get("message", ""))

        findings.append(BaselineFinding(
            tool="sonarqube",
            cwe=cwe_str,
            file=file_path,
            line=line_no,
            normalized_sink=normalize_sink_symbol(canonical_sink),
            severity=severity,
            rule_id=rule_id,
            message=msg,
            raw_record=issue,
        ))
    return findings


class BaselineRunner:
    """Orchestrates SAST CLI discovery, execution, metadata extraction, and finding normalization."""

    def __init__(self,
                 out_dir: Optional[str] = None,
                 bandit_bin: Optional[str] = None,
                 semgrep_bin: Optional[str] = None,
                 codeql_bin: Optional[str] = None,
                 sonar_scanner_bin: Optional[str] = None,
                 sonar_server_url: Optional[str] = None,
                 sonar_token: Optional[str] = None):
        self.out_dir = out_dir
        self.bandit_bin = bandit_bin or os.environ.get("BANDIT_BIN") or shutil.which("bandit")
        self.semgrep_bin = semgrep_bin or os.environ.get("SEMGREP_BIN") or shutil.which("semgrep")
        self.codeql_bin = codeql_bin or os.environ.get("CODEQL_BIN") or shutil.which("codeql")
        self.sonar_scanner_bin = sonar_scanner_bin or os.environ.get("SONAR_SCANNER_BIN") or shutil.which("sonar-scanner")
        self.sonar_server_url = sonar_server_url or os.environ.get("SONARQUBE_URL", "http://localhost:9000")
        self.sonar_token = sonar_token or os.environ.get("SONARQUBE_TOKEN", "")

    def is_codeql_available(self) -> bool:
        """Check if CodeQL CLI executable is available."""
        resolved = self.codeql_bin or os.environ.get("CODEQL_BIN") or shutil.which("codeql")
        if not resolved:
            return False
        return os.path.isfile(resolved) and os.access(resolved, os.X_OK)

    def get_codeql_version(self) -> str:
        """Extract CodeQL version string via version command."""
        resolved = self.codeql_bin or os.environ.get("CODEQL_BIN") or shutil.which("codeql")
        if not resolved or not self.is_codeql_available():
            return "unavailable"
        try:
            res = subprocess.run([resolved, "version", "--format=json"], capture_output=True, text=True, timeout=10, check=False)
            data = json.loads(res.stdout)
            return str(data.get("version", "unknown"))
        except Exception:
            return "unavailable"

    def is_bandit_available(self) -> bool:
        """Check if Bandit CLI executable is available."""
        resolved = self.bandit_bin or os.environ.get("BANDIT_BIN") or shutil.which("bandit")
        if not resolved:
            return False
        return os.path.isfile(resolved) and os.access(resolved, os.X_OK)

    def is_semgrep_available(self) -> bool:
        """Check if Semgrep CLI executable is available."""
        resolved = self.semgrep_bin or os.environ.get("SEMGREP_BIN") or shutil.which("semgrep")
        if not resolved:
            return False
        return os.path.isfile(resolved) and os.access(resolved, os.X_OK)

    def get_bandit_version(self) -> str:
        """Extract Bandit version string via --version."""
        resolved = self.bandit_bin or os.environ.get("BANDIT_BIN") or shutil.which("bandit")
        if not resolved or not self.is_bandit_available():
            return "unavailable"
        try:
            res = subprocess.run([resolved, "--version"], capture_output=True, text=True, timeout=10, check=False)
            out = res.stdout.strip() or res.stderr.strip()
            match = re.search(r"(\d+\.\d+(\.\d+)?)", out)
            return match.group(1) if match else (out.replace("bandit ", "").strip() or "unknown")
        except Exception:
            return "unavailable"

    def get_semgrep_version(self) -> str:
        """Extract Semgrep version string via --version."""
        resolved = self.semgrep_bin or os.environ.get("SEMGREP_BIN") or shutil.which("semgrep")
        if not resolved or not self.is_semgrep_available():
            return "unavailable"
        try:
            res = subprocess.run([resolved, "--version"], capture_output=True, text=True, timeout=10, check=False)
            out = res.stdout.strip() or res.stderr.strip()
            match = re.search(r"(\d+\.\d+(\.\d+)?)", out)
            return match.group(1) if match else (out.replace("semgrep ", "").strip() or "unknown")
        except Exception:
            return "unavailable"

    def get_bandit_ruleset_hash(self, config_path: Optional[str] = None) -> str:
        """Calculate 16-character hex SHA256 ruleset hash for Bandit."""
        if config_path and os.path.exists(config_path):
            try:
                return hashlib.sha256(Path(config_path).read_bytes()).hexdigest()[:16]
            except Exception:
                pass
        return hashlib.sha256(b"bandit-default-ruleset").hexdigest()[:16]

    def get_semgrep_ruleset_hash(self, config: str = "auto") -> str:
        """Calculate 16-character hex SHA256 ruleset hash for Semgrep."""
        if os.path.exists(config):
            try:
                return hashlib.sha256(Path(config).read_bytes()).hexdigest()[:16]
            except Exception:
                pass
        return hashlib.sha256(f"semgrep-config-{config}".encode("utf-8")).hexdigest()[:16]

    def is_sonarqube_available(self) -> bool:
        """Check if SonarQube server is reachable and UP."""
        try:
            req = urllib.request.Request(f"{self.sonar_server_url}/api/system/status")
            with urllib.request.urlopen(req, timeout=3) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return data.get("status") in ("UP", "STARTING")
        except Exception:
            return False

    def get_sonarqube_version(self) -> str:
        """Fetch SonarQube version from system status API."""
        try:
            req = urllib.request.Request(f"{self.sonar_server_url}/api/system/status")
            with urllib.request.urlopen(req, timeout=3) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return str(data.get("version", "unknown"))
        except Exception:
            return "unavailable"

    def get_sonarqube_quality_profile(self, language: str = "py") -> Dict[str, Any]:
        """Fetch active quality profile metadata for specified language."""
        headers = {}
        if self.sonar_token:
            headers["Authorization"] = f"Bearer {self.sonar_token}"
        try:
            req = urllib.request.Request(f"{self.sonar_server_url}/api/qualityprofiles/search?language={language}", headers=headers)
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                profiles = data.get("profiles", [])
                for p in profiles:
                    if p.get("isDefault"):
                        return p
                return profiles[0] if profiles else {}
        except Exception:
            return {}

    def get_sonarqube_ruleset_hash(self, language: str = "py") -> str:
        """Calculate ruleset hash from SonarQube quality profile key/updatedAt."""
        profile = self.get_sonarqube_quality_profile(language)
        if profile and profile.get("key"):
            key = profile.get("key", "")
            updated = profile.get("rulesUpdatedAt", "")
            return hashlib.sha256(f"sonarqube-{key}-{updated}".encode("utf-8")).hexdigest()[:16]
        return hashlib.sha256(b"sonarqube-sonar-way").hexdigest()[:16]

    def _persist_raw(self, tool: str, target: str, raw_json: Dict[str, Any], out_dir: Optional[str] = None) -> Optional[str]:
        target_dir = out_dir or self.out_dir
        if not target_dir:
            return None
        try:
            os.makedirs(target_dir, exist_ok=True)
            sanitized_target = re.sub(r"[^a-zA-Z0-9_\-]", "_", target)
            filename = f"{tool}_{sanitized_target}_raw.json"
            filepath = os.path.join(target_dir, filename)
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(raw_json, f, indent=2, sort_keys=True)
            return os.path.abspath(filepath)
        except Exception:
            return None

    def run_bandit(self,
                   roots: Sequence[str],
                   target_name: Optional[str] = None,
                   config_path: Optional[str] = None,
                   timeout: int = 300,
                   out_dir: Optional[str] = None) -> BaselineResult:
        """Run Bandit scan over target scan roots with robust exit code handling."""
        target_label = target_name or (os.path.basename(roots[0]) if roots else "unknown")
        resolved_bin = self.bandit_bin or os.environ.get("BANDIT_BIN") or shutil.which("bandit")
        if not resolved_bin or not self.is_bandit_available():
            return BaselineResult(
                tool_name="bandit",
                version="unavailable",
                ruleset_hash="",
                duration_seconds=0.0,
                findings=[],
                status="unavailable",
                error_message="Bandit CLI executable not found in PATH",
            )

        ruleset_hash = self.get_bandit_ruleset_hash(config_path)
        cmd = [resolved_bin, "-r", "-f", "json", "-q"]
        if config_path:
            cmd.extend(["-c", config_path])
        cmd.extend(roots)

        started = time.perf_counter()
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False,
                                 encoding="utf-8", errors="replace")
            elapsed = time.perf_counter() - started
        except subprocess.TimeoutExpired:
            return BaselineResult(
                tool_name="bandit",
                version=self.get_bandit_version(),
                ruleset_hash=ruleset_hash,
                duration_seconds=round(time.perf_counter() - started, 4),
                findings=[],
                status="timeout",
                error_message=f"Bandit execution timed out after {timeout} seconds",
            )
        except (FileNotFoundError, PermissionError) as exc:
            return BaselineResult(
                tool_name="bandit",
                version="unavailable",
                ruleset_hash=ruleset_hash,
                duration_seconds=0.0,
                findings=[],
                status="unavailable",
                error_message=f"Bandit binary unavailable: {exc}",
            )
        except Exception as exc:
            return BaselineResult(
                tool_name="bandit",
                version=self.get_bandit_version(),
                ruleset_hash=ruleset_hash,
                duration_seconds=round(time.perf_counter() - started, 4),
                findings=[],
                status="failed",
                error_message=f"Bandit subprocess failed: {exc}",
            )

        raw_json: Dict[str, Any] = {}
        findings: List[BaselineFinding] = []
        status = "success"
        error_msg = None

        if res.stdout and res.stdout.strip().startswith("{"):
            try:
                raw_json = json.loads(res.stdout)
                findings = normalize_bandit_findings(raw_json.get("results", []), base_dir=None)
            except Exception as exc:
                status = "failed"
                error_msg = f"Failed to parse Bandit JSON output: {exc}"
        elif res.returncode in (0, 1) and not res.stdout.strip():
            findings = []
        else:
            status = "failed"
            error_msg = res.stderr.strip() or f"Bandit exited with code {res.returncode}"

        raw_path = self._persist_raw("bandit", target_label, raw_json, out_dir=out_dir) if raw_json else None

        return BaselineResult(
            tool_name="bandit",
            version=self.get_bandit_version(),
            ruleset_hash=ruleset_hash,
            duration_seconds=round(elapsed, 4),
            findings=findings,
            raw_output_path=raw_path,
            status=status,
            error_message=error_msg,
            raw_output=raw_json,
        )

    def run_semgrep(self,
                    roots: Sequence[str],
                    target_name: Optional[str] = None,
                    config: str = "auto",
                    timeout: int = 300,
                    out_dir: Optional[str] = None) -> BaselineResult:
        """Run Semgrep scan over target scan roots."""
        target_label = target_name or (os.path.basename(roots[0]) if roots else "unknown")
        resolved_bin = self.semgrep_bin or os.environ.get("SEMGREP_BIN") or shutil.which("semgrep")
        if not resolved_bin or not self.is_semgrep_available():
            return BaselineResult(
                tool_name="semgrep",
                version="unavailable",
                ruleset_hash="",
                duration_seconds=0.0,
                findings=[],
                status="unavailable",
                error_message="Semgrep CLI executable not found in PATH",
            )

        ruleset_hash = self.get_semgrep_ruleset_hash(config)
        cmd = [resolved_bin, "scan", "--json", "--quiet", "--no-git-ignore", "--config", config]
        cmd.extend(roots)

        started = time.perf_counter()
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False,
                                 encoding="utf-8", errors="replace")
            elapsed = time.perf_counter() - started
        except subprocess.TimeoutExpired:
            return BaselineResult(
                tool_name="semgrep",
                version=self.get_semgrep_version(),
                ruleset_hash=ruleset_hash,
                duration_seconds=round(time.perf_counter() - started, 4),
                findings=[],
                status="timeout",
                error_message=f"Semgrep execution timed out after {timeout} seconds",
            )
        except (FileNotFoundError, PermissionError) as exc:
            return BaselineResult(
                tool_name="semgrep",
                version="unavailable",
                ruleset_hash=ruleset_hash,
                duration_seconds=0.0,
                findings=[],
                status="unavailable",
                error_message=f"Semgrep binary unavailable: {exc}",
            )
        except Exception as exc:
            return BaselineResult(
                tool_name="semgrep",
                version=self.get_semgrep_version(),
                ruleset_hash=ruleset_hash,
                duration_seconds=round(time.perf_counter() - started, 4),
                findings=[],
                status="failed",
                error_message=f"Semgrep subprocess failed: {exc}",
            )

        raw_json: Dict[str, Any] = {}
        findings: List[BaselineFinding] = []
        status = "success"
        error_msg = None

        if res.stdout and res.stdout.strip().startswith("{"):
            try:
                raw_json = json.loads(res.stdout)
                findings = normalize_semgrep_findings(raw_json.get("results", []), base_dir=None)
            except Exception as exc:
                status = "failed"
                error_msg = f"Failed to parse Semgrep JSON output: {exc}"
        elif res.returncode == 0 and not res.stdout.strip():
            findings = []
        else:
            status = "failed"
            error_msg = res.stderr.strip() or f"Semgrep exited with code {res.returncode}"

        raw_path = self._persist_raw("semgrep", target_label, raw_json, out_dir=out_dir) if raw_json else None

        return BaselineResult(
            tool_name="semgrep",
            version=self.get_semgrep_version(),
            ruleset_hash=ruleset_hash,
            duration_seconds=round(elapsed, 4),
            findings=findings,
            raw_output_path=raw_path,
            status=status,
            error_message=error_msg,
            raw_output=raw_json,
        )

    def get_codeql_ruleset_hash(self, suite_path: Optional[str] = None) -> str:
        """Calculate 16-character hex SHA256 ruleset hash for CodeQL query suite."""
        resolved_suite = suite_path or os.environ.get("CODEQL_SUITE", "python-security-extended.qls")
        if os.path.exists(resolved_suite):
            try:
                return hashlib.sha256(Path(resolved_suite).read_bytes()).hexdigest()[:16]
            except Exception:
                pass
        return hashlib.sha256(b"codeql-python-security-extended").hexdigest()[:16]

    def run_codeql(self,
                   roots: Sequence[str],
                   target_name: Optional[str] = None,
                   suite_path: Optional[str] = None,
                   timeout: int = 600,
                   out_dir: Optional[str] = None) -> BaselineResult:
        """Run CodeQL database create and analyze over target scan roots."""
        target_label = target_name or (os.path.basename(roots[0]) if roots else "unknown")
        resolved_bin = self.codeql_bin or os.environ.get("CODEQL_BIN") or shutil.which("codeql") or (
            shutil.which("codeql") or ""
            if os.path.exists(shutil.which("codeql") or "") else None
        )
        if not resolved_bin or not self.is_codeql_available():
            return BaselineResult(
                tool_name="codeql",
                version="unavailable",
                ruleset_hash="",
                duration_seconds=0.0,
                findings=[],
                status="unavailable",
                error_message="CodeQL CLI executable not found in PATH",
            )

        resolved_suite = suite_path or os.environ.get("CODEQL_SUITE", "python-security-extended.qls")
        search_path = os.environ.get("CODEQL_SEARCH_PATH", "")
        ruleset_hash = self.get_codeql_ruleset_hash(resolved_suite)
        target_root = roots[0] if roots else "."

        # Setup temporary directories for DB and output SARIF
        temp_db_dir = tempfile.mkdtemp(prefix=f"codeql_db_{target_label}_")
        db_path = os.path.join(temp_db_dir, "db")
        temp_sarif_file = tempfile.mktemp(suffix=f"_codeql_{target_label}.sarif")

        started = time.perf_counter()
        try:
            # 1. codeql database create
            create_cmd = [
                resolved_bin, "database", "create", db_path,
                "--language=python",
                f"--source-root={target_root}",
                "--overwrite"
            ]
            res_create = subprocess.run(create_cmd, capture_output=True, text=True, timeout=timeout, check=False)
            if res_create.returncode != 0:
                elapsed = time.perf_counter() - started
                return BaselineResult(
                    tool_name="codeql",
                    version=self.get_codeql_version(),
                    ruleset_hash=ruleset_hash,
                    duration_seconds=round(elapsed, 4),
                    findings=[],
                    status="failed",
                    error_message=res_create.stderr.strip() or f"CodeQL database create failed with code {res_create.returncode}",
                )

            # 2. codeql database analyze
            analyze_cmd = [
                resolved_bin, "database", "analyze", db_path,
                "--format=sarif-latest",
                f"--output={temp_sarif_file}",
                f"--search-path={search_path}",
                resolved_suite
            ]
            res_analyze = subprocess.run(analyze_cmd, capture_output=True, text=True, timeout=timeout, check=False)
            elapsed = time.perf_counter() - started

            if res_analyze.returncode != 0 and not os.path.exists(temp_sarif_file):
                return BaselineResult(
                    tool_name="codeql",
                    version=self.get_codeql_version(),
                    ruleset_hash=ruleset_hash,
                    duration_seconds=round(elapsed, 4),
                    findings=[],
                    status="failed",
                    error_message=res_analyze.stderr.strip() or f"CodeQL database analyze failed with code {res_analyze.returncode}",
                )
        except subprocess.TimeoutExpired:
            return BaselineResult(
                tool_name="codeql",
                version=self.get_codeql_version(),
                ruleset_hash=ruleset_hash,
                duration_seconds=round(time.perf_counter() - started, 4),
                findings=[],
                status="timeout",
                error_message=f"CodeQL execution timed out after {timeout}s",
            )
        except FileNotFoundError as exc:
            return BaselineResult(
                tool_name="codeql",
                version="unavailable",
                ruleset_hash=ruleset_hash,
                duration_seconds=0.0,
                findings=[],
                status="unavailable",
                error_message=f"CodeQL binary unavailable: {exc}",
            )
        except Exception as exc:
            return BaselineResult(
                tool_name="codeql",
                version=self.get_codeql_version(),
                ruleset_hash=ruleset_hash,
                duration_seconds=round(time.perf_counter() - started, 4),
                findings=[],
                status="failed",
                error_message=f"CodeQL subprocess failed: {exc}",
            )

        raw_json: Dict[str, Any] = {}
        findings: List[BaselineFinding] = []
        status = "success"
        error_msg = None

        if os.path.exists(temp_sarif_file):
            try:
                with open(temp_sarif_file, "r", encoding="utf-8") as f:
                    raw_json = json.load(f)
                findings = normalize_codeql_findings(raw_json, base_dir=None)
            except Exception as exc:
                status = "failed"
                error_msg = f"Failed to parse CodeQL SARIF output: {exc}"
            finally:
                try:
                    os.remove(temp_sarif_file)
                except Exception:
                    pass
        else:
            status = "failed"
            error_msg = "CodeQL SARIF output file was not created."

        # Clean up temporary DB directory
        try:
            shutil.rmtree(temp_db_dir, ignore_errors=True)
        except Exception:
            pass

        raw_path = self._persist_raw("codeql", target_label, raw_json, out_dir=out_dir) if raw_json else None

        return BaselineResult(
            tool_name="codeql",
            version=self.get_codeql_version(),
            ruleset_hash=ruleset_hash,
            duration_seconds=round(elapsed, 4),
            findings=findings,
            raw_output_path=raw_path,
            status=status,
            error_message=error_msg,
            raw_output=raw_json,
        )

    def run_sonarqube(self,
                      roots: Sequence[str],
                      target_name: Optional[str] = None,
                      project_key: Optional[str] = None,
                      timeout: int = 600,
                      out_dir: Optional[str] = None) -> BaselineResult:
        """Run sonar-scanner and extract issues via SonarQube REST API."""
        target_label = target_name or (os.path.basename(roots[0]) if roots else "unknown")
        proj_key = project_key or re.sub(r"[^a-zA-Z0-9_\-]", "_", target_label)
        target_root = roots[0] if roots else "."

        resolved_scanner = self.sonar_scanner_bin or os.environ.get("SONAR_SCANNER_BIN") or shutil.which("sonar-scanner")
        if not resolved_scanner:
            return BaselineResult(
                tool_name="sonarqube",
                version="unavailable",
                ruleset_hash="",
                duration_seconds=0.0,
                findings=[],
                status="unavailable",
                error_message="sonar-scanner executable not found in PATH",
            )

        if not self.is_sonarqube_available():
            return BaselineResult(
                tool_name="sonarqube",
                version="unavailable",
                ruleset_hash="",
                duration_seconds=0.0,
                findings=[],
                status="unavailable",
                error_message=f"SonarQube server at {self.sonar_server_url} is not reachable or not UP",
            )

        ruleset_hash = self.get_sonarqube_ruleset_hash("py")
        version_str = self.get_sonarqube_version()

        started = time.perf_counter()
        temp_work_dir = tempfile.mkdtemp(prefix=f"sonar_work_{proj_key}_")

        try:
            cmd = [
                resolved_scanner,
                f"-Dsonar.projectKey={proj_key}",
                f"-Dsonar.sources={os.path.abspath(target_root)}",
                f"-Dsonar.host.url={self.sonar_server_url}",
                f"-Dsonar.scm.disabled=true",
                f"-Dsonar.working.directory={temp_work_dir}",
            ]
            if self.sonar_token:
                cmd.append(f"-Dsonar.token={self.sonar_token}")

            res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
            elapsed = time.perf_counter() - started

            if res.returncode != 0:
                return BaselineResult(
                    tool_name="sonarqube",
                    version=version_str,
                    ruleset_hash=ruleset_hash,
                    duration_seconds=round(elapsed, 4),
                    findings=[],
                    status="failed",
                    error_message=res.stderr.strip() or f"sonar-scanner failed with code {res.returncode}",
                )

            # Wait briefly for server Compute Engine to process report
            time.sleep(2)

            # Fetch issues via REST API
            headers = {}
            if self.sonar_token:
                headers["Authorization"] = f"Bearer {self.sonar_token}"

            all_issues: List[Dict[str, Any]] = []
            page = 1
            while True:
                url = f"{self.sonar_server_url}/api/issues/search?componentKeys={proj_key}&ps=500&p={page}"
                req = urllib.request.Request(url, headers=headers)
                with urllib.request.urlopen(req, timeout=10) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    issues = data.get("issues", [])
                    all_issues.extend(issues)
                    total = data.get("total", 0)
                    if len(all_issues) >= total or not issues:
                        break
                    page += 1

            raw_payload = {
                "project": proj_key,
                "server_version": version_str,
                "total_issues": len(all_issues),
                "issues": all_issues,
            }

            norm_findings = normalize_sonarqube_findings(all_issues, base_dir=target_root)
            raw_path = self._persist_raw("sonarqube", target_label, raw_payload, out_dir=out_dir)

            return BaselineResult(
                tool_name="sonarqube",
                version=version_str,
                ruleset_hash=ruleset_hash,
                duration_seconds=round(elapsed, 4),
                findings=norm_findings,
                raw_output_path=raw_path,
                status="success",
                raw_output=raw_payload,
            )
        except subprocess.TimeoutExpired:
            return BaselineResult(
                tool_name="sonarqube",
                version=version_str,
                ruleset_hash=ruleset_hash,
                duration_seconds=round(time.perf_counter() - started, 4),
                findings=[],
                status="timeout",
                error_message=f"sonar-scanner execution timed out after {timeout}s",
            )
        except Exception as exc:
            return BaselineResult(
                tool_name="sonarqube",
                version=version_str,
                ruleset_hash=ruleset_hash,
                duration_seconds=round(time.perf_counter() - started, 4),
                findings=[],
                status="failed",
                error_message=f"SonarQube execution failed: {exc}",
            )
        finally:
            try:
                shutil.rmtree(temp_work_dir, ignore_errors=True)
            except Exception:
                pass

    def run_all(self,
                roots: Sequence[str],
                target_name: Optional[str] = None,
                out_dir: Optional[str] = None,
                include_codeql: bool = False,
                include_sonarqube: bool = False) -> Dict[str, BaselineResult]:
        """Run all configured baseline scanners sequentially."""
        res = {
            "bandit": self.run_bandit(roots, target_name=target_name, out_dir=out_dir),
            "semgrep": self.run_semgrep(roots, target_name=target_name, out_dir=out_dir),
        }
        if include_codeql:
            res["codeql"] = self.run_codeql(roots, target_name=target_name, out_dir=out_dir)
        if include_sonarqube:
            res["sonarqube"] = self.run_sonarqube(roots, target_name=target_name, out_dir=out_dir)
        return res


# Alias for contract compatibility
BaselineOrchestrator = BaselineRunner
