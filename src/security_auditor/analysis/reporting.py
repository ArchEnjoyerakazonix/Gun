"""Enterprise reporting: stable fingerprints, baselines, JSON and SARIF 2.1."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set

try:
    from security_auditor.analysis.secrets import redact_secrets_in_text
except Exception:  # pragma: no cover - relative fallback
    from .secrets import redact_secrets_in_text

SEVERITY_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def triage_score(finding: Any) -> str:
    """Assign strict P0-P3 risk classification based on reachability and impact.

    - P0 (Critical / Exploitable):
      Public HTTP / remote user input reaching critical RCE / Deserialization / SQLi / Command Injection.
    - P1 (High):
      Public HTTP input reaching high-impact sinks (SSRF, Path Traversal, XXE, Open Redirect)
      OR Environment / CLI input reaching critical RCE / Deserialization / SQLi.
    - P2 (Medium):
      Unpinned model weights (CWE-829), unsafe configurations, medium-risk dataflows.
    - P3 (Low / Informational):
      Low severity or informational findings.
    """
    if getattr(finding, "tier", "strict") != "strict":
        return "P3"  # Candidate priority is not evidence of exploitability.
    cwe = str(getattr(finding, "cwe", "")).upper()
    category = str(getattr(finding, "category", "")).lower()
    severity = str(getattr(finding, "severity", "MEDIUM")).upper()

    if severity in ("LOW", "NOTE", "INFO"):
        return "P3"

    source_text = ""
    if hasattr(finding, "source_node") and finding.source_node is not None:
        source_text += " " + str(getattr(finding.source_node, "symbol_name", "") or "")
        source_text += " " + str(getattr(finding.source_node, "code_snippet", "") or "")
    path = getattr(finding, "taint_path", None) or []
    if path and isinstance(path[0], dict):
        source_text += " " + str(path[0].get("node", "")) + " " + str(path[0].get("kind", ""))
    source_text = source_text.lower()

    is_public_http = any(h in source_text for h in (
        "request.", "request[", "request.get", "request.args", "request.form",
        "request.values", "request.json", "request.data", "request.headers",
        "request.cookies", "request.query", "request.post", "fastapi", "flask",
        "django", "bottle", "tornado", "aiohttp", "query_params", "http_request",
        "param:", "get_json"
    ))
    is_cli_or_env = any(e in source_text for e in (
        "os.environ", "environ", "sys.argv", "argparse", "click", "optparse", "input()"
    ))

    sink_name = ""
    if hasattr(finding, "sink_node") and finding.sink_node is not None:
        sink_name = str(getattr(finding.sink_node, "symbol_name", "") or "").lower()

    is_unpinned_weights = (
        category in ("unpinned_model_weights", "insecure_model_loading", "unpinned_weights") or
        cwe == "CWE-829" or
        ("from_pretrained" in sink_name and "revision" not in source_text)
    )
    if is_unpinned_weights:
        return "P2"

    is_rce_or_deser = (
        cwe in ("CWE-78", "CWE-89", "CWE-502", "CWE-94", "CWE-77") or
        category in ("code_injection", "deserialization", "command_injection", "sql_injection")
    )

    if is_public_http and is_rce_or_deser:
        return "P0"

    if is_rce_or_deser and is_cli_or_env:
        return "P1"

    if is_public_http:
        return "P1"

    if is_rce_or_deser and severity == "CRITICAL":
        return "P0"

    if cwe in ("CWE-918", "CWE-22", "CWE-611", "CWE-601", "CWE-23"):
        return "P1" if severity in ("CRITICAL", "HIGH") else "P2"

    if category == "unsafe_configuration" or severity == "MEDIUM":
        return "P2"

    if severity in ("CRITICAL", "HIGH"):
        return "P1"

    return "P2"


def stable_fingerprint(finding, root: Optional[str] = None) -> str:
    path = finding.sink_node.file_path
    if root:
        try: path = os.path.relpath(path, root)
        except ValueError: pass
    parts = [
        finding.cwe,
        path.replace(os.sep, "/"),
        finding.sink_node.symbol_name,
        finding.source_node.symbol_name,
    ]
    category = getattr(finding, "category", "")
    if category == "hardcoded_secret":
        digest = next(
            (
                item.get("secret_digest")
                for item in (getattr(finding, "evidence", ()) or ())
                if isinstance(item, dict) and item.get("secret_digest")
            ),
            None,
        )
        parts.append(str(digest or getattr(finding.sink_node, "code_snippet", "")))
    elif category == "unsafe_configuration" and finding.sink_node.symbol_name in {
        "django-csrf-exempt",
        "django-hardcoded-secret-key",
        "flask-hardcoded-secret-key",
        "flask-config-hardcoded-secret-key",
        "jwt-hardcoded-secret",
    }:
        parts.append(str(getattr(finding.sink_node, "code_snippet", "")))
    identity = "\0".join(parts)
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()[:32]


def finding_record(finding, root: Optional[str] = None) -> Dict[str, Any]:
    data = finding.to_dict()
    data["fingerprint"] = stable_fingerprint(finding, root)
    score = triage_score(finding)
    data["triage_score"] = score
    data["priority"] = score
    for key in ("source", "sink"):
        snippet = data.get(key, {}).get("code_snippet")
        if snippet:
            data[key]["code_snippet"] = redact_secrets_in_text(str(snippet))
        if root:
            try: data[key]["file_path"] = os.path.relpath(data[key]["file_path"], root)
            except ValueError: pass
    return data


def load_baseline(path: str) -> Set[str]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    records = raw if isinstance(raw, list) else raw.get("findings", raw.get("runs", []))
    out: Set[str] = set()
    if isinstance(records, list):
        for item in records:
            if isinstance(item, dict):
                fp = item.get("fingerprint") or item.get("partialFingerprints", {}).get("securityAuditor/v1")
                if fp: out.add(str(fp))
    return out


def new_findings(findings: Iterable, baseline: Set[str], root: Optional[str] = None) -> List:
    return [f for f in findings if stable_fingerprint(f, root) not in baseline]


def to_sarif(findings: Iterable, root: Optional[str] = None) -> Dict[str, Any]:
    findings = list(findings)
    rules: Dict[str, Dict[str, Any]] = {}
    results = []
    for finding in findings:
        rule_id = f"SEC-AUDIT-{finding.cwe}"
        rules.setdefault(rule_id, {
            "id": rule_id,
            "name": finding.cwe,
            "shortDescription": {"text": f"Untrusted data reaches {finding.sink_node.symbol_name}"},
            "fullDescription": {"text": f"{getattr(finding, 'category', 'dataflow_vulnerability')}: {finding.cwe} finding"},
            "help": {"markdown": f"Review the dataflow reaching `{finding.sink_node.symbol_name}` and apply a CWE-specific sanitizer."},
            "helpUri": "https://cwe.mitre.org/data/definitions/" + finding.cwe.split("-")[-1] + ".html",
            "properties": {
                "security-severity": {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0"}.get(
                    finding.severity.upper(), "5.0"
                )
            }
        })
        file_path = finding.sink_node.file_path
        if root:
            try:
                file_path = os.path.relpath(file_path, root)
            except ValueError:
                pass
        fp = stable_fingerprint(finding, root)

        thread_flow_locations: List[Dict[str, Any]] = []
        path = list(getattr(finding, "taint_path", None) or [])
        if path:
            total_steps = len(path)
            for idx, step in enumerate(path):
                if isinstance(step, dict):
                    loc = str(step.get("location", ""))
                    if ":" in loc:
                        fpart, lpart = loc.rsplit(":", 1)
                        try:
                            lineno = max(1, int(lpart))
                        except ValueError:
                            lineno = 1
                    else:
                        fpart, lineno = loc, 1
                    kind = step.get("kind") or ("SOURCE" if idx == 0 else "SINK" if idx == total_steps - 1 else "PROPAGATION")
                    node_sym = str(step.get("node") or step.get("symbol_name") or "")
                else:
                    fpart = getattr(step, "file_path", "") or ""
                    lineno = max(1, int(getattr(step, "line_no", 1) or 1))
                    kind = getattr(step, "node_type", "") or ("SOURCE" if idx == 0 else "SINK" if idx == total_steps - 1 else "PROPAGATION")
                    node_sym = str(getattr(step, "symbol_name", "") or "")

                if root and fpart and fpart != "?":
                    try:
                        fpart = os.path.relpath(fpart, root)
                    except ValueError:
                        pass
                uri = fpart.replace(os.sep, "/") if fpart and fpart != "?" else file_path.replace(os.sep, "/")
                msg_text = f"{kind}: {node_sym}" if node_sym else str(kind)
                thread_flow_locations.append({
                    "location": {
                        "message": {"text": msg_text},
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                    "region": {"startLine": lineno, "startColumn": 1,
                               "endLine": lineno, "endColumn": 1}
                        }
                    }
                })
        else:
            for node, default_kind in ((finding.source_node, "SOURCE"), (finding.sink_node, "SINK")):
                if node is not None:
                    fpart = getattr(node, "file_path", "") or ""
                    lineno = max(1, int(getattr(node, "line_no", 1) or 1))
                    node_sym = str(getattr(node, "symbol_name", "") or "")
                    if root and fpart and fpart != "?":
                        try:
                            fpart = os.path.relpath(fpart, root)
                        except ValueError:
                            pass
                    uri = fpart.replace(os.sep, "/") if fpart and fpart != "?" else file_path.replace(os.sep, "/")
                    msg_text = f"{default_kind}: {node_sym}" if node_sym else str(default_kind)
                    thread_flow_locations.append({
                        "location": {
                            "message": {"text": msg_text},
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {
                                    "startLine": lineno,
                                    "startColumn": max(1, int(getattr(node, "col_no", 0) or 0) + 1),
                                    "endLine": max(lineno, int(getattr(node, "end_line_no", lineno) or lineno)),
                                    "endColumn": max(1, int(getattr(node, "end_col_no", 0) or 0) + 1),
                                }
                            }
                        }
                    })

        score = triage_score(finding)
        results.append({
            "ruleId": rule_id,
            "level": SEVERITY_LEVEL.get(finding.severity.upper(), "warning"),
            "message": {"text": f"{finding.cwe}: {finding.source_node.symbol_name} reaches {finding.sink_node.symbol_name}"},
            "properties": {
                "category": getattr(finding, "category", "dataflow_vulnerability"),
                "triage_priority": score,
                "triage_score": score,
                "priority": score,
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": file_path.replace(os.sep, "/")},
                    "region": {
                        "startLine": max(1, getattr(finding.sink_node, "line_no", 1) or 1),
                        "startColumn": max(1, int(getattr(finding.sink_node, "col_no", 0) or 0) + 1),
                        "endLine": max(1, int(getattr(finding.sink_node, "end_line_no", 1) or 1)),
                        "endColumn": max(1, int(getattr(finding.sink_node, "end_col_no", 0) or 0) + 1),
                    }
                }
            }],
            "partialFingerprints": {"securityAuditor/v1": fp},
            "codeFlows": [{"threadFlows": [{"locations": thread_flow_locations}]}]
        })

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Security Auditor",
                    "semanticVersion": "0.3.0",
                    "informationUri": "https://cwe.mitre.org/",
                    "rules": list(rules.values())
                }
            },
            "results": results,
            "invocations": [{"executionSuccessful": True}]
        }]
    }
