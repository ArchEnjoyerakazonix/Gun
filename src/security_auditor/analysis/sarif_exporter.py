"""
OASIS SARIF 2.1.0 Exporter for GUN v2.0.
Standardizes static analysis results, taint DAG traces, and LLM triage annotations.
"""

from __future__ import annotations

import os
import json
from dataclasses import asdict
from typing import Any, Dict, List, Optional, Mapping, Sequence

from security_auditor.analysis.llm_triager import TriageDecision, TriageStatus
from security_auditor.analysis.secrets import redact_secrets_in_text


CWE_TAXONOMY: Dict[str, Dict[str, str]] = {
    "CWE-502": {
        "id": "502",
        "name": "Deserialization of Untrusted Data",
        "desc": "The application deserializes untrusted data without sufficiently verifying that the resulting data will be valid.",
        "level": "error",
    },
    "CWE-78": {
        "id": "78",
        "name": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
        "desc": "The application constructs all or part of an OS command using externally-influenced input from an upstream component.",
        "level": "error",
    },
    "CWE-89": {
        "id": "89",
        "name": "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
        "desc": "The application constructs all or part of an SQL command using externally-influenced input from an upstream component.",
        "level": "error",
    },
    "CWE-22": {
        "id": "22",
        "name": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
        "desc": "The application uses external input to construct a pathname that should be within a restricted directory.",
        "level": "error",
    },
    "CWE-94": {
        "id": "94",
        "name": "Improper Control of Generation of Code ('Code Injection')",
        "desc": "The application constructs all or part of a code segment using externally-influenced input from an upstream component.",
        "level": "error",
    },
    "CWE-120": {
        "id": "120",
        "name": "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
        "desc": "The program copies an input buffer to an output buffer without verifying that the size of the input buffer is less than the size of the output buffer.",
        "level": "error",
    },
    "CWE-134": {
        "id": "134",
        "name": "Use of Externally-Controlled Format String",
        "desc": "The application uses a function that accepts a format string as an argument, but the format string originates from an external source.",
        "level": "error",
    },
    "CWE-114": {
        "id": "114",
        "name": "Process Control",
        "desc": "Executing code by loading a dynamic library whose path is controlled by untrusted users.",
        "level": "warning",
    },
    "CWE-798": {
        "id": "798",
        "name": "Use of Hard-coded Credentials",
        "desc": "The software contains hard-coded credentials, such as passwords or cryptographic keys, in literal values.",
        "level": "error",
    },
    "CWE-295": {
        "id": "295",
        "name": "Improper Certificate Validation",
        "desc": "The software does not validate, or incorrectly validates, an SSL/TLS certificate.",
        "level": "error",
    },
    "CWE-347": {
        "id": "347",
        "name": "Improper Verification of Cryptographic Signature",
        "desc": "The software does not verify, or improperly verifies, the cryptographic signature for data.",
        "level": "error",
    },
    "CWE-377": {
        "id": "377",
        "name": "Insecure Temporary File",
        "desc": "Creating and using insecure temporary files can leave application and system data vulnerable to attacks.",
        "level": "warning",
    },
    "CWE-489": {
        "id": "489",
        "name": "Active Debug Code",
        "desc": "The application is deployed with active debugging code or options enabled.",
        "level": "warning",
    },
    "CWE-90": {
        "id": "90",
        "name": "Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')",
        "desc": "The application constructs all or part of an LDAP query using externally-influenced input.",
        "level": "error",
    },
    "CWE-643": {
        "id": "643",
        "name": "Improper Neutralization of Data within XPath Expressions ('XPath Injection')",
        "desc": "The application constructs XPath queries using externally-influenced input.",
        "level": "error",
    },
    "CWE-328": {
        "id": "328",
        "name": "Use of Weak Hash",
        "desc": "The product uses an algorithm that produces a digest with insufficient cryptographic strength.",
        "level": "warning",
    },
    "CWE-330": {
        "id": "330",
        "name": "Use of Insufficiently Random Values",
        "desc": "The product uses insufficiently random numbers or values in a security context that depends on unpredictable numbers.",
        "level": "warning",
    },
    "CWE-352": {
        "id": "352",
        "name": "Cross-Site Request Forgery (CSRF)",
        "desc": "The web application does not sufficiently verify that a request was intentionally provided by the user.",
        "level": "warning",
    },
    "CWE-1333": {
        "id": "1333",
        "name": "Inefficient Regular Expression Complexity",
        "desc": "The product uses a regular expression with an inefficient, worst-case computational complexity.",
        "level": "error",
    },
}


class SARIFExporter:
    """
    Exports GUN findings and Taint DAG slices to OASIS SARIF 2.1.0 format.
    """

    def __init__(self, tool_version: str = "2.0.0"):
        self.tool_version = tool_version

    def export(
        self,
        findings: Sequence[Any],
        triage_decisions: Optional[Mapping[str, TriageDecision]] = None,
        repo_root: Optional[str] = None,
        analysis_status: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        triage_map = triage_decisions or {}
        rules_map: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for finding in findings:
            cwe = getattr(finding, "cwe", "CWE-502")
            rule_id = f"GUN-{cwe}"

            if rule_id not in rules_map:
                cwe_info = CWE_TAXONOMY.get(cwe, {
                    "id": cwe.replace("CWE-", ""),
                    "name": f"Security Vulnerability {cwe}",
                    "desc": f"Potential security vulnerability classified under {cwe}.",
                    "level": "error",
                })
                rules_map[rule_id] = {
                    "id": rule_id,
                    "name": cwe_info["name"].replace(" ", ""),
                    "shortDescription": {"text": cwe_info["name"]},
                    "fullDescription": {"text": cwe_info["desc"]},
                    "defaultConfiguration": {"level": cwe_info["level"]},
                    "help": {
                        "text": f"GUN detected an unvalidated taint flow to an unsafe sink classified under {cwe}."
                    },
                    "properties": {
                        "tags": ["security", "taint-analysis", cwe.lower(), "gun-v2"],
                    },
                }

            rule_index = list(rules_map.keys()).index(rule_id)
            finding_id = getattr(finding, "finding_id", getattr(finding, "id", str(id(finding))))

            # Extract location from real TaintFinding sink_node or flat object
            sink_node = getattr(finding, "sink_node", None)
            source_node = getattr(finding, "source_node", None)

            if sink_node is not None:
                sink_file = getattr(sink_node, "file_path", "unknown")
                sink_line = int(getattr(sink_node, "line_no", 1))
                sink_code = getattr(sink_node, "code_snippet", "")
                callee_name = getattr(sink_node, "symbol_name", "unsafe_sink")
            else:
                sink_file = getattr(finding, "file_path", "unknown")
                sink_line = int(getattr(finding, "line_no", 1))
                sink_code = getattr(finding, "code_snippet", "")
                callee_name = getattr(finding, "symbol_name", getattr(finding, "callee", "unsafe_sink"))

            # Normalize file paths relative to repo root if possible
            if repo_root and sink_file.startswith(repo_root):
                sink_file = os.path.relpath(sink_file, repo_root)

            # Build codeFlow thread flow locations from taint path steps
            thread_flow_locs: List[Dict[str, Any]] = []
            taint_path = getattr(finding, "taint_path", getattr(finding, "path_steps", []))

            # If taint_path is empty but source and sink exist, synthesize the flow
            raw_steps = []
            if taint_path:
                raw_steps = list(taint_path)
            elif source_node is not None and sink_node is not None:
                raw_steps = [source_node, sink_node]

            for idx, step in enumerate(raw_steps):
                if isinstance(step, dict):
                    step_file = step.get("file", step.get("file_path", sink_file))
                    step_line = int(step.get("line", step.get("line_no", sink_line)))
                    step_code = step.get("code", step.get("code_snippet", ""))
                    step_msg = step.get("message", step.get("symbol_name", f"Step {idx + 1}: Taint propagation"))
                else:
                    step_file = getattr(step, "file_path", sink_file)
                    step_line = int(getattr(step, "line_no", sink_line))
                    step_code = getattr(step, "code_snippet", "")
                    step_sym = getattr(step, "symbol_name", f"Step {idx + 1}")
                    step_msg = f"Step {idx + 1}: {step_sym}"

                if repo_root and step_file.startswith(repo_root):
                    step_file = os.path.relpath(step_file, repo_root)
                step_code = redact_secrets_in_text(str(step_code)) if step_code else ""

                thread_flow_locs.append({
                    "location": {
                        "physicalLocation": {
                            "artifactLocation": {"uri": step_file, "uriBaseId": "%SRCROOT%"},
                            "region": {
                                "startLine": max(1, step_line),
                                "snippet": {"text": step_code} if step_code else None,
                            },
                        },
                        "message": {"text": str(step_msg)},
                    },
                    "nestingLevel": 0,
                    "importance": "essential",
                })

            # Base Result Object
            result_obj: Dict[str, Any] = {
                "ruleId": rule_id,
                "ruleIndex": rule_index,
                "level": rules_map[rule_id]["defaultConfiguration"]["level"],
                "message": {
                    "text": (f"Taint reachability detected: {callee_name} ({cwe})"
                             if getattr(finding, "tier", "strict") == "strict" else
                             f"{getattr(finding, 'tier', 'audit')} candidate: {callee_name} ({cwe}); "
                             "attacker-controlled execution is not established"),
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": sink_file, "uriBaseId": "%SRCROOT%"},
                        "region": {
                            "startLine": max(1, sink_line),
                            "snippet": {"text": redact_secrets_in_text(str(sink_code))} if sink_code else None,
                        },
                    }
                }],
                "properties": {
                    "findingId": finding_id,
                    "cwe": cwe,
                    "tier": getattr(finding, "tier", "strict"),
                    "evidence": getattr(finding, "evidence", []),
                },
            }

            if thread_flow_locs:
                result_obj["codeFlows"] = [{
                    "threadFlows": [{
                        "locations": thread_flow_locs
                    }]
                }]

            # Attach LLM triage annotations with strict evidence gating
            if finding_id in triage_map:
                decision = triage_map[finding_id]
                triage_prop = {
                    "status": decision.status.value,
                    "confidence": decision.confidence,
                    "rationaleCodes": list(decision.rationale_codes),
                    "evidenceRefs": list(decision.evidence_refs),
                    "modelId": decision.model_id,
                    "promptHash": decision.prompt_hash,
                }

                # Evidence-Gated Demotion Check
                is_valid_evidence = (
                    decision.status == TriageStatus.FALSE_POSITIVE_ENVIRONMENT
                    and decision.confidence >= 0.8
                    and len(decision.evidence_refs) > 0
                    and any(any(ref in loc["location"]["physicalLocation"]["artifactLocation"]["uri"] or
                                f":{loc['location']['physicalLocation']['region']['startLine']}" in ref
                                for loc in thread_flow_locs)
                            for ref in decision.evidence_refs)
                )

                if is_valid_evidence:
                    result_obj["level"] = "note"
                    result_obj["message"]["text"] += " [TRIAGED: False Positive - Environment Bound]"
                    triage_prop["severityDemoted"] = True
                elif decision.status == TriageStatus.FALSE_POSITIVE_ENVIRONMENT:
                    # Fail-Closed: Evidence could not be deterministically confirmed against slice
                    triage_prop["severityDemoted"] = False
                    triage_prop["reviewRequired"] = True
                    result_obj["message"]["text"] += " [TRIAGE_UNVERIFIED_FP: Manual Review Required]"

                result_obj["properties"]["gunTriage"] = triage_prop

            results.append(result_obj)

        taxa_list = [
            {
                "id": info["id"],
                "name": info["name"],
                "shortDescription": {"text": info["desc"]},
            }
            for info in CWE_TAXONOMY.values()
        ]

        sarif_doc: Dict[str, Any] = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "GUN",
                        "semanticVersion": self.tool_version,
                        "informationUri": "https://github.com/gun-sec/gun",
                        "rules": list(rules_map.values()),
                    }
                },
                "taxonomies": [{
                    "name": "CWE",
                    "version": "4.13",
                    "informationUri": "https://cwe.mitre.org",
                    "taxa": taxa_list,
                }],
                "results": results,
            }],
        }

        if analysis_status is not None:
            notes = [{"descriptor": {"id": str(reason.get("code", "INCOMPLETE"))},
                      "level": "warning",
                      "message": {"text": str(reason.get("message", reason.get("code", "Incomplete analysis")))}}
                     for reason in analysis_status.get("incomplete_reasons", [])]
            sarif_doc["runs"][0]["invocations"] = [{
                "executionSuccessful": bool(analysis_status.get("analysis_complete", False)),
                "toolExecutionNotifications": notes,
                "properties": dict(analysis_status),
            }]
        return sarif_doc

    def export_to_json(
        self,
        findings: Sequence[Any],
        triage_decisions: Optional[Mapping[str, TriageDecision]] = None,
        repo_root: Optional[str] = None,
        indent: int = 2,
        analysis_status: Optional[Mapping[str, Any]] = None,
    ) -> str:
        doc = self.export(findings, triage_decisions, repo_root, analysis_status)
        return json.dumps(doc, indent=indent)
