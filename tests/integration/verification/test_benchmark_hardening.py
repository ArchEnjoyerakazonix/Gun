"""Unit tests for Milestone 2: Benchmark Hardening, Trace Accounting, RSS Isolation & Threat-Model Triage."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List

# Ensure repository root is on sys.path
HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]

from benchmarks.runners.real_world import (
    SourceKind,
    ThreatModel,
    Target,
    TRUE_POSITIVE,
    FALSE_POSITIVE,
    NEEDS_REVIEW,
    _parse_location,
    build_trace,
    render_trace,
    format_trace_for_display,
    is_cross_module,
    classify_source,
    triage,
    baseline_comparison,
    run_worker,
)
from security_auditor.analysis.reporting import to_sarif, stable_fingerprint
from security_auditor.taint.ir import TaintFinding, TaintNode, TaintNodeType


class DummyNode:
    def __init__(self, file_path: str, line_no: int, symbol_name: str, code_snippet: str = ""):
        self.file_path = file_path
        self.line_no = line_no
        self.symbol_name = symbol_name
        self.code_snippet = code_snippet


class DummyFinding:
    def __init__(
        self,
        cwe: str = "CWE-78",
        severity: str = "HIGH",
        source_node: Any = None,
        sink_node: Any = None,
        taint_path: List[Any] = None,
        sanitizers: List[str] = None,
    ):
        self.finding_id = "TEST-001"
        self.cwe = cwe
        self.severity = severity
        self.source_node = source_node
        self.sink_node = sink_node
        self.taint_path = taint_path or []
        self.sanitizers = sanitizers or []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "cwe": self.cwe,
            "severity": self.severity,
            "source": {
                "file_path": getattr(self.source_node, "file_path", ""),
                "line_no": getattr(self.source_node, "line_no", 0),
                "symbol_name": getattr(self.source_node, "symbol_name", ""),
            },
            "sink": {
                "file_path": getattr(self.sink_node, "file_path", ""),
                "line_no": getattr(self.sink_node, "line_no", 0),
                "symbol_name": getattr(self.sink_node, "symbol_name", ""),
            },
            "taint_path": self.taint_path,
            "sanitizers": self.sanitizers,
        }


class TestStructuredTraceAndCrossModule(unittest.TestCase):
    """Requirement R1: Structured trace steps and accurate cross-module calculation."""

    def test_parse_location(self):
        self.assertEqual(_parse_location("app/routes.py:42"), (os.path.normpath("app/routes.py"), 42))
        self.assertEqual(_parse_location("/var/app/db.py:100"), (os.path.normpath("/var/app/db.py"), 100))
        self.assertEqual(_parse_location("app/utils.py"), (os.path.normpath("app/utils.py"), 0))
        self.assertEqual(_parse_location("?"), ("", 0))
        self.assertEqual(_parse_location(""), ("", 0))

    def test_build_trace_from_dict_path(self):
        finding = DummyFinding(
            source_node=DummyNode("app/routes.py", 10, "request.args"),
            sink_node=DummyNode("app/db.py", 25, "conn.execute"),
            taint_path=[
                {"location": "app/routes.py:10", "node": "request.args", "kind": "SOURCE"},
                {"location": "app/routes.py:15", "node": "call", "kind": "PROPAGATION"},
                {"location": "app/db.py:25", "node": "conn.execute", "kind": "SINK"},
            ],
        )
        trace = build_trace(finding)
        self.assertEqual(len(trace), 3)
        self.assertEqual(trace[0], {"kind": "SOURCE", "file": os.path.normpath("app/routes.py"), "line": 10, "symbol": "request.args"})
        self.assertEqual(trace[1], {"kind": "PROPAGATION", "file": os.path.normpath("app/routes.py"), "line": 15, "symbol": "call"})
        self.assertEqual(trace[2], {"kind": "SINK", "file": os.path.normpath("app/db.py"), "line": 25, "symbol": "conn.execute"})

    def test_build_trace_fallback_to_nodes(self):
        finding = DummyFinding(
            source_node=DummyNode("app/routes.py", 12, "request.GET"),
            sink_node=DummyNode("app/routes.py", 30, "subprocess.run"),
            taint_path=[],
        )
        trace = build_trace(finding)
        self.assertEqual(len(trace), 2)
        self.assertEqual(trace[0]["kind"], "SOURCE")
        self.assertEqual(trace[0]["file"], os.path.normpath("app/routes.py"))
        self.assertEqual(trace[0]["line"], 12)
        self.assertEqual(trace[0]["symbol"], "request.GET")
        self.assertEqual(trace[1]["kind"], "SINK")
        self.assertEqual(trace[1]["file"], os.path.normpath("app/routes.py"))
        self.assertEqual(trace[1]["line"], 30)
        self.assertEqual(trace[1]["symbol"], "subprocess.run")

    def test_is_cross_module_single_file_is_false(self):
        trace = [
            {"kind": "SOURCE", "file": "app/views.py", "line": 5, "symbol": "request.args"},
            {"kind": "PROPAGATION", "file": "app/views.py", "line": 8, "symbol": "helper"},
            {"kind": "SINK", "file": "app/views.py", "line": 12, "symbol": "os.system"},
        ]
        self.assertFalse(is_cross_module(trace))

    def test_is_cross_module_multi_file_is_true(self):
        trace = [
            {"kind": "SOURCE", "file": "app/views.py", "line": 5, "symbol": "request.args"},
            {"kind": "PROPAGATION", "file": "./app/views.py", "line": 8, "symbol": "helper"},
            {"kind": "SINK", "file": "app/service.py", "line": 12, "symbol": "os.system"},
        ]
        self.assertTrue(is_cross_module(trace))

    def test_is_cross_module_normalized_path_equivalence(self):
        trace = [
            {"kind": "SOURCE", "file": "app/views.py", "line": 5, "symbol": "request.args"},
            {"kind": "PROPAGATION", "file": "./app/views.py", "line": 8, "symbol": "helper"},
            {"kind": "SINK", "file": "app/../app/views.py", "line": 12, "symbol": "os.system"},
        ]
        self.assertFalse(is_cross_module(trace))

    def test_baseline_comparison_ignores_snippet_colons(self):
        # Even if a symbol contains colons or snippet syntax
        records = [
            {
                "hops": 2,
                "trace": [
                    {"kind": "SOURCE", "file": "app/views.py", "line": 5, "symbol": "def view(x: int) -> str:"},
                    {"kind": "SINK", "file": "app/views.py", "line": 10, "symbol": "subprocess.run(cmd: str)"},
                ],
            }
        ]
        target = Target("test", "Test", "", "", ("app",), ("B101",), "blind spot")
        cmp = baseline_comparison(records, target)
        self.assertEqual(cmp["cross_module_findings"], 0)
        self.assertEqual(cmp["beyond_pattern_matching"], 0)

    def test_format_trace_for_display(self):
        trace = [
            {"kind": "SOURCE", "file": "app/routes.py", "line": 10, "symbol": "request.args"},
            {"kind": "SINK", "file": "app/service.py", "line": 20, "symbol": "os.system"},
        ]
        lines = format_trace_for_display(
            trace,
            source_snippet="def endpoint(): x = request.args['q']",
            sink_snippet="os.system('rm -rf ' + path)",
        )
        self.assertEqual(len(lines), 4)
        self.assertTrue(lines[0].startswith("SOURCE"))
        self.assertTrue(lines[1].startswith("SINK"))
        self.assertTrue(lines[2].startswith("code@src"))
        self.assertTrue(lines[3].startswith("code@sink"))


class TestSourceClassification(unittest.TestCase):
    """Requirement R3: Precise source classification avoiding substring contamination."""

    def test_environment_sources(self):
        self.assertEqual(classify_source("os.environ.get('KEY')"), SourceKind.ENVIRONMENT)
        self.assertEqual(classify_source("os.environ['SECRET']"), SourceKind.ENVIRONMENT)
        self.assertEqual(classify_source("os.getenv('DATABASE_URL')"), SourceKind.ENVIRONMENT)
        self.assertEqual(classify_source("os.environb.get('B')"), SourceKind.ENVIRONMENT)
        self.assertEqual(classify_source("getenv"), SourceKind.ENVIRONMENT)
        # Even if environment lookup is .get(), it must NOT match HTTP_REQUEST
        self.assertEqual(classify_source("os.environ.get('GET')"), SourceKind.ENVIRONMENT)

    def test_http_request_sources(self):
        self.assertEqual(classify_source("request.args.get('id')"), SourceKind.HTTP_REQUEST)
        self.assertEqual(classify_source("request.GET['body']"), SourceKind.HTTP_REQUEST)
        self.assertEqual(classify_source("request.query['url']"), SourceKind.HTTP_REQUEST)
        self.assertEqual(classify_source("aiohttp.request.query"), SourceKind.HTTP_REQUEST)
        self.assertEqual(classify_source("framework.endpoint_param:name"), SourceKind.HTTP_REQUEST)
        self.assertEqual(classify_source("request.form"), SourceKind.HTTP_REQUEST)
        self.assertEqual(classify_source("request.json"), SourceKind.HTTP_REQUEST)
        self.assertEqual(classify_source("request.headers"), SourceKind.HTTP_REQUEST)
        self.assertEqual(classify_source("request.cookies"), SourceKind.HTTP_REQUEST)

    def test_cli_input_sources(self):
        self.assertEqual(classify_source("sys.argv[1]"), SourceKind.CLI_INPUT)
        self.assertEqual(classify_source("input()"), SourceKind.CLI_INPUT)
        self.assertEqual(classify_source("sys.stdin.read()"), SourceKind.CLI_INPUT)

    def test_queue_and_storage_sources(self):
        self.assertEqual(classify_source("convert.delay(request.args['path'])"), SourceKind.QUEUE_PAYLOAD)
        self.assertEqual(classify_source("queue.celery.task"), SourceKind.QUEUE_PAYLOAD)
        self.assertEqual(classify_source("apply_async"), SourceKind.QUEUE_PAYLOAD)

    def test_file_sources(self):
        self.assertEqual(classify_source("open('/etc/passwd')"), SourceKind.FILE)
        self.assertEqual(classify_source("pathlib.Path.read_text()"), SourceKind.FILE)

    def test_unknown_sources(self):
        self.assertEqual(classify_source("some_custom_untracked_source"), SourceKind.UNKNOWN)


class TestThreatModelTriage(unittest.TestCase):
    """Requirement R3: Threat-model-aware automated triage."""

    def test_environ_under_remote_web_is_false_positive(self):
        finding = DummyFinding(
            cwe="CWE-78",
            source_node=DummyNode("config/loader.py", 10, "os.environ.get('PORT')"),
            sink_node=DummyNode("app/server.py", 50, "subprocess.run"),
            taint_path=[
                {"location": "config/loader.py:10", "node": "os.environ.get('PORT')", "kind": "SOURCE"},
                {"location": "app/server.py:50", "node": "subprocess.run", "kind": "SINK"},
            ],
        )
        trace = build_trace(finding)
        verdict, rationale = triage(finding, trace, threat_model=ThreatModel.REMOTE_WEB)
        self.assertEqual(verdict, FALSE_POSITIVE)
        self.assertIn("trusted configuration", rationale)

    def test_environ_under_local_hostile_is_true_positive(self):
        finding = DummyFinding(
            cwe="CWE-78",
            source_node=DummyNode("config/loader.py", 10, "os.environ.get('PORT')"),
            sink_node=DummyNode("app/server.py", 50, "subprocess.run"),
            taint_path=[
                {"location": "config/loader.py:10", "node": "os.environ.get('PORT')", "kind": "SOURCE"},
                {"location": "app/server.py:50", "node": "subprocess.run", "kind": "SINK"},
            ],
        )
        trace = build_trace(finding)
        verdict, rationale = triage(finding, trace, threat_model=ThreatModel.LOCAL_HOSTILE)
        self.assertEqual(verdict, TRUE_POSITIVE)
        self.assertIn("Attacker-controlled input", rationale)
        self.assertIn("ENVIRONMENT", rationale)

    def test_http_request_under_remote_web_is_true_positive(self):
        finding = DummyFinding(
            cwe="CWE-89",
            source_node=DummyNode("app/views.py", 10, "request.args"),
            sink_node=DummyNode("app/db.py", 30, "conn.execute"),
            taint_path=[
                {"location": "app/views.py:10", "node": "request.args", "kind": "SOURCE"},
                {"location": "app/db.py:30", "node": "conn.execute", "kind": "SINK"},
            ],
        )
        trace = build_trace(finding)
        verdict, rationale = triage(finding, trace, threat_model=ThreatModel.REMOTE_WEB)
        self.assertEqual(verdict, TRUE_POSITIVE)
        self.assertIn("HTTP_REQUEST", rationale)

    def test_non_production_sink_is_suppressed(self):
        finding = DummyFinding(
            cwe="CWE-78",
            source_node=DummyNode("app/views.py", 10, "request.args"),
            sink_node=DummyNode("tests/test_views.py", 20, "os.system"),
            taint_path=[
                {"location": "app/views.py:10", "node": "request.args", "kind": "SOURCE"},
                {"location": "tests/test_views.py:20", "node": "os.system", "kind": "SINK"},
            ],
        )
        trace = build_trace(finding)
        verdict, rationale = triage(finding, trace, threat_model=ThreatModel.REMOTE_WEB)
        self.assertEqual(verdict, FALSE_POSITIVE)
        self.assertIn("non-production", rationale)

    def test_sanitizer_on_path_is_suppressed(self):
        finding = DummyFinding(
            cwe="CWE-89",
            source_node=DummyNode("app/views.py", 10, "request.args"),
            sink_node=DummyNode("app/db.py", 30, "conn.execute"),
            sanitizers=["shlex.quote"],
        )
        trace = build_trace(finding)
        verdict, rationale = triage(finding, trace, threat_model=ThreatModel.REMOTE_WEB)
        self.assertEqual(verdict, FALSE_POSITIVE)
        self.assertIn("recognised sanitizer", rationale)


class TestWorkerRSSIsolation(unittest.TestCase):
    """Requirement R2: Isolated worker process peak RSS accounting."""

    def test_run_worker_reports_self_peak_rss(self):
        result = run_worker("fastapi", roots=[], assume_params=False)
        self.assertIn("self_peak_rss_mb", result)
        self.assertIn("peak_rss_mb", result)
        self.assertGreater(result["self_peak_rss_mb"], 0.0)
        self.assertEqual(result["peak_rss_mb"], result["self_peak_rss_mb"])


class TestSARIFCompleteness(unittest.TestCase):
    """Requirement 4: SARIF 2.1.0 codeFlows and threadFlows integrity."""

    def test_to_sarif_with_taint_path(self):
        finding = DummyFinding(
            cwe="CWE-78",
            severity="HIGH",
            source_node=DummyNode("app/routes.py", 10, "os.environ.get('FOO')"),
            sink_node=DummyNode("app/service.py", 25, "subprocess.run"),
            taint_path=[
                {"location": "app/routes.py:10", "node": "os.environ.get('FOO')", "kind": "SOURCE"},
                {"location": "app/service.py:25", "node": "subprocess.run", "kind": "SINK"},
            ],
        )
        sarif = to_sarif([finding], root="/workspace/project")
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        res = results[0]
        self.assertIn("codeFlows", res)
        self.assertEqual(len(res["codeFlows"]), 1)
        thread_flows = res["codeFlows"][0]["threadFlows"]
        self.assertEqual(len(thread_flows), 1)
        locations = thread_flows[0]["locations"]
        self.assertEqual(len(locations), 2)
        self.assertEqual(locations[0]["location"]["message"]["text"], "SOURCE: os.environ.get('FOO')")
        self.assertEqual(locations[1]["location"]["message"]["text"], "SINK: subprocess.run")

    def test_to_sarif_empty_taint_path_fallback(self):
        finding = DummyFinding(
            cwe="CWE-89",
            severity="CRITICAL",
            source_node=DummyNode("app/views.py", 15, "request.GET"),
            sink_node=DummyNode("app/db.py", 40, "cur.execute"),
            taint_path=[],
        )
        sarif = to_sarif([finding])
        results = sarif["runs"][0]["results"]
        thread_flows = results[0]["codeFlows"][0]["threadFlows"]
        locations = thread_flows[0]["locations"]
        self.assertEqual(len(locations), 2)
        self.assertIn("SOURCE", locations[0]["location"]["message"]["text"])
        self.assertIn("SINK", locations[1]["location"]["message"]["text"])


if __name__ == "__main__":
    unittest.main()
