"""Adversarial stress test suite for Milestone 2: Threat-Model Triage & SARIF 2.1.0 Completeness.

Executed by Challenger 2 (Empirical Challenger).
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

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
    invoke_worker,
    merge_sarif,
    SCHEMA,
)
from security_auditor.analysis.reporting import to_sarif, stable_fingerprint, SEVERITY_LEVEL
from security_auditor.taint.ir import TaintFinding, TaintNode, TaintNodeType


class MockNode:
    def __init__(self, file_path: str = "app/main.py", line_no: int = 10,
                 symbol_name: str = "src", code_snippet: str = "",
                 node_type: str = "SOURCE"):
        self.file_path = file_path
        self.line_no = line_no
        self.symbol_name = symbol_name
        self.code_snippet = code_snippet
        self.node_type = node_type


class MockFinding:
    def __init__(
        self,
        cwe: str = "CWE-78",
        severity: str = "HIGH",
        source_node: Any = None,
        sink_node: Any = None,
        taint_path: Optional[List[Any]] = None,
        sanitizers: Optional[List[str]] = None,
        finding_id: str = "FIND-001",
    ):
        self.finding_id = finding_id
        self.cwe = cwe
        self.severity = severity
        self.source_node = source_node or MockNode("app/main.py", 10, "request.args")
        self.sink_node = sink_node or MockNode("app/service.py", 50, "os.system")
        self.taint_path = taint_path if taint_path is not None else []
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


class TestAdversarialSourceClassification(unittest.TestCase):
    """Adversarial stress-testing of classify_source against tricky inputs and edge cases."""

    def test_os_environ_never_classified_as_http_request(self):
        """Stress test all forms of os.environ and os.getenv to ensure none ever become HTTP_REQUEST."""
        tricky_environ_cases = [
            "os.environ.get('HTTP_GET')",
            "os.environ.get('GET')",
            "os.environ.get('POST')",
            "os.environ.get('REQUEST_METHOD')",
            "os.environ.get('QUERY_STRING')",
            "os.environ.get('HTTP_COOKIE')",
            "os.environ.get('HTTP_USER_AGENT')",
            "os.environ.get('SERVER_NAME')",
            "os.environ.get('REQUEST_URI')",
            "os.environ['GET']",
            "os.environ['REQUEST_METHOD']",
            "os.getenv('HTTP_GET')",
            "os.getenv('GET')",
            "os.getenv('REQUEST_METHOD')",
            "os.getenv('QUERY_STRING')",
            "os.environb.get(b'GET')",
            "os.environb[b'GET']",
            "environ.get('GET')",
            "environ['GET']",
            "getenv",
            "os.environ",
            "os.environb",
            "os.getenv",
        ]
        for expr in tricky_environ_cases:
            with self.subTest(expr=expr):
                kind = classify_source(expr)
                self.assertEqual(
                    kind,
                    SourceKind.ENVIRONMENT,
                    f"Expression {expr!r} was misclassified as {kind} instead of ENVIRONMENT"
                )
                self.assertNotEqual(
                    kind,
                    SourceKind.HTTP_REQUEST,
                    f"Expression {expr!r} MUST NEVER be classified as HTTP_REQUEST"
                )

    def test_bare_imported_getenv_behavior(self):
        """Document behavior on bare getenv(...) without module qualification."""
        # Symbol alone without parens is recognized:
        self.assertEqual(classify_source("getenv"), SourceKind.ENVIRONMENT)
        # When passed with snippet:
        self.assertEqual(classify_source("x", snippet="x = os.getenv('VAL')"), SourceKind.ENVIRONMENT)

    def test_environ_snippet_fallback(self):
        """Verify snippet-level detection of environment access when source_symbol is generic."""
        snippet_cases = [
            ("port", "port = os.environ.get('PORT', 8080)"),
            ("secret", "secret = os.getenv('API_KEY')"),
            ("cfg", "cfg = os.environ['CONFIG_PATH']"),
        ]
        for sym, snip in snippet_cases:
            with self.subTest(sym=sym, snip=snip):
                kind = classify_source(sym, snippet=snip)
                self.assertEqual(kind, SourceKind.ENVIRONMENT)

    def test_http_request_varieties(self):
        """Test wide variety of HTTP request access patterns across major web frameworks."""
        http_cases = [
            # Flask
            "request.args.get('q')",
            "request.args['q']",
            "request.form.get('username')",
            "request.form['password']",
            "request.json.get('data')",
            "request.json['data']",
            "request.values.get('param')",
            "request.headers.get('Authorization')",
            "request.cookies.get('session_id')",
            "request.data",
            "request.raw",
            "flask.request.args",
            # Django
            "request.GET.get('id')",
            "request.GET['id']",
            "request.POST.get('payload')",
            "request.POST['payload']",
            "request.body",
            "django.request.GET",
            "django.http.request.HttpRequest.GET",
            # FastAPI / Starlette
            "fastapi.request.Request",
            "starlette.request.Request",
            "query_params.get('filter')",
            "request.query_params",
            # aiohttp
            "request.query.get('url')",
            "request.query['url']",
            "request.match_info['user_id']",
            "aiohttp.request.query",
            # Generic endpoint params
            "framework.endpoint_param:user_input",
            "endpoint_param:name",
            "param:target",
            "req.args.get('x')",
            "req['param']",
            "request['param']",
        ]
        for expr in http_cases:
            with self.subTest(expr=expr):
                kind = classify_source(expr)
                self.assertEqual(
                    kind,
                    SourceKind.HTTP_REQUEST,
                    f"Expression {expr!r} should be HTTP_REQUEST but got {kind}"
                )

    def test_cli_input_varieties(self):
        """Test CLI and standard input source detection."""
        cli_cases = [
            "sys.argv[1]",
            "sys.argv",
            "argv[1]",
            "input()",
            "input('prompt')",
            "builtins.input()",
            "raw_input('prompt')",
            "sys.stdin.read()",
            "sys.stdin.readline()",
            "sys.stdin.readlines()",
        ]
        for expr in cli_cases:
            with self.subTest(expr=expr):
                kind = classify_source(expr)
                self.assertEqual(kind, SourceKind.CLI_INPUT)

    def test_queue_and_celery_varieties(self):
        """Test async task queue and persistent ORM source detection."""
        queue_cases = [
            "convert.delay(request.args['path'])",
            "worker.tasks.convert.delay",
            "task.apply_async(args=[payload])",
            "queue.celery.task",
            "storage.orm.first()",
            "celery.app.task",
            "delay",
            "apply_async",
        ]
        for expr in queue_cases:
            with self.subTest(expr=expr):
                kind = classify_source(expr)
                self.assertEqual(kind, SourceKind.QUEUE_PAYLOAD)

    def test_file_input_varieties(self):
        """Test file reading source detection."""
        file_cases = [
            "open('config.txt')",
            "open('/etc/shadow').read()",
            "io.open('data.csv')",
            "pathlib.Path('file.json').read_text()",
            "Path('file.bin').read_bytes()",
            "open",
        ]
        for expr in file_cases:
            with self.subTest(expr=expr):
                kind = classify_source(expr)
                self.assertEqual(kind, SourceKind.FILE)

    def test_explicit_kind_tag_takes_precedence(self):
        """Explicit kind_tag passed to classify_source should override ambiguous symbols."""
        tag_cases = [
            ("SourceKind.ENVIRONMENT", SourceKind.ENVIRONMENT),
            ("environment", SourceKind.ENVIRONMENT),
            ("env", SourceKind.ENVIRONMENT),
            ("SourceKind.HTTP_REQUEST", SourceKind.HTTP_REQUEST),
            ("http_request", SourceKind.HTTP_REQUEST),
            ("request", SourceKind.HTTP_REQUEST),
            ("SourceKind.CLI_INPUT", SourceKind.CLI_INPUT),
            ("cli_input", SourceKind.CLI_INPUT),
            ("cli", SourceKind.CLI_INPUT),
            ("SourceKind.QUEUE_PAYLOAD", SourceKind.QUEUE_PAYLOAD),
            ("queue_payload", SourceKind.QUEUE_PAYLOAD),
            ("queue", SourceKind.QUEUE_PAYLOAD),
            ("celery", SourceKind.QUEUE_PAYLOAD),
            ("SourceKind.FILE", SourceKind.FILE),
            ("file", SourceKind.FILE),
        ]
        for tag, expected in tag_cases:
            with self.subTest(tag=tag, expected=expected):
                kind = classify_source("ambiguous_symbol", kind_tag=tag)
                self.assertEqual(kind, expected)

    def test_unknown_and_malformed_inputs(self):
        """Test classify_source handling of unknown, empty, None, and edge inputs."""
        unknown_cases = [
            "",
            "   ",
            None,
            "math.sqrt(4)",
            "datetime.datetime.now()",
            "random.randint(0, 100)",
            "custom_internal_helper()",
            "user.get_name()",
        ]
        for expr in unknown_cases:
            with self.subTest(expr=expr):
                kind = classify_source(expr)
                self.assertEqual(kind, SourceKind.UNKNOWN)


class TestThreatModelTriageAdversarial(unittest.TestCase):
    """Stress testing triage decisions under REMOTE_WEB vs LOCAL_HOSTILE threat models."""

    def test_remote_web_vs_local_hostile_environment_variable(self):
        """os.environ must be FALSE_POSITIVE in REMOTE_WEB and TRUE_POSITIVE in LOCAL_HOSTILE."""
        finding = MockFinding(
            cwe="CWE-78",
            severity="HIGH",
            source_node=MockNode("app/config.py", 12, "os.environ.get('CMD')"),
            sink_node=MockNode("app/runner.py", 45, "subprocess.run"),
            taint_path=[
                {"location": "app/config.py:12", "node": "os.environ.get('CMD')", "kind": "SOURCE"},
                {"location": "app/runner.py:45", "node": "subprocess.run", "kind": "SINK"},
            ]
        )
        trace = build_trace(finding)

        # 1. REMOTE_WEB
        verdict_web, rationale_web = triage(finding, trace, threat_model=ThreatModel.REMOTE_WEB)
        self.assertEqual(verdict_web, FALSE_POSITIVE)
        self.assertIn("trusted configuration", rationale_web)
        self.assertIn("remote-web", rationale_web)

        # String threat model name also works
        verdict_web_str, _ = triage(finding, trace, threat_model="remote-web")
        self.assertEqual(verdict_web_str, FALSE_POSITIVE)

        # 2. LOCAL_HOSTILE
        verdict_hostile, rationale_hostile = triage(finding, trace, threat_model=ThreatModel.LOCAL_HOSTILE)
        self.assertEqual(verdict_hostile, TRUE_POSITIVE)
        self.assertIn("Attacker-controlled input", rationale_hostile)
        self.assertIn("ENVIRONMENT", rationale_hostile)

        verdict_hostile_str, _ = triage(finding, trace, threat_model="local-hostile")
        self.assertEqual(verdict_hostile_str, TRUE_POSITIVE)

    def test_remote_web_vs_local_hostile_cli_and_file(self):
        """CLI arguments and File inputs under remote-web vs local-hostile."""
        for src_sym, src_kind_name in [("sys.argv[1]", "CLI_INPUT"), ("open('conf.txt').read()", "FILE")]:
            finding = MockFinding(
                cwe="CWE-78",
                severity="HIGH",
                source_node=MockNode("app/cli.py", 5, src_sym),
                sink_node=MockNode("app/exec.py", 20, "os.system"),
                taint_path=[
                    {"location": "app/cli.py:5", "node": src_sym, "kind": "SOURCE"},
                    {"location": "app/exec.py:20", "node": "os.system", "kind": "SINK"},
                ]
            )
            trace = build_trace(finding)

            # REMOTE_WEB -> FALSE_POSITIVE
            verdict_web, rationale_web = triage(finding, trace, threat_model=ThreatModel.REMOTE_WEB)
            self.assertEqual(verdict_web, FALSE_POSITIVE, f"{src_sym} under remote-web should be FP")
            self.assertIn("trusted local input", rationale_web)

            # LOCAL_HOSTILE -> TRUE_POSITIVE
            verdict_hostile, rationale_hostile = triage(finding, trace, threat_model=ThreatModel.LOCAL_HOSTILE)
            self.assertEqual(verdict_hostile, TRUE_POSITIVE, f"{src_sym} under local-hostile should be TP")
            self.assertIn("Attacker-controlled input", rationale_hostile)

    def test_http_request_is_always_true_positive_reaching_dangerous_sink(self):
        """HTTP_REQUEST reaching high-confidence sink is TRUE_POSITIVE under BOTH threat models."""
        finding = MockFinding(
            cwe="CWE-89",
            severity="CRITICAL",
            source_node=MockNode("app/views.py", 10, "request.args.get('id')"),
            sink_node=MockNode("app/db.py", 35, "conn.execute"),
            taint_path=[
                {"location": "app/views.py:10", "node": "request.args.get('id')", "kind": "SOURCE"},
                {"location": "app/db.py:35", "node": "conn.execute", "kind": "SINK"},
            ]
        )
        trace = build_trace(finding)

        v_web, r_web = triage(finding, trace, threat_model=ThreatModel.REMOTE_WEB)
        self.assertEqual(v_web, TRUE_POSITIVE)
        self.assertIn("HTTP_REQUEST", r_web)

        v_hostile, r_hostile = triage(finding, trace, threat_model=ThreatModel.LOCAL_HOSTILE)
        self.assertEqual(v_hostile, TRUE_POSITIVE)
        self.assertIn("HTTP_REQUEST", r_hostile)

    def test_non_production_suppression_overrides_hostile_threat_model(self):
        """Even in LOCAL_HOSTILE mode, findings in test/doc directories must be FALSE_POSITIVE."""
        finding = MockFinding(
            cwe="CWE-78",
            severity="HIGH",
            source_node=MockNode("tests/test_api.py", 10, "request.args"),
            sink_node=MockNode("tests/test_api.py", 25, "os.system"),
            taint_path=[
                {"location": "tests/test_api.py:10", "node": "request.args", "kind": "SOURCE"},
                {"location": "tests/test_api.py:25", "node": "os.system", "kind": "SINK"},
            ]
        )
        trace = build_trace(finding)

        v_hostile, r_hostile = triage(finding, trace, threat_model=ThreatModel.LOCAL_HOSTILE)
        self.assertEqual(v_hostile, FALSE_POSITIVE)
        self.assertIn("non-production code", r_hostile)

    def test_sanitizer_suppression_overrides_hostile_threat_model(self):
        """Even in LOCAL_HOSTILE mode, findings with recognized sanitizers must be FALSE_POSITIVE."""
        finding = MockFinding(
            cwe="CWE-89",
            severity="HIGH",
            source_node=MockNode("app/views.py", 10, "os.environ['FILTER']"),
            sink_node=MockNode("app/db.py", 25, "conn.execute"),
            sanitizers=["escape_sql_literal"],
            taint_path=[
                {"location": "app/views.py:10", "node": "os.environ['FILTER']", "kind": "SOURCE"},
                {"location": "app/db.py:25", "node": "conn.execute", "kind": "SINK"},
            ]
        )
        trace = build_trace(finding)

        v_hostile, r_hostile = triage(finding, trace, threat_model=ThreatModel.LOCAL_HOSTILE)
        self.assertEqual(v_hostile, FALSE_POSITIVE)
        self.assertIn("recognised sanitizer", r_hostile)

    def test_invalid_threat_model_raises_value_error(self):
        """Passing an invalid threat model string or object must raise ValueError."""
        finding = MockFinding()
        trace = build_trace(finding)
        with self.assertRaises(ValueError):
            triage(finding, trace, threat_model="super-hacker-mode")


    def test_unknown_source_triage(self):
        """Unknown source reaching dangerous sink: NEEDS_REVIEW if short hop, TRUE_POSITIVE if multi-hop (>2)."""
        # Short hop (2 steps)
        f_short = MockFinding(
            cwe="CWE-78",
            source_node=MockNode("app/main.py", 10, "untracked_var"),
            sink_node=MockNode("app/main.py", 20, "os.system"),
            taint_path=[
                {"location": "app/main.py:10", "node": "untracked_var", "kind": "SOURCE"},
                {"location": "app/main.py:20", "node": "os.system", "kind": "SINK"},
            ]
        )
        v_short, r_short = triage(f_short, build_trace(f_short), threat_model=ThreatModel.REMOTE_WEB)
        self.assertEqual(v_short, NEEDS_REVIEW)

        # Multi hop (>2 steps)
        f_long = MockFinding(
            cwe="CWE-78",
            source_node=MockNode("app/main.py", 10, "untracked_var"),
            sink_node=MockNode("app/main.py", 30, "os.system"),
            taint_path=[
                {"location": "app/main.py:10", "node": "untracked_var", "kind": "SOURCE"},
                {"location": "app/main.py:20", "node": "propagate", "kind": "PROPAGATION"},
                {"location": "app/main.py:30", "node": "os.system", "kind": "SINK"},
            ]
        )
        v_long, r_long = triage(f_long, build_trace(f_long), threat_model=ThreatModel.REMOTE_WEB)
        self.assertEqual(v_long, TRUE_POSITIVE)
        self.assertIn("Multi-hop interprocedural flow", r_long)


class TestThreatModelCLIEndToEnd(unittest.TestCase):
    """Empirical verification of CLI flag handling and end-to-end execution."""

    def test_benchmark_cli_offline_remote_web(self):
        """Run benchmark_real_world.py with --offline and default threat-model (remote-web)."""
        cmd = [sys.executable, "-m", "benchmarks.runners.real_world", "--offline", "--threat-model", "remote-web"]
        proc = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
        self.assertEqual(proc.returncode, 0, f"Benchmark failed: {proc.stderr}")

        report_file = REPO_ROOT / "benchmark-out" / "report.json"
        self.assertTrue(report_file.exists())
        data = json.loads(report_file.read_text(encoding="utf-8"))
        self.assertEqual(data["threat_model"], "remote-web")
        self.assertEqual(data["schema"], SCHEMA)

    def test_benchmark_cli_offline_local_hostile(self):
        """Run benchmark_real_world.py with --offline and --threat-model local-hostile."""
        cmd = [sys.executable, "-m", "benchmarks.runners.real_world", "--offline", "--threat-model", "local-hostile"]
        proc = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
        self.assertEqual(proc.returncode, 0, f"Benchmark failed: {proc.stderr}")

        report_file = REPO_ROOT / "benchmark-out" / "report.json"
        self.assertTrue(report_file.exists())
        data = json.loads(report_file.read_text(encoding="utf-8"))
        self.assertEqual(data["threat_model"], "local-hostile")

    def test_benchmark_cli_invalid_threat_model_rejected(self):
        """Passing invalid --threat-model must fail with exit code 2 (argparse error)."""
        cmd = [sys.executable, "-m", "benchmarks.runners.real_world", "--offline", "--threat-model", "bogus"]
        proc = subprocess.run(cmd, capture_output=True, text=True, cwd=str(REPO_ROOT))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("invalid choice", proc.stderr.lower())


class TestSARIF210SchemaAndCompleteness(unittest.TestCase):
    """Rigorous SARIF 2.1.0 specification compliance, schema validation, and integrity testing."""

    def _validate_sarif_spec_compliance(self, sarif: Dict[str, Any]):
        """Strictly validate SARIF object against OASIS SARIF 2.1.0 specification rules."""
        self.assertIsInstance(sarif, dict)
        self.assertEqual(sarif.get("version"), "2.1.0")
        self.assertEqual(sarif.get("$schema"), "https://json.schemastore.org/sarif-2.1.0.json")
        self.assertIn("runs", sarif)
        self.assertIsInstance(sarif["runs"], list)

        for run in sarif["runs"]:
            self.assertIn("tool", run)
            tool = run["tool"]
            self.assertIn("driver", tool)
            driver = tool["driver"]
            self.assertIn("name", driver)
            self.assertTrue(bool(driver["name"]))
            self.assertIn("semanticVersion", driver)
            self.assertIn("rules", driver)
            self.assertIsInstance(driver["rules"], list)

            rule_ids = set()
            for rule in driver["rules"]:
                self.assertIn("id", rule)
                self.assertIn("name", rule)
                self.assertIn("shortDescription", rule)
                self.assertIn("text", rule["shortDescription"])
                self.assertIn("helpUri", rule)
                self.assertIn("properties", rule)
                self.assertIn("security-severity", rule["properties"])
                rule_ids.add(rule["id"])

            self.assertIn("results", run)
            self.assertIsInstance(run["results"], list)

            for result in run["results"]:
                self.assertIn("ruleId", result)
                self.assertIn(result["ruleId"], rule_ids, f"ruleId {result['ruleId']} not declared in driver.rules")
                self.assertIn("level", result)
                self.assertIn(result["level"], {"error", "warning", "note", "none"})
                self.assertIn("message", result)
                self.assertIn("text", result["message"])
                self.assertTrue(bool(result["message"]["text"]))

                # Locations
                self.assertIn("locations", result)
                self.assertIsInstance(result["locations"], list)
                self.assertGreaterEqual(len(result["locations"]), 1)
                for loc in result["locations"]:
                    self.assertIn("physicalLocation", loc)
                    phys = loc["physicalLocation"]
                    self.assertIn("artifactLocation", phys)
                    self.assertIn("uri", phys["artifactLocation"])
                    self.assertNotIn("\\", phys["artifactLocation"]["uri"], "URI must use forward slashes")
                    self.assertIn("region", phys)
                    self.assertIn("startLine", phys["region"])
                    self.assertGreaterEqual(phys["region"]["startLine"], 1, "startLine must be >= 1")

                # Fingerprints
                self.assertIn("partialFingerprints", result)
                self.assertIn("securityAuditor/v1", result["partialFingerprints"])

                # CodeFlows & ThreadFlows continuity
                self.assertIn("codeFlows", result)
                self.assertIsInstance(result["codeFlows"], list)
                self.assertGreaterEqual(len(result["codeFlows"]), 1)

                for code_flow in result["codeFlows"]:
                    self.assertIn("threadFlows", code_flow)
                    self.assertIsInstance(code_flow["threadFlows"], list)
                    self.assertGreaterEqual(len(code_flow["threadFlows"]), 1)

                    for thread_flow in code_flow["threadFlows"]:
                        self.assertIn("locations", thread_flow)
                        self.assertIsInstance(thread_flow["locations"], list)
                        self.assertGreaterEqual(len(thread_flow["locations"]), 1)

                        for tf_loc in thread_flow["locations"]:
                            self.assertIn("location", tf_loc)
                            inner_loc = tf_loc["location"]
                            self.assertIn("message", inner_loc)
                            self.assertIn("text", inner_loc["message"])
                            self.assertIn("physicalLocation", inner_loc)
                            tf_phys = inner_loc["physicalLocation"]
                            self.assertIn("artifactLocation", tf_phys)
                            self.assertIn("uri", tf_phys["artifactLocation"])
                            self.assertNotIn("\\", tf_phys["artifactLocation"]["uri"])
                            self.assertIn("region", tf_phys)
                            self.assertIn("startLine", tf_phys["region"])
                            self.assertGreaterEqual(tf_phys["region"]["startLine"], 1, "threadFlow startLine must be >= 1")

    def test_sarif_generation_standard_flow(self):
        """Verify SARIF output on standard multi-step finding."""
        finding = MockFinding(
            cwe="CWE-78",
            severity="CRITICAL",
            source_node=MockNode("app/api.py", 15, "request.args['param']"),
            sink_node=MockNode("app/service.py", 80, "subprocess.run"),
            taint_path=[
                {"location": "app/api.py:15", "node": "request.args['param']", "kind": "SOURCE"},
                {"location": "app/helpers.py:30", "node": "format_cmd", "kind": "PROPAGATION"},
                {"location": "app/service.py:80", "node": "subprocess.run", "kind": "SINK"},
            ]
        )
        sarif = to_sarif([finding], root="/workspace/project")
        self._validate_sarif_spec_compliance(sarif)

        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["level"], "error")  # CRITICAL -> error
        self.assertEqual(result["ruleId"], "SEC-AUDIT-CWE-78")
        self.assertIn("request.args['param']", result["message"]["text"])
        self.assertIn("subprocess.run", result["message"]["text"])

        # Check threadFlow continuity
        tf_locs = result["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(len(tf_locs), 3)
        self.assertIn("SOURCE", tf_locs[0]["location"]["message"]["text"])
        self.assertIn("PROPAGATION", tf_locs[1]["location"]["message"]["text"])
        self.assertIn("SINK", tf_locs[2]["location"]["message"]["text"])

    def test_sarif_empty_findings_list(self):
        """Verify empty findings generates valid schema-compliant SARIF document."""
        sarif = to_sarif([])
        self._validate_sarif_spec_compliance(sarif)
        self.assertEqual(len(sarif["runs"][0]["results"]), 0)
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 0)

    def test_sarif_empty_taint_path_fallback(self):
        """Verify empty taint_path generates 2-step (SOURCE, SINK) threadFlow."""
        finding = MockFinding(
            cwe="CWE-89",
            severity="HIGH",
            source_node=MockNode("src/views.py", 22, "request.GET['user']"),
            sink_node=MockNode("src/models.py", 55, "cursor.execute"),
            taint_path=[],
        )
        sarif = to_sarif([finding])
        self._validate_sarif_spec_compliance(sarif)

        result = sarif["runs"][0]["results"][0]
        tf_locs = result["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(len(tf_locs), 2)
        self.assertEqual(tf_locs[0]["location"]["message"]["text"], "SOURCE: request.GET['user']")
        self.assertEqual(tf_locs[0]["location"]["physicalLocation"]["region"]["startLine"], 22)
        self.assertEqual(tf_locs[1]["location"]["message"]["text"], "SINK: cursor.execute")
        self.assertEqual(tf_locs[1]["location"]["physicalLocation"]["region"]["startLine"], 55)

    def test_sarif_line_number_sanitization(self):
        """Line numbers that are 0, negative, None, or unparseable must be normalized to >= 1."""
        finding = MockFinding(
            cwe="CWE-22",
            severity="MEDIUM",
            source_node=MockNode("app/main.py", 0, "src"),
            sink_node=MockNode("app/main.py", -1, "snk"),
            taint_path=[
                {"location": "app/main.py:0", "node": "src", "kind": "SOURCE"},
                {"location": "app/main.py:invalid_line", "node": "step", "kind": "PROPAGATION"},
                {"location": "app/main.py", "node": "snk", "kind": "SINK"},
            ]
        )
        sarif = to_sarif([finding])
        self._validate_sarif_spec_compliance(sarif)

        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["level"], "warning")  # MEDIUM -> warning
        self.assertGreaterEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 1)

        for tf_loc in result["codeFlows"][0]["threadFlows"][0]["locations"]:
            line = tf_loc["location"]["physicalLocation"]["region"]["startLine"]
            self.assertGreaterEqual(line, 1, f"Expected startLine >= 1 but got {line}")

    def test_sarif_severity_mapping(self):
        """Test severity mapping to SARIF levels (CRITICAL/HIGH -> error, MEDIUM -> warning, LOW -> note)."""
        severity_tests = [
            ("CRITICAL", "error"),
            ("HIGH", "error"),
            ("MEDIUM", "warning"),
            ("LOW", "note"),
            ("INFO", "warning"),  # fallback
            ("unknown", "warning"),  # fallback
        ]
        for sev, expected_level in severity_tests:
            with self.subTest(sev=sev, expected_level=expected_level):
                finding = MockFinding(cwe="CWE-79", severity=sev)
                sarif = to_sarif([finding])
                level = sarif["runs"][0]["results"][0]["level"]
                self.assertEqual(level, expected_level)

    def test_merge_sarif_multiple_runs(self):
        """Test merge_sarif correctly aggregates runs from multiple targets."""
        payload1 = {"sarif": to_sarif([MockFinding(finding_id="F1", cwe="CWE-78")])}
        payload2 = {"sarif": to_sarif([MockFinding(finding_id="F2", cwe="CWE-89")])}
        payload_empty = {"sarif": None}

        merged = merge_sarif([payload1, payload2, payload_empty])
        self._validate_sarif_spec_compliance(merged)
        self.assertEqual(len(merged["runs"]), 2)
        self.assertEqual(merged["runs"][0]["results"][0]["ruleId"], "SEC-AUDIT-CWE-78")
        self.assertEqual(merged["runs"][1]["results"][0]["ruleId"], "SEC-AUDIT-CWE-89")


import shutil


class TestMatchMatrixPairingOnPyGoatGroundTruth(unittest.TestCase):
    """Empirical verification that real SAST baseline runners produce exact matches on ground truth."""

    @unittest.skipUnless(os.environ.get("GUN_RUN_EXTERNAL_TESTS") == "1" and os.environ.get("SEMGREP_RULESET") and shutil.which("bandit") and shutil.which("semgrep"), "Opt-in external comparison requires GUN_RUN_EXTERNAL_TESTS=1, SEMGREP_RULESET, bandit and semgrep")
    def test_pygoat_ground_truth_pairing(self):
        from benchmarks.runners.real_world import benchmark_target, BY_NAME
        import argparse

        args = argparse.Namespace(
            workdir=".sec-audit-bench",
            corpus=None,
            offline=True,
            assume_params_tainted=False,
            timeout=300,
            in_process=True,
            threat_model="remote-web"
        )
        res = benchmark_target(BY_NAME["pygoat"], args)
        self.assertEqual(len(res["findings"]), 2)

        # Bandit exact match on PyGoat ground truth (SQLi CWE-89 & CmdInj CWE-78)
        bandit_matrix = res["baseline"]["bandit"]["match_matrix"]
        self.assertEqual(bandit_matrix["tool_a"], "sec-audit")
        self.assertEqual(bandit_matrix["tool_b"], "bandit")
        self.assertEqual(bandit_matrix["exact_matches_count"], 2)
        self.assertEqual(bandit_matrix["exact_overlap_pct"], 100.0)

        # Semgrep exact match on PyGoat ground truth (CmdInj CWE-78 hit on sink line 13)
        semgrep_matrix = res["baseline"]["semgrep"]["match_matrix"]
        self.assertEqual(semgrep_matrix["tool_a"], "sec-audit")
        self.assertEqual(semgrep_matrix["tool_b"], "semgrep")
        self.assertGreaterEqual(semgrep_matrix["exact_matches_count"], 1)


if __name__ == "__main__":
    unittest.main()
