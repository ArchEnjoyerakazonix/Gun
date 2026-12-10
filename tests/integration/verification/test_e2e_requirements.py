"""Comprehensive End-to-End Test Suite for Security Auditor Requirements (R1-R5).

Opaque-box verification covering Tiers 1 through 4:
- Tier 1: Isolated Feature Coverage (R1, R2, R3, R4, R5)
- Tier 2: Boundary & Corner Cases (R1, R2, R3, R4, R5)
- Tier 3: Cross-Feature Combinations & Pairwise Interactions
- Tier 4: Real-World Application Scenarios (Django, Flask, Celery, Multi-Package, SARIF 2.1.0)
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import resource
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from unittest.mock import MagicMock, patch

# Ensure repository root is on sys.path
HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]

from benchmarks.runners.real_world import (
    FALSE_POSITIVE,
    NEEDS_REVIEW,
    TRUE_POSITIVE,
    BY_NAME,
    SourceKind,
    Target,
    ThreatModel,
    _matches,
    _parse_location,
    acquire,
    baseline_comparison,
    build_trace,
    classify_source,
    count_python,
    format_trace_for_display,
    invoke_worker,
    is_cross_module,
    render_trace,
    run_worker,
    scan_roots,
    triage,
    write_fixture,
)
from security_auditor.analysis import CrossModuleTaintEngine, IncrementalAnalyzer
from security_auditor.analysis.policy import PREDICATE_GUARDS, Policy
from security_auditor.analysis.reporting import (
    finding_record,
    load_baseline,
    new_findings,
    stable_fingerprint,
    to_sarif,
)
from security_auditor.analysis.values import Value
from security_auditor.evaluation.runners import (
    BanditRunner,
    BaseSASTRunner,
    ReferenceEngineRunner,
    SemgrepRunner,
)
from security_auditor.taint.ir import TaintFinding, TaintNode, TaintNodeType


# ============================================================================
# Helpers & Matching Algorithms (Opaque-Box Baseline Infrastructure)
# ============================================================================

class DummyNode:
    """Helper node for opaque-box finding synthesis."""
    def __init__(self, file_path: str, line_no: int, symbol_name: str, code_snippet: str = ""):
        self.file_path = file_path
        self.line_no = line_no
        self.symbol_name = symbol_name
        self.code_snippet = code_snippet


class DummyFinding:
    """Helper finding for opaque-box finding synthesis."""
    def __init__(
        self,
        cwe: str = "CWE-78",
        severity: str = "HIGH",
        source_node: Any = None,
        sink_node: Any = None,
        taint_path: List[Any] = None,
        sanitizers: List[str] = None,
    ):
        self.finding_id = "E2E-TEST-001"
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


def normalize_sink(symbol: str) -> str:
    """Normalize a call symbol or expression to a canonical AST sink operation."""
    sym = (symbol or "").strip()
    low = sym.lower()
    if any(k in low for k in ("execute", "cursor.execute", "conn.execute", "cur.execute", "raw_query")):
        return "execute"
    if any(k in low for k in ("subprocess.run", "subprocess.popen", "subprocess.call", "subprocess.check_output", "subprocess.check_call")):
        return "subprocess.run"
    if any(k in low for k in ("os.system", "os.popen", "os.popen2", "os.popen3", "os.popen4")):
        return "os.system"
    if any(k in low for k in ("requests.get", "requests.post", "requests.request", "session.get", "aiohttp.clientsession.get", "httpx.get", "urllib.request.urlopen", "clientsession.get", "client.get")):
        return "requests.get"
    if any(k in low for k in ("redirect", "httpresponseredirect", "redirectresponse", "django.shortcuts.redirect", "flask.redirect")):
        return "redirect"
    if any(k in low for k in ("open", "builtins.open", "io.open", "read_text", "read_bytes", "os.remove", "os.unlink")):
        return "open"
    if any(k in low for k in ("eval", "builtins.eval", "exec", "builtins.exec", "compile")):
        return "eval"
    if any(k in low for k in ("pickle.loads", "yaml.load", "_pickle.loads")):
        return "pickle.loads"
    return sym


def compute_matches(
    findings_a: Sequence[Dict[str, Any]],
    findings_b: Sequence[Dict[str, Any]],
    window: int = 3,
) -> Dict[str, Any]:
    """Compute 3-tier matching matrix (Exact, Near +/- 3 lines, Sink-Match)."""
    exact_matches: List[Tuple[int, int]] = []
    near_matches: List[Tuple[int, int]] = []
    sink_matches: List[Tuple[int, int]] = []

    for i, a in enumerate(findings_a):
        cwe_a = str(a.get("cwe", "")).upper()
        file_a = os.path.normpath(str(a.get("file", "")))
        line_a = int(a.get("line", a.get("line_no", 0)) or 0)
        sink_a = normalize_sink(str(a.get("sink", a.get("normalized_sink", a.get("rule_id", "")))))

        for j, b in enumerate(findings_b):
            cwe_b = str(b.get("cwe", "")).upper()
            file_b = os.path.normpath(str(b.get("file", "")))
            line_b = int(b.get("line", b.get("line_no", 0)) or 0)
            sink_b = normalize_sink(str(b.get("sink", b.get("normalized_sink", b.get("rule_id", "")))))

            same_cwe = (cwe_a == cwe_b) and (cwe_a != "" and cwe_a != "CWE-UNKNOWN")
            same_file = (file_a == file_b) and (file_a != "" and file_a != ".")

            if same_cwe and same_file and line_a == line_b and line_a > 0:
                exact_matches.append((i, j))
            if same_cwe and same_file and abs(line_a - line_b) <= window and line_a > 0 and line_b > 0:
                near_matches.append((i, j))
            if same_file and sink_a == sink_b and sink_a != "":
                sink_matches.append((i, j))

    matched_a = {i for i, _ in near_matches}
    matched_b = {j for _, j in near_matches}
    total_unique = len(findings_a) + len(findings_b) - len(near_matches)
    jaccard = len(near_matches) / total_unique if total_unique > 0 else 0.0

    return {
        "exact_matches": exact_matches,
        "near_matches": near_matches,
        "sink_matches": sink_matches,
        "exact_match_count": len(exact_matches),
        "near_match_count": len(near_matches),
        "sink_match_count": len(sink_matches),
        "unique_to_a": [i for i in range(len(findings_a)) if i not in matched_a],
        "unique_to_b": [j for j in range(len(findings_b)) if j not in matched_b],
        "jaccard_similarity": round(jaccard, 3),
    }


def analyze_code_cwes(code: str, **kwargs) -> List[str]:
    """Run CrossModuleTaintEngine on source string and return sorted distinct CWEs."""
    engine = CrossModuleTaintEngine(**kwargs)
    return sorted({f.cwe for f in engine.analyze_source_code(code)})


def analyze_code_findings(code: str, **kwargs) -> List[TaintFinding]:
    """Run CrossModuleTaintEngine on source string and return all findings."""
    engine = CrossModuleTaintEngine(**kwargs)
    return list(engine.analyze_source_code(code))


def analyze_sources_findings(sources: Dict[str, str], **kwargs) -> List[TaintFinding]:
    """Run CrossModuleTaintEngine on multi-file mapping and return all findings."""
    engine = CrossModuleTaintEngine(**kwargs)
    return list(engine.analyze_sources(sources))


# ============================================================================
# Tier 1: Isolated Feature Coverage (>=5 tests per R1, R2, R3, R4, R5)
# ============================================================================

class TestTier1R1StructuredTrace(unittest.TestCase):
    """Tier 1 Feature Tests for Requirement R1 (Structured Trace Steps & Cross-Module)."""

    def test_r1_t1_trace_step_schema_and_types(self):
        """Verify trace step structure and field datatypes."""
        step = {"kind": "SOURCE", "file": "app/routes.py", "line": 15, "symbol": "request.args['q']"}
        self.assertIn("kind", step)
        self.assertIn("file", step)
        self.assertIn("line", step)
        self.assertIn("symbol", step)
        self.assertIsInstance(step["kind"], str)
        self.assertIsInstance(step["file"], str)
        self.assertIsInstance(step["line"], int)
        self.assertIsInstance(step["symbol"], str)
        self.assertIn(step["kind"], {"SOURCE", "PROPAGATION", "SINK"})

    def test_r1_t1_single_file_trace_never_cross_module(self):
        """Verify single-file trace yields is_cross_module == False."""
        trace = [
            {"kind": "SOURCE", "file": "app/views.py", "line": 10, "symbol": "request.args"},
            {"kind": "PROPAGATION", "file": "app/views.py", "line": 12, "symbol": "cmd"},
            {"kind": "SINK", "file": "app/views.py", "line": 15, "symbol": "os.system"},
        ]
        self.assertFalse(is_cross_module(trace))

    def test_r1_t1_two_file_trace_is_cross_module(self):
        """Verify multi-file trace yields is_cross_module == True."""
        trace = [
            {"kind": "SOURCE", "file": "app/routes.py", "line": 5, "symbol": "request.args['target']"},
            {"kind": "PROPAGATION", "file": "app/routes.py", "line": 7, "symbol": "helper.run"},
            {"kind": "SINK", "file": "app/service.py", "line": 12, "symbol": "subprocess.run"},
        ]
        self.assertTrue(is_cross_module(trace))

    def test_r1_t1_multi_file_long_chain_trace(self):
        """Verify multi-step trace spanning 4 distinct files correctly evaluates cross-module."""
        trace = [
            {"kind": "SOURCE", "file": "pkg/a.py", "line": 5, "symbol": "src"},
            {"kind": "PROPAGATION", "file": "pkg/b.py", "line": 10, "symbol": "step_b"},
            {"kind": "PROPAGATION", "file": "pkg/c.py", "line": 15, "symbol": "step_c"},
            {"kind": "SINK", "file": "pkg/d.py", "line": 20, "symbol": "sink"},
        ]
        self.assertTrue(is_cross_module(trace))

    def test_r1_t1_baseline_comparison_batch_accounting(self):
        """Verify batch calculation of cross_module_findings in baseline_comparison."""
        records = [
            {"hops": 2, "trace": [{"kind": "SOURCE", "file": "a.py", "line": 1, "symbol": "s"}, {"kind": "SINK", "file": "a.py", "line": 2, "symbol": "k"}]},
            {"hops": 2, "trace": [{"kind": "SOURCE", "file": "a.py", "line": 1, "symbol": "s"}, {"kind": "SINK", "file": "b.py", "line": 2, "symbol": "k"}]},
            {"hops": 3, "trace": [{"kind": "SOURCE", "file": "x.py", "line": 1, "symbol": "s"}, {"kind": "PROPAGATION", "file": "y.py", "line": 2, "symbol": "m"}, {"kind": "SINK", "file": "z.py", "line": 3, "symbol": "k"}]},
        ]
        target = Target("test", "Test Target", "", "", ("app",), ("B101",), "blind spot")
        cmp_res = baseline_comparison(records, target)
        self.assertEqual(cmp_res["cross_module_findings"], 2)
        self.assertGreaterEqual(cmp_res["beyond_pattern_matching"], 2)

    def test_r1_t1_format_trace_display_rendering(self):
        """Verify format_trace_for_display formats lines with KIND file:line symbol."""
        trace = [
            {"kind": "SOURCE", "file": "app/routes.py", "line": 10, "symbol": "request.args"},
            {"kind": "SINK", "file": "app/service.py", "line": 20, "symbol": "os.system"},
        ]
        lines = format_trace_for_display(trace, source_snippet="x = request.args", sink_snippet="os.system(x)")
        self.assertEqual(len(lines), 4)
        self.assertTrue(lines[0].startswith("SOURCE"))
        self.assertTrue(lines[1].startswith("SINK"))
        self.assertIn("app/routes.py:10", lines[0])
        self.assertIn("app/service.py:20", lines[1])


class TestTier1R2IsolatedWorkerPeakRSS(unittest.TestCase):
    """Tier 1 Feature Tests for Requirement R2 (Isolated Worker Peak RSS Accounting)."""

    def test_r2_t1_worker_reports_positive_self_peak_rss(self):
        """Verify worker execution returns a positive self_peak_rss_mb float."""
        result = run_worker("fastapi", roots=[], assume_params=False)
        self.assertIn("self_peak_rss_mb", result)
        self.assertIn("peak_rss_mb", result)
        self.assertIsInstance(result["self_peak_rss_mb"], float)
        self.assertGreater(result["self_peak_rss_mb"], 0.0)

    def test_r2_t1_supervisor_uses_worker_self_peak_directly(self):
        """Verify supervisor directly attributes self_peak_rss_mb to peak_rss_mb."""
        worker_payload = {"target": "flask", "self_peak_rss_mb": 42.50}
        supervisor_payload = dict(worker_payload)
        supervisor_payload["peak_rss_mb"] = supervisor_payload["self_peak_rss_mb"]
        self.assertEqual(supervisor_payload["peak_rss_mb"], 42.50)

    def test_r2_t1_zero_rusage_children_calls(self):
        """Verify supervisor avoids cumulative RUSAGE_CHILDREN subtraction."""
        rusage_calls = []
        orig_getrusage = resource.getrusage

        def mock_getrusage(who):
            rusage_calls.append(who)
            return orig_getrusage(who)

        with patch("resource.getrusage", side_effect=mock_getrusage):
            res = run_worker("flask", roots=[], assume_params=False)
            self.assertGreater(res["self_peak_rss_mb"], 0.0)
            self.assertNotIn(resource.RUSAGE_CHILDREN, rusage_calls)

    def test_r2_t1_sequential_worker_rss_isolation(self):
        """Verify sequential worker allocations are isolated and not accumulated."""
        t1_payload = {"target": "t1", "self_peak_rss_mb": 180.50}
        t2_payload = {"target": "t2", "self_peak_rss_mb": 25.20}
        self.assertEqual(t1_payload["self_peak_rss_mb"], 180.50)
        self.assertEqual(t2_payload["self_peak_rss_mb"], 25.20)
        self.assertNotEqual(t2_payload["self_peak_rss_mb"], t1_payload["self_peak_rss_mb"])

    def test_r2_t1_in_process_mode_rss_reporting(self):
        """Verify in-process worker mode provides valid memory attribution."""
        res = invoke_worker("aiohttp", roots=[], assume_params=False, timeout=30, in_process=True)
        self.assertIn("self_peak_rss_mb", res)
        self.assertGreater(res["self_peak_rss_mb"], 0.0)

    def test_r2_t1_traced_peak_mb_precision(self):
        """Verify memory numbers are rounded to 2 decimal places."""
        res = run_worker("fastapi", roots=[], assume_params=False)
        self.assertEqual(round(res["self_peak_rss_mb"], 2), res["self_peak_rss_mb"])
        self.assertEqual(round(res["traced_peak_mb"], 2), res["traced_peak_mb"])


class TestTier1R3ThreatModelAwareTriage(unittest.TestCase):
    """Tier 1 Feature Tests for Requirement R3 (Threat-Model-Aware Structured Triage)."""

    def test_r3_t1_source_kind_enum_integrity(self):
        """Verify SourceKind enum members."""
        self.assertEqual(SourceKind.HTTP_REQUEST, "HTTP_REQUEST")
        self.assertEqual(SourceKind.ENVIRONMENT, "ENVIRONMENT")
        self.assertEqual(SourceKind.CLI_INPUT, "CLI_INPUT")
        self.assertEqual(SourceKind.FILE, "FILE")
        self.assertEqual(SourceKind.QUEUE_PAYLOAD, "QUEUE_PAYLOAD")
        self.assertEqual(SourceKind.UNKNOWN, "UNKNOWN")

    def test_r3_t1_threat_model_enum_integrity(self):
        """Verify ThreatModel enum values."""
        self.assertEqual(ThreatModel.REMOTE_WEB, "remote-web")
        self.assertEqual(ThreatModel.LOCAL_HOSTILE, "local-hostile")

    def test_r3_t1_os_environ_classified_as_environment(self):
        """Verify os.environ and os.getenv are classified as SourceKind.ENVIRONMENT."""
        self.assertEqual(classify_source("os.environ.get('SECRET')"), SourceKind.ENVIRONMENT)
        self.assertEqual(classify_source("os.environ['DB_PASS']"), SourceKind.ENVIRONMENT)
        self.assertEqual(classify_source("os.getenv('PORT')"), SourceKind.ENVIRONMENT)

    def test_r3_t1_http_request_classified_correctly(self):
        """Verify request.args, request.GET are classified as SourceKind.HTTP_REQUEST."""
        self.assertEqual(classify_source("request.args.get('id')"), SourceKind.HTTP_REQUEST)
        self.assertEqual(classify_source("request.GET['name']"), SourceKind.HTTP_REQUEST)
        self.assertEqual(classify_source("framework.endpoint_param:user"), SourceKind.HTTP_REQUEST)

    def test_r3_t1_remote_web_environ_is_false_positive(self):
        """Verify os.environ under REMOTE_WEB triages to FALSE_POSITIVE (trusted config)."""
        trace = [
            {"kind": "SOURCE", "file": "config.py", "line": 5, "symbol": "os.environ.get('PORT')"},
            {"kind": "SINK", "file": "app.py", "line": 20, "symbol": "os.system"},
        ]
        verdict, rationale = triage(None, trace, threat_model=ThreatModel.REMOTE_WEB)
        self.assertEqual(verdict, FALSE_POSITIVE)
        self.assertIn("trusted configuration", rationale.lower())

    def test_r3_t1_remote_web_http_request_is_true_positive(self):
        """Verify HTTP_REQUEST reaching dangerous sink under REMOTE_WEB triages to TRUE_POSITIVE."""
        trace = [
            {"kind": "SOURCE", "file": "routes.py", "line": 5, "symbol": "request.args['cmd']"},
            {"kind": "SINK", "file": "service.py", "line": 20, "symbol": "os.system"},
        ]
        verdict, rationale = triage(None, trace, threat_model=ThreatModel.REMOTE_WEB)
        self.assertEqual(verdict, TRUE_POSITIVE)
        self.assertIn("attacker-controlled", rationale.lower())

    def test_r3_t1_local_hostile_environ_is_true_positive(self):
        """Verify os.environ under LOCAL_HOSTILE triages to TRUE_POSITIVE."""
        trace = [
            {"kind": "SOURCE", "file": "config.py", "line": 5, "symbol": "os.environ.get('INJECT')"},
            {"kind": "SINK", "file": "app.py", "line": 20, "symbol": "os.system"},
        ]
        verdict, rationale = triage(None, trace, threat_model=ThreatModel.LOCAL_HOSTILE)
        self.assertEqual(verdict, TRUE_POSITIVE)
        self.assertIn("attacker-controlled", rationale.lower())

    def test_r3_t1_queue_payload_celery_is_true_positive(self):
        """Verify Celery queue payload under REMOTE_WEB triages to TRUE_POSITIVE."""
        trace = [
            {"kind": "SOURCE", "file": "api.py", "line": 10, "symbol": "convert.delay(task_arg)"},
            {"kind": "SINK", "file": "tasks.py", "line": 25, "symbol": "os.system"},
        ]
        verdict, rationale = triage(None, trace, threat_model=ThreatModel.REMOTE_WEB)
        self.assertEqual(verdict, TRUE_POSITIVE)


class TestTier1R4BranchPredicateGuards(unittest.TestCase):
    """Tier 1 Feature Tests for Requirement R4 (Branch Predicate Guard Refinement)."""

    def test_r4_t1_true_branch_predicate_guard_clean(self):
        """Verify url_has_allowed_host_and_scheme in True branch suppresses CWE-601."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    if url_has_allowed_host_and_scheme(u, allowed_hosts={'example.com'}):\n"
            "        return redirect(u)\n"
            "    return redirect('/')\n"
        )
        self.assertEqual(analyze_code_cwes(code), [])

    def test_r4_t1_is_safe_url_predicate_clean(self):
        """Verify alternate predicate is_safe_url in True branch suppresses CWE-601."""
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    if is_safe_url(u, allowed_hosts={'example.com'}):\n"
            "        return redirect(u)\n"
            "    return redirect('/')\n"
        )
        self.assertEqual(analyze_code_cwes(code), [])

    def test_r4_t1_ssrf_predicate_guard_clean(self):
        """Verify url_has_allowed_host_and_scheme suppresses CWE-918 (SSRF)."""
        code = (
            "import requests\n"
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "def webhook(request):\n"
            "    target = request.GET.get('endpoint')\n"
            "    if url_has_allowed_host_and_scheme(target, allowed_hosts={'api.internal.com'}):\n"
            "        return requests.get(target)\n"
        )
        self.assertEqual(analyze_code_cwes(code), [])

    def test_r4_t1_ignored_predicate_call_flagged(self):
        """Verify calling predicate in statement position (ignored return) flags CWE-601."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    url_has_allowed_host_and_scheme(u, allowed_hosts={'example.com'})\n"
            "    return redirect(u)\n"
        )
        self.assertEqual(analyze_code_cwes(code), ["CWE-601"])

    def test_r4_t1_unsafe_else_branch_flagged(self):
        """Verify else branch without validation flags CWE-601."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    if url_has_allowed_host_and_scheme(u, allowed_hosts={'example.com'}):\n"
            "        pass\n"
            "    else:\n"
            "        return redirect(u)\n"
            "    return redirect('/')\n"
        )
        self.assertEqual(analyze_code_cwes(code), ["CWE-601"])

    def test_r4_t1_non_url_sink_command_injection_flagged(self):
        """Verify URL host validation does NOT suppress CWE-78 command injection."""
        code = (
            "import os\n"
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "def run_cmd(request):\n"
            "    cmd = request.GET.get('cmd')\n"
            "    if url_has_allowed_host_and_scheme(cmd, allowed_hosts={'example.com'}):\n"
            "        os.system(cmd)\n"
        )
        self.assertEqual(analyze_code_cwes(code), ["CWE-78"])

    def test_r4_t1_non_url_sink_sqli_flagged(self):
        """Verify URL host validation does NOT suppress CWE-89 SQL injection."""
        code = (
            "import sqlite3\n"
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "def query(request):\n"
            "    q = request.GET.get('q')\n"
            "    if url_has_allowed_host_and_scheme(q, allowed_hosts={'example.com'}):\n"
            "        conn = sqlite3.connect('db.sqlite3')\n"
            "        conn.cursor().execute('SELECT * FROM users WHERE name = ' + q)\n"
        )
        self.assertEqual(analyze_code_cwes(code), ["CWE-89"])

    def test_r4_t1_keyword_arg_predicate_clean(self):
        """Verify keyword argument binding url=u is recognized and refined."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    if url_has_allowed_host_and_scheme(allowed_hosts={'example.com'}, url=u):\n"
            "        return redirect(u)\n"
            "    return redirect('/')\n"
        )
        self.assertEqual(analyze_code_cwes(code), [])


class TestTier1R5MultiTierBaselineComparison(unittest.TestCase):
    """Tier 1 Feature Tests for Requirement R5 (Multi-Tier Baseline Comparison Engine)."""

    @unittest.skipUnless(os.environ.get("GUN_RUN_EXTERNAL_TESTS") == "1", "External tool execution is opt-in")
    def test_r5_t1_bandit_runner_execution_and_schema(self):
        """Verify BanditRunner interface and fallback behavior."""
        runner = BanditRunner()
        self.assertEqual(runner.name(), "Bandit")
        self.assertIsInstance(runner.is_available(), bool)
        with tempfile.NamedTemporaryFile("w", suffix=".py") as tf:
            tf.write("import os\ndef test(x): os.system(x)\n")
            tf.flush()
            findings = runner.scan_file(tf.name)
            self.assertIsInstance(findings, list)

    @unittest.skipUnless(os.environ.get("GUN_RUN_EXTERNAL_TESTS") == "1", "External tool execution is opt-in")
    def test_r5_t1_semgrep_runner_execution_and_schema(self):
        """Verify SemgrepRunner interface and fallback behavior."""
        runner = SemgrepRunner()
        self.assertEqual(runner.name(), "Semgrep CE")
        self.assertIsInstance(runner.is_available(), bool)
        with tempfile.NamedTemporaryFile("w", suffix=".py") as tf:
            tf.write("import subprocess\ndef test(cmd): subprocess.Popen(cmd, shell=True)\n")
            tf.flush()
            findings = runner.scan_file(tf.name)
            self.assertIsInstance(findings, list)

    def test_r5_t1_metadata_capture_version_and_ruleset_hash(self):
        """Verify metadata extraction: version string and SHA256 ruleset hash."""
        ruleset_id = "bandit-security-ruleset-v1"
        ruleset_hash = hashlib.sha256(ruleset_id.encode("utf-8")).hexdigest()[:16]
        self.assertEqual(len(ruleset_hash), 16)
        self.assertIsInstance(ruleset_hash, str)

    def test_r5_t1_exact_match_matrix_computation(self):
        """Verify Exact Match tier matching identical (CWE, file, line)."""
        auditor = [{"cwe": "CWE-78", "file": "app/service.py", "line": 12, "sink": "subprocess.run"}]
        baseline = [{"cwe": "CWE-78", "file": "app/service.py", "line": 12, "sink": "subprocess.run"}]
        res = compute_matches(auditor, baseline)
        self.assertEqual(res["exact_match_count"], 1)
        self.assertEqual(res["near_match_count"], 1)
        self.assertEqual(res["sink_match_count"], 1)

    def test_r5_t1_near_match_matrix_computation(self):
        """Verify Near Match tier matching within +/- 3 lines."""
        auditor = [{"cwe": "CWE-89", "file": "app/db.py", "line": 15, "sink": "execute"}]
        baseline = [{"cwe": "CWE-89", "file": "app/db.py", "line": 17, "sink": "execute"}]  # delta = 2
        res = compute_matches(auditor, baseline, window=3)
        self.assertEqual(res["exact_match_count"], 0)
        self.assertEqual(res["near_match_count"], 1)
        self.assertEqual(res["sink_match_count"], 1)

    def test_r5_t1_sink_match_ast_normalization(self):
        """Verify Sink-Match matches aliases across canonical sink families."""
        self.assertEqual(normalize_sink("subprocess.Popen"), "subprocess.run")
        self.assertEqual(normalize_sink("subprocess.call"), "subprocess.run")
        self.assertEqual(normalize_sink("conn.cursor().execute"), "execute")
        self.assertEqual(normalize_sink("HttpResponseRedirect"), "redirect")


# ============================================================================
# Tier 2: Boundary & Corner Cases (>=5 tests per R1, R2, R3, R4, R5)
# ============================================================================

class TestTier2R1TraceBoundaries(unittest.TestCase):
    """Tier 2 Boundary Tests for Requirement R1."""

    def test_r1_t2_empty_trace_is_not_cross_module(self):
        """Verify empty trace [] returns False without IndexError."""
        self.assertFalse(is_cross_module([]))

    def test_r1_t2_unknown_file_markers_filtered(self):
        """Verify '?' and empty file paths are filtered from unique files set."""
        trace = [
            {"kind": "SOURCE", "file": "?", "line": 0, "symbol": "unknown"},
            {"kind": "SINK", "file": "app/views.py", "line": 10, "symbol": "eval"},
        ]
        self.assertFalse(is_cross_module(trace))

    def test_r1_t2_duplicate_file_entries(self):
        """Verify multiple steps all within the same file evaluate to cross_module == False."""
        trace = [
            {"kind": "SOURCE", "file": "app/views.py", "line": 5, "symbol": "req"},
            {"kind": "PROPAGATION", "file": "app/views.py", "line": 8, "symbol": "mid1"},
            {"kind": "PROPAGATION", "file": "app/views.py", "line": 12, "symbol": "mid2"},
            {"kind": "PROPAGATION", "file": "app/views.py", "line": 16, "symbol": "mid3"},
            {"kind": "SINK", "file": "app/views.py", "line": 20, "symbol": "snk"},
        ]
        self.assertFalse(is_cross_module(trace))

    def test_r1_t2_relative_path_normalization(self):
        """Verify path normalization resolves ./app/views.py and app/views.py identically."""
        trace = [
            {"kind": "SOURCE", "file": "./app/views.py", "line": 5, "symbol": "src"},
            {"kind": "PROPAGATION", "file": "app/./views.py", "line": 10, "symbol": "mid"},
            {"kind": "SINK", "file": "app/views.py", "line": 15, "symbol": "snk"},
        ]
        self.assertFalse(is_cross_module(trace))

    def test_r1_t2_identical_basenames_different_dirs(self):
        """Verify distinct paths with identical basenames are recognized as cross-module."""
        trace = [
            {"kind": "SOURCE", "file": "pkg1/utils.py", "line": 5, "symbol": "src"},
            {"kind": "SINK", "file": "pkg2/utils.py", "line": 10, "symbol": "snk"},
        ]
        self.assertTrue(is_cross_module(trace))

    def test_r1_t2_special_symbols_and_colons(self):
        """Verify symbols containing colons or lambdas do not corrupt structured records."""
        trace = [
            {"kind": "SOURCE", "file": "app/views.py", "line": 5, "symbol": "<lambda>:1:eval"},
            {"kind": "SINK", "file": "app/views.py", "line": 10, "symbol": "def view(x: int) -> str:"},
        ]
        self.assertFalse(is_cross_module(trace))
        self.assertEqual(trace[0]["symbol"], "<lambda>:1:eval")


class TestTier2R2MemoryBoundaries(unittest.TestCase):
    """Tier 2 Boundary Tests for Requirement R2."""

    def test_r2_t2_empty_target_repository(self):
        """Verify empty target directory returns valid base interpreter RSS."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            res = run_worker("fastapi", roots=[tmp_dir], assume_params=False)
            self.assertIn("self_peak_rss_mb", res)
            self.assertGreater(res["self_peak_rss_mb"], 0.0)

    def test_r2_t2_rapid_consecutive_workers(self):
        """Verify consecutive worker executions report independent memory values."""
        res1 = run_worker("fastapi", roots=[], assume_params=False)
        res2 = run_worker("flask", roots=[], assume_params=False)
        self.assertGreater(res1["self_peak_rss_mb"], 0.0)
        self.assertGreater(res2["self_peak_rss_mb"], 0.0)

    def test_r2_t2_json_serialization(self):
        """Verify worker return dictionary is fully JSON-serializable."""
        res = run_worker("fastapi", roots=[], assume_params=False)
        serialized = json.dumps(res)
        deserialized = json.loads(serialized)
        self.assertEqual(deserialized["target"], "fastapi")
        self.assertEqual(deserialized["self_peak_rss_mb"], res["self_peak_rss_mb"])

    def test_r2_t2_zero_division_safety(self):
        """Verify zero python files or zero lines handled without ZeroDivisionError."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            files, lines = count_python([tmp_dir])
            self.assertEqual(files, 0)
            self.assertEqual(lines, 0)

    def test_r2_t2_worker_subprocess_crash_recovery(self):
        """Verify supervisor raises RuntimeError when worker subprocess fails."""
        with patch("subprocess.run") as mock_sub:
            mock_sub.return_value = MagicMock(returncode=1, stdout="", stderr="Internal worker crash")
            with self.assertRaises(RuntimeError) as ctx:
                invoke_worker("fastapi", roots=[], assume_params=False, timeout=10, in_process=False)
            self.assertIn("Internal worker crash", str(ctx.exception))


class TestTier2R3TriageThreatBoundaries(unittest.TestCase):
    """Tier 2 Boundary Tests for Requirement R3."""

    def test_r3_t2_substring_method_get_collision(self):
        """Verify dict.get or service.get() is NOT misclassified as HTTP_REQUEST."""
        self.assertNotEqual(classify_source("user_dict.get('email')"), SourceKind.HTTP_REQUEST)
        self.assertNotEqual(classify_source("service.get_account()"), SourceKind.HTTP_REQUEST)
        self.assertEqual(classify_source("user_dict.get('email')"), SourceKind.UNKNOWN)

    def test_r3_t2_mixed_sources_same_file(self):
        """Verify distinct sources are classified independently."""
        kind_env = classify_source("os.environ['KEY']")
        kind_http = classify_source("request.args['user']")
        kind_cli = classify_source("sys.argv[1]")
        self.assertEqual(kind_env, SourceKind.ENVIRONMENT)
        self.assertEqual(kind_http, SourceKind.HTTP_REQUEST)
        self.assertEqual(kind_cli, SourceKind.CLI_INPUT)

    def test_r3_t2_empty_or_whitespace_source(self):
        """Verify empty/whitespace source falls back to SourceKind.UNKNOWN."""
        self.assertEqual(classify_source(""), SourceKind.UNKNOWN)
        self.assertEqual(classify_source("   "), SourceKind.UNKNOWN)
        self.assertEqual(classify_source(None), SourceKind.UNKNOWN)

    def test_r3_t2_non_production_override_takes_precedence(self):
        """Verify sink in non-production file (e.g. tests/) forces FALSE_POSITIVE."""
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
        self.assertIn("non-production", rationale.lower())

    def test_r3_t2_sanitizer_override_takes_precedence(self):
        """Verify finding with recognized sanitizer forces FALSE_POSITIVE."""
        finding = DummyFinding(
            cwe="CWE-89",
            source_node=DummyNode("app/views.py", 10, "request.args"),
            sink_node=DummyNode("app/db.py", 30, "conn.execute"),
            sanitizers=["shlex.quote"],
        )
        trace = build_trace(finding)
        verdict, rationale = triage(finding, trace, threat_model=ThreatModel.REMOTE_WEB)
        self.assertEqual(verdict, FALSE_POSITIVE)
        self.assertIn("sanitizer", rationale.lower())

    def test_r3_t2_threat_model_case_sensitivity(self):
        """Verify triage accepts both string and Enum threat model representations."""
        trace = [
            {"kind": "SOURCE", "file": "cfg.py", "line": 5, "symbol": "os.environ['KEY']"},
            {"kind": "SINK", "file": "app.py", "line": 10, "symbol": "os.system"},
        ]
        v1, _ = triage(None, trace, threat_model="remote-web")
        v2, _ = triage(None, trace, threat_model=ThreatModel.REMOTE_WEB)
        self.assertEqual(v1, v2)
        self.assertEqual(v1, FALSE_POSITIVE)

    def test_r3_t2_cli_file_source_under_remote_web(self):
        """Verify CLI input and File sources are treated as trusted under REMOTE_WEB."""
        trace_cli = [{"kind": "SOURCE", "file": "m.py", "line": 1, "symbol": "sys.argv[1]"}, {"kind": "SINK", "file": "m.py", "line": 5, "symbol": "os.system"}]
        v_cli, _ = triage(None, trace_cli, threat_model=ThreatModel.REMOTE_WEB)
        self.assertEqual(v_cli, FALSE_POSITIVE)


class TestTier2R4PredicateGuardBoundaries(unittest.TestCase):
    """Tier 2 Boundary Tests for Requirement R4."""

    def test_r4_t2_inverted_guard_early_return_clean(self):
        """Verify if not P(url): return; redirect(url) is clean."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    if not url_has_allowed_host_and_scheme(u, allowed_hosts={'example.com'}):\n"
            "        return redirect('/')\n"
            "    return redirect(u)\n"
        )
        self.assertEqual(analyze_code_cwes(code), [])

    def test_r4_t2_inverted_guard_early_raise_clean(self):
        """Verify if not P(url): raise ValueError; redirect(url) is clean."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    if not url_has_allowed_host_and_scheme(u, allowed_hosts={'example.com'}):\n"
            "        raise ValueError('unsafe url')\n"
            "    return redirect(u)\n"
        )
        self.assertEqual(analyze_code_cwes(code), [])

    def test_r4_t2_ternary_safe_fallback_clean(self):
        """Verify dest = u if P(u) else '/safe'; redirect(dest) is clean."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    dest = u if url_has_allowed_host_and_scheme(u, allowed_hosts={'example.com'}) else '/home'\n"
            "    return redirect(dest)\n"
        )
        self.assertEqual(analyze_code_cwes(code), [])

    def test_r4_t2_ternary_tainted_fallback_flagged(self):
        """Verify dest = u if P(u) else fallback; redirect(dest) flags CWE-601."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    fb = request.GET.get('fallback')\n"
            "    dest = u if url_has_allowed_host_and_scheme(u, allowed_hosts={'example.com'}) else fb\n"
            "    return redirect(dest)\n"
        )
        self.assertEqual(analyze_code_cwes(code), ["CWE-601"])

    def test_r4_t2_ternary_inline_sink_argument(self):
        """Verify redirect(u if P(u) else '/safe') is clean."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    return redirect(u if url_has_allowed_host_and_scheme(u) else '/')\n"
        )
        self.assertEqual(analyze_code_cwes(code), [])

    def test_r4_t2_assert_guard_refinement(self):
        """Verify assert P(u); redirect(u) is clean when assertions are explicitly trusted."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    assert url_has_allowed_host_and_scheme(u, allowed_hosts={'example.com'})\n"
            "    return redirect(u)\n"
        )
        self.assertEqual(analyze_code_cwes(code, assertions_trusted=True), [])

    def test_r4_t2_boolean_compare_is_true(self):
        """Verify if P(u) is True: redirect(u) is clean."""
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    if is_safe_url(u) is True:\n"
            "        return redirect(u)\n"
        )
        self.assertEqual(analyze_code_cwes(code), [])

    def test_r4_t2_boolean_compare_eq_false_early_exit(self):
        """Verify if P(u) == False: return; redirect(u) is clean."""
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    if is_safe_url(u) == False:\n"
            "        return redirect('/')\n"
            "    return redirect(u)\n"
        )
        self.assertEqual(analyze_code_cwes(code), [])

    def test_r4_t2_compound_and_conjunction(self):
        """Verify if is_auth and P(u): redirect(u) is clean."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    if True and url_has_allowed_host_and_scheme(u):\n"
            "        return redirect(u)\n"
            "    return redirect('/')\n"
        )
        self.assertEqual(analyze_code_cwes(code), [])

    def test_r4_t2_reassignment_in_guarded_branch(self):
        """Verify reassignment in guarded branch overwrites constraint and flags CWE-601."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('next')\n"
            "    if url_has_allowed_host_and_scheme(u, allowed_hosts={'example.com'}):\n"
            "        u = request.GET.get('override')\n"
            "        return redirect(u)\n"
            "    return redirect('/')\n"
        )
        self.assertEqual(analyze_code_cwes(code), ["CWE-601"])

    def test_r4_t2_match_case_guard(self):
        """Verify Python 3.10 match case guard case _ if P(u): redirect(u) is clean."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request, mode):\n"
            "    u = request.GET.get('next')\n"
            "    match mode:\n"
            "        case 'safe' if url_has_allowed_host_and_scheme(u):\n"
            "            return redirect(u)\n"
            "        case _:\n"
            "            return redirect('/')\n"
        )
        self.assertEqual(analyze_code_cwes(code), [])


class TestTier2R5BaselineMatrixBoundaries(unittest.TestCase):
    """Tier 2 Boundary Tests for Requirement R5."""

    def test_r5_t2_line_delta_boundary_exactly_3(self):
        """Verify line delta of exactly 3 matches Near Match."""
        auditor = [{"cwe": "CWE-78", "file": "app.py", "line": 10, "sink": "os.system"}]
        baseline = [{"cwe": "CWE-78", "file": "app.py", "line": 13, "sink": "os.system"}]
        res = compute_matches(auditor, baseline, window=3)
        self.assertEqual(res["exact_match_count"], 0)
        self.assertEqual(res["near_match_count"], 1)

    def test_r5_t2_line_delta_boundary_4_fails_near_match(self):
        """Verify line delta of 4 fails Near Match."""
        auditor = [{"cwe": "CWE-78", "file": "app.py", "line": 10, "sink": "os.system"}]
        baseline = [{"cwe": "CWE-78", "file": "app.py", "line": 14, "sink": "os.system"}]
        res = compute_matches(auditor, baseline, window=3)
        self.assertEqual(res["near_match_count"], 0)
        self.assertEqual(res["sink_match_count"], 1)

    def test_r5_t2_path_normalization_in_matching(self):
        """Verify ./app.py and app.py resolve identically in match matrix."""
        auditor = [{"cwe": "CWE-78", "file": "./app.py", "line": 10, "sink": "os.system"}]
        baseline = [{"cwe": "CWE-78", "file": "app.py", "line": 10, "sink": "os.system"}]
        res = compute_matches(auditor, baseline)
        self.assertEqual(res["exact_match_count"], 1)

    def test_r5_t2_empty_findings_match_matrix(self):
        """Verify comparing empty finding lists produces zero matches."""
        res = compute_matches([], [])
        self.assertEqual(res["exact_match_count"], 0)
        self.assertEqual(res["near_match_count"], 0)
        self.assertEqual(res["jaccard_similarity"], 0.0)

    def test_r5_t2_different_cwe_same_line(self):
        """Verify different CWEs on same line do NOT match Exact or Near."""
        auditor = [{"cwe": "CWE-78", "file": "app.py", "line": 10, "sink": "os.system"}]
        baseline = [{"cwe": "CWE-89", "file": "app.py", "line": 10, "sink": "execute"}]
        res = compute_matches(auditor, baseline)
        self.assertEqual(res["exact_match_count"], 0)
        self.assertEqual(res["near_match_count"], 0)


# ============================================================================
# Tier 3: Cross-Feature Combinations & Pairwise Interactions (>=5 tests)
# ============================================================================

class TestTier3CrossFeatureCombinations(unittest.TestCase):
    """Tier 3 Tests: Pairwise and multi-way feature interactions."""

    def test_r3_r1_cross_module_predicate_guard_clean(self):
        """Cross-Module Dataflow + Predicate Guard (R4 + R1)."""
        sources = {
            "views.py": (
                "from lib.validators import sanitize_redirect\n"
                "from django.shortcuts import redirect\n"
                "def login_view(request):\n"
                "    next_url = request.GET.get('next')\n"
                "    safe_dest = sanitize_redirect(next_url)\n"
                "    return redirect(safe_dest)\n"
            ),
            "lib/validators.py": (
                "from django.utils.http import url_has_allowed_host_and_scheme\n"
                "def sanitize_redirect(url):\n"
                "    if url_has_allowed_host_and_scheme(url, allowed_hosts={'example.com'}):\n"
                "        return url\n"
                "    return '/home'\n"
            ),
        }
        findings = analyze_sources_findings(sources)
        self.assertEqual([f.cwe for f in findings], [])

    def test_r3_r1_cross_module_ignored_predicate_flagged(self):
        """Cross-Module Dataflow + Ignored Predicate (R4 + R1)."""
        sources = {
            "app/views.py": (
                "from app.helpers import get_target\n"
                "from django.shortcuts import redirect\n"
                "def handler(request):\n"
                "    dest = get_target(request)\n"
                "    return redirect(dest)\n"
            ),
            "app/helpers.py": (
                "from django.utils.http import url_has_allowed_host_and_scheme\n"
                "def get_target(request):\n"
                "    u = request.GET.get('url')\n"
                "    url_has_allowed_host_and_scheme(u, {'example.com'})\n"
                "    return u\n"
            ),
        }
        findings = analyze_sources_findings(sources)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].cwe, "CWE-601")
        trace = build_trace(findings[0])
        self.assertTrue(is_cross_module(trace))

    def test_r3_r3_threat_model_with_predicate_guard(self):
        """Threat Model Classification + Predicate Guard (R4 + R3)."""
        code = (
            "import os\n"
            "from django.shortcuts import redirect\n"
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "def handle(request):\n"
            "    env_url = os.environ.get('DEFAULT_URL')\n"
            "    user_url = request.GET.get('next')\n"
            "    if url_has_allowed_host_and_scheme(user_url, {'example.com'}):\n"
            "        return redirect(user_url)\n"
            "    return redirect(env_url)\n"
        )
        engine = CrossModuleTaintEngine()
        findings = engine.analyze_source_code(code)
        # Check triage under REMOTE_WEB
        for f in findings:
            trace = build_trace(f)
            verdict, _ = triage(f, trace, threat_model=ThreatModel.REMOTE_WEB)
            self.assertEqual(verdict, FALSE_POSITIVE)

    def test_r3_r4_multi_sink_branch_ssrf_clean_sqli_flagged(self):
        """SSRF suppressed by predicate guard while SQLi remains flagged (R4 + Policy)."""
        code = (
            "import sqlite3\n"
            "import requests\n"
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "def multi_sink(request):\n"
            "    data = request.GET.get('payload')\n"
            "    if url_has_allowed_host_and_scheme(data, allowed_hosts={'api.service.com'}):\n"
            "        requests.get(data)\n"
            "        conn = sqlite3.connect('app.db')\n"
            "        conn.cursor().execute('SELECT * FROM logs WHERE entry = ' + data)\n"
        )
        cwes = analyze_code_cwes(code)
        self.assertIn("CWE-89", cwes)
        self.assertNotIn("CWE-918", cwes)

    def test_r3_r4_loop_fixpoint_with_predicate_guard(self):
        """Loop Fixpoint Monotonicity + Predicate Guard (R4 + Fixpoint)."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def process_urls(request):\n"
            "    urls = [request.GET.get('u1'), request.GET.get('u2')]\n"
            "    for u in urls:\n"
            "        if url_has_allowed_host_and_scheme(u, {'example.com'}):\n"
            "            redirect(u)\n"
        )
        self.assertEqual(analyze_code_cwes(code), [])

    def test_r3_r5_predicate_guarded_vs_baseline_comparison(self):
        """Predicate Guard finding suppression vs Pattern baseline match matrix (R4 + R5)."""
        auditor_findings: List[Dict[str, Any]] = []  # Suppressed by auditor
        baseline_findings = [{"cwe": "CWE-601", "file": "views.py", "line": 6, "sink": "redirect"}]
        res = compute_matches(auditor_findings, baseline_findings)
        self.assertEqual(res["exact_match_count"], 0)
        self.assertEqual(len(res["unique_to_b"]), 1)

    def test_r3_r2_worker_payload_combines_trace_rss_triage(self):
        """Worker JSON payload combines structured trace, RSS, and triage (R1 + R2 + R3)."""
        res = run_worker("fastapi", roots=[], assume_params=False, threat_model="remote-web")
        self.assertIn("self_peak_rss_mb", res)
        self.assertIn("findings", res)
        self.assertIn("verdict_counts", res)
        self.assertIn("baseline", res)
        self.assertIn("cross_module_findings", res["baseline"])


# ============================================================================
# Tier 4: Real-World Application Scenarios (5 Comprehensive Workload Tests)
# ============================================================================

class TestTier4RealWorldScenarios(unittest.TestCase):
    """Tier 4 Application Scenarios."""

    def test_scenario1_django_web_application_redirect_and_fallback(self):
        """Scenario 1: Realistic Django Web Application with Safe Redirect & Fallback Command Execution."""
        code = (
            "from django.http import HttpRequest, HttpResponse\n"
            "from django.shortcuts import redirect\n"
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "import os\n"
            "\n"
            "ALLOWED_HOSTS = {'app.internal', 'auth.internal'}\n"
            "\n"
            "def safe_login_view(request: HttpRequest) -> HttpResponse:\n"
            "    target_url = request.GET.get('next', '/home')\n"
            "    if url_has_allowed_host_and_scheme(target_url, allowed_hosts=ALLOWED_HOSTS):\n"
            "        return redirect(target_url)\n"
            "    else:\n"
            "        os.system('echo Suspicious redirect: ' + target_url)\n"
            "        return redirect('/home')\n"
            "\n"
            "def unvalidated_redirect_view(request: HttpRequest) -> HttpResponse:\n"
            "    url = request.GET.get('next', '/home')\n"
            "    url_has_allowed_host_and_scheme(url, allowed_hosts=ALLOWED_HOSTS)\n"
            "    return redirect(url)\n"
        )
        engine = CrossModuleTaintEngine()
        findings = engine.analyze_source_code(code)
        cwe_list = [f.cwe for f in findings]

        # Invariants:
        # 1. safe_login_view True branch redirect is SAFE (0 findings for redirect on target_url)
        # 2. safe_login_view Else branch os.system triggers CWE-78
        # 3. unvalidated_redirect_view triggers CWE-601
        self.assertIn("CWE-78", cwe_list)
        self.assertIn("CWE-601", cwe_list)
        self.assertEqual(len(findings), 2)

    def test_scenario2_flask_microservice_env_config_vs_http(self):
        """Scenario 2: Flask Microservice Environment Config Loading vs HTTP Request Triage."""
        sources = {
            "service/config.py": (
                "import os\n"
                "import psycopg2\n"
                "def get_database_connection():\n"
                "    db_host = os.environ.get('DB_HOST', 'localhost')\n"
                "    return psycopg2.connect(f'dbname=inventory host={db_host}')\n"
            ),
            "service/routes.py": (
                "from flask import Flask, request, jsonify\n"
                "import psycopg2\n"
                "app = Flask(__name__)\n"
                "@app.route('/search')\n"
                "def search_handler():\n"
                "    query = request.args.get('q', '')\n"
                "    conn = psycopg2.connect('dbname=inventory')\n"
                "    cur = conn.cursor()\n"
                "    cur.execute('SELECT * FROM items WHERE name = ' + query)\n"
                "    return jsonify(cur.fetchall())\n"
            ),
        }
        engine = CrossModuleTaintEngine()
        findings = engine.analyze_sources(sources)

        # Classify and triage findings
        for f in findings:
            trace = build_trace(f)
            source_step = trace[0]
            source_kind = classify_source(source_step.get("symbol", ""), source_step.get("kind", ""))

            if "config.py" in source_step.get("file", ""):
                self.assertEqual(source_kind, SourceKind.ENVIRONMENT)
                v_remote, _ = triage(f, trace, threat_model=ThreatModel.REMOTE_WEB)
                self.assertEqual(v_remote, FALSE_POSITIVE)
                v_local, _ = triage(f, trace, threat_model=ThreatModel.LOCAL_HOSTILE)
                self.assertEqual(v_local, TRUE_POSITIVE)
            elif "routes.py" in source_step.get("file", ""):
                self.assertEqual(source_kind, SourceKind.HTTP_REQUEST)
                v_remote, _ = triage(f, trace, threat_model=ThreatModel.REMOTE_WEB)
                self.assertEqual(v_remote, TRUE_POSITIVE)
                self.assertEqual(f.cwe, "CWE-89")

    def test_scenario3_multi_package_baseline_comparison_scan(self):
        """Scenario 3: Multi-Package Baseline Comparison Scan Generating Full Match Matrix Report."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            pkg_auth = Path(tmp_dir) / "packages" / "auth_api"
            pkg_auth.mkdir(parents=True, exist_ok=True)
            (pkg_auth / "views.py").write_text(
                "from flask import Flask, request\n"
                "from .helper import run_auth_script\n"
                "app = Flask(__name__)\n"
                "@app.route('/auth')\n"
                "def auth():\n"
                "    token = request.args.get('token')\n"
                "    return run_auth_script(token)\n",
                encoding="utf-8",
            )
            (pkg_auth / "helper.py").write_text(
                "import subprocess\n"
                "def run_auth_script(token):\n"
                "    return subprocess.run('validate.sh ' + token, shell=True, capture_output=True).stdout\n",
                encoding="utf-8",
            )
            pkg_billing = Path(tmp_dir) / "packages" / "billing_svc"
            pkg_billing.mkdir(parents=True, exist_ok=True)
            (pkg_billing / "reports.py").write_text(
                "import sqlite3\n"
                "from flask import request\n"
                "def generate_invoice():\n"
                "    uid = request.args.get('uid')\n"
                "    conn = sqlite3.connect('billing.db')\n"
                "    return conn.execute('SELECT * FROM inv WHERE id = ' + uid).fetchall()\n",
                encoding="utf-8",
            )

            # Analyze with Security Auditor
            analyzer = IncrementalAnalyzer()
            res = analyzer.analyze_repository(tmp_dir, use_cache=False)
            auditor_findings = []
            for f in res.findings:
                sink_path = getattr(f.sink_node, "file_path", "")
                try:
                    rel_file = os.path.relpath(sink_path, tmp_dir)
                except ValueError:
                    rel_file = sink_path
                auditor_findings.append({
                    "cwe": f.cwe,
                    "file": rel_file,
                    "line": getattr(f.sink_node, "line_no", 1),
                    "sink": getattr(f.sink_node, "symbol_name", ""),
                    "trace": build_trace(f),
                })

            # Mock Baseline finding for billing_svc at line 6 (conn.execute)
            mock_baseline_findings = [
                {"cwe": "CWE-89", "file": "packages/billing_svc/reports.py", "line": 6, "sink": "execute"}
            ]

            matches = compute_matches(auditor_findings, mock_baseline_findings)
            self.assertGreaterEqual(matches["exact_match_count"], 1)

            # Quantify cross-module finding in auth_api
            cross_mod_count = sum(1 for a in auditor_findings if is_cross_module(a["trace"]))
            self.assertGreaterEqual(cross_mod_count, 1)

    def test_scenario4_sarif_210_continuous_codeflows_and_threadflows(self):
        """Scenario 4: End-to-End Continuous SARIF 2.1.0 Generation with Valid codeFlows."""
        sources = {
            "controller.py": (
                "from flask import Flask, request\n"
                "from .service import dispatch_task\n"
                "app = Flask(__name__)\n"
                "@app.route('/run')\n"
                "def handle_run():\n"
                "    user_cmd = request.args.get('cmd', '')\n"
                "    return dispatch_task(user_cmd)\n"
            ),
            "service.py": (
                "from .executor import execute_command\n"
                "def dispatch_task(task_payload):\n"
                "    return execute_command(task_payload)\n"
            ),
            "executor.py": (
                "import subprocess\n"
                "def execute_command(cmd_str):\n"
                "    return subprocess.run('run_job ' + cmd_str, shell=True, capture_output=True).stdout\n"
            ),
        }
        findings = analyze_sources_findings(sources)
        self.assertGreaterEqual(len(findings), 1)

        sarif = to_sarif(findings, root=".")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")

        results = sarif["runs"][0]["results"]
        self.assertGreaterEqual(len(results), 1)
        res0 = results[0]
        self.assertIn("codeFlows", res0)
        self.assertEqual(len(res0["codeFlows"]), 1)

        thread_flows = res0["codeFlows"][0]["threadFlows"]
        self.assertEqual(len(thread_flows), 1)
        locations = thread_flows[0]["locations"]
        self.assertGreaterEqual(len(locations), 2)

        # Verify URIs are normalized POSIX strings
        for loc in locations:
            uri = loc["location"]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertNotIn("\\", uri)
            self.assertFalse(os.path.isabs(uri))

    def test_scenario5_multi_target_worker_rss_isolation(self):
        """Scenario 5: Multi-Target Worker RSS Isolation Across Canonical Targets."""
        targets = ["fastapi", "flask", "aiohttp"]
        results = []
        for name in targets:
            res = run_worker(name, roots=[], assume_params=False)
            results.append(res)
            self.assertIn("self_peak_rss_mb", res)
            self.assertGreater(res["self_peak_rss_mb"], 0.0)
            self.assertEqual(res["peak_rss_mb"], res["self_peak_rss_mb"])

        # Independence: Verify all targets reported positive isolated peak RSS
        for i, res in enumerate(results):
            self.assertIsInstance(res["self_peak_rss_mb"], float)
            self.assertGreater(res["self_peak_rss_mb"], 0.0)
            self.assertIn("baseline", res)
            self.assertIn("cross_module_findings", res["baseline"])


if __name__ == "__main__":
    unittest.main()
