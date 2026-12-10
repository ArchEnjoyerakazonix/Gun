"""Unit and integration tests for SAST Baseline Runner and Multi-Tier Match Matrix Engine.

Validates:
- BaselineRunner / BaselineOrchestrator CLI execution and error handling.
- Mocked subprocess executions (Bandit exit code 1, Semgrep JSON, fallback on missing binaries).
- Version extraction, ruleset SHA256 hashing, timing measurement, and raw JSON disk persistence.
- NormalizedFinding conversions from Auditor, Bandit, and Semgrep outputs.
- AST and symbol sink canonicalization (receiver stripping, alias mapping).
- Multi-tier match matrices (Exact, Near +/- 3 boundary lines, Sink-Match).
- Greedy bipartite 1-to-1 matching and deduplication.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Dual-import compatibility pattern
try:
    from benchmarks.runners.baseline_runner import (
        BaselineFinding,
        BaselineOrchestrator,
        BaselineResult,
        BaselineRunner,
        NormalizedFinding,
        normalize_auditor_findings,
        normalize_bandit_findings,
        normalize_semgrep_findings,
        normalize_codeql_findings,
        normalize_sonarqube_findings,
    )
    from benchmarks.runners.baselines import (
        MatchMatrix,
        MatchPair,
        PairwiseMatchReport,
        TierMatches,
        compute_match_matrices,
        compute_matches,
        compute_multi_tool_matrix,
        extract_sink_from_code,
        normalize_cwe,
        normalize_path,
        normalize_sink,
    )
except ImportError:
    from benchmarks.runners.baseline_runner import (
        BaselineFinding,
        BaselineOrchestrator,
        BaselineResult,
        BaselineRunner,
        NormalizedFinding,
        normalize_auditor_findings,
        normalize_bandit_findings,
        normalize_semgrep_findings,
        normalize_codeql_findings,
        normalize_sonarqube_findings,
    )
    from benchmarks.runners.baselines import (
        MatchMatrix,
        MatchPair,
        PairwiseMatchReport,
        TierMatches,
        compute_match_matrices,
        compute_matches,
        compute_multi_tool_matrix,
        extract_sink_from_code,
        normalize_cwe,
        normalize_path,
        normalize_sink,
    )


# ---------------------------------------------------------------------------
# Test Fixtures & Mock Constants
# ---------------------------------------------------------------------------

BANDIT_SAMPLE_RESULTS = {
    "errors": [],
    "generated_at": "2026-08-21T11:45:00Z",
    "metrics": {
        "_totals": {"CONFIDENCE.HIGH": 2.0, "SEVERITY.HIGH": 1.0, "SEVERITY.MEDIUM": 1.0, "loc": 100}
    },
    "results": [
        {
            "code": "subprocess.run(cmd, shell=True)\n",
            "filename": "app/routes.py",
            "issue_confidence": "HIGH",
            "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"},
            "issue_severity": "HIGH",
            "issue_text": "Consider possible security implications associated with subprocess module.",
            "line_number": 14,
            "test_id": "B602",
            "test_name": "subprocess_popen_with_shell_equals_true"
        },
        {
            "code": "cursor.execute(f'SELECT * FROM users WHERE id = {uid}')\n",
            "filename": "app/db.py",
            "issue_confidence": "HIGH",
            "issue_cwe": {"id": 89, "link": "https://cwe.mitre.org/data/definitions/89.html"},
            "issue_severity": "MEDIUM",
            "issue_text": "Possible SQL injection vector through string-based query construction.",
            "line_number": 43,
            "test_id": "B608",
            "test_name": "hardcoded_sql_expressions"
        }
    ]
}

SEMGREP_SAMPLE_RESULTS = {
    "errors": [],
    "paths": {"scanned": ["app/routes.py", "app/db.py"]},
    "results": [
        {
            "check_id": "python.lang.security.audit.dangerous-subprocess-use.dangerous-subprocess-use",
            "extra": {
                "engine_kind": "OSS",
                "lines": "subprocess.run(cmd, shell=True)",
                "message": "Detected dangerous subprocess call with shell=True",
                "metadata": {
                    "cwe": ["CWE-78: Improper Neutralization of Special Elements in OS Command ('OS Command Injection')"],
                    "owasp": ["A03:2021 - Injection"]
                },
                "severity": "ERROR"
            },
            "path": "app/routes.py",
            "start": {"col": 5, "line": 14}
        },
        {
            "check_id": "python.lang.security.audit.formatted-sql-query.formatted-sql-query",
            "extra": {
                "engine_kind": "OSS",
                "lines": "cursor.execute(f'SELECT * FROM users WHERE id = {uid}')",
                "message": "User data flowing into SQL query construction",
                "metadata": {
                    "cwe": "CWE-89: Improper Neutralization of Special Elements in SQL Command ('SQL Injection')",
                    "owasp": ["A03:2021 - Injection"]
                },
                "severity": "WARNING"
            },
            "path": "app/db.py",
            "start": {"col": 5, "line": 43}
        }
    ],
    "version": "1.50.0"
}


# ---------------------------------------------------------------------------
# Test Cases: CLI Execution & Fallbacks
# ---------------------------------------------------------------------------

class TestBaselineRunnerCLI(unittest.TestCase):
    def setUp(self):
        self.runner = BaselineRunner()

    @patch("shutil.which", return_value="/usr/bin/bandit")
    @patch("os.path.isfile", return_value=True)
    @patch("os.access", return_value=True)
    @patch("subprocess.run")
    def test_bandit_execution_with_findings_exit_code_1(self, mock_subp, mock_access, mock_isfile, mock_which):
        """Bandit standard finding exit code 1 must be treated as success and parsed."""
        mock_subp.return_value = subprocess.CompletedProcess(
            args=["bandit", "-r", "-f", "json", "-q", "app"],
            returncode=1,
            stdout=json.dumps(BANDIT_SAMPLE_RESULTS),
            stderr=""
        )
        result = self.runner.run_bandit(["app"], target_name="test_target")
        self.assertEqual(result.status, "success")
        self.assertEqual(len(result.findings), 2)
        self.assertEqual(result.findings[0].cwe, "CWE-78")
        self.assertEqual(result.findings[0].file, "app/routes.py")
        self.assertEqual(result.findings[0].line, 14)
        self.assertEqual(result.findings[1].cwe, "CWE-89")
        self.assertEqual(result.findings[1].file, "app/db.py")

    @patch("shutil.which", return_value="/usr/bin/bandit")
    @patch("os.path.isfile", return_value=True)
    @patch("os.access", return_value=True)
    @patch("subprocess.run")
    def test_bandit_execution_clean_exit_code_0(self, mock_subp, mock_access, mock_isfile, mock_which):
        """Bandit clean scan exit code 0 must produce 0 findings."""
        mock_subp.return_value = subprocess.CompletedProcess(
            args=["bandit"],
            returncode=0,
            stdout=json.dumps({"results": [], "errors": []}),
            stderr=""
        )
        result = self.runner.run_bandit(["app"])
        self.assertEqual(result.status, "success")
        self.assertEqual(len(result.findings), 0)

    @patch("shutil.which", return_value="/usr/bin/bandit")
    @patch("os.path.isfile", return_value=True)
    @patch("os.access", return_value=True)
    @patch("subprocess.run")
    def test_bandit_execution_syntax_error_exit_code_2(self, mock_subp, mock_access, mock_isfile, mock_which):
        """Bandit CLI syntax error (exit code 2) must set status=failed."""
        mock_subp.return_value = subprocess.CompletedProcess(
            args=["bandit"],
            returncode=2,
            stdout="",
            stderr="bandit: error: unrecognized arguments: --invalid-flag"
        )
        result = self.runner.run_bandit(["app"])
        self.assertEqual(result.status, "failed")
        self.assertEqual(len(result.findings), 0)
        self.assertIn("unrecognized arguments", result.error_message or "")

    @patch("shutil.which", return_value="/usr/bin/semgrep")
    @patch("os.path.isfile", return_value=True)
    @patch("os.access", return_value=True)
    @patch("subprocess.run")
    def test_semgrep_execution_with_findings_exit_code_0(self, mock_subp, mock_access, mock_isfile, mock_which):
        """Semgrep scan with exit code 0 must parse findings correctly."""
        mock_subp.return_value = subprocess.CompletedProcess(
            args=["semgrep"],
            returncode=0,
            stdout=json.dumps(SEMGREP_SAMPLE_RESULTS),
            stderr=""
        )
        result = self.runner.run_semgrep(["app"], target_name="test_target")
        self.assertEqual(result.status, "success")
        self.assertEqual(len(result.findings), 2)
        self.assertEqual(result.findings[0].cwe, "CWE-78")
        self.assertEqual(result.findings[0].file, "app/routes.py")
        self.assertEqual(result.findings[1].cwe, "CWE-89")

    @patch("shutil.which", return_value="/usr/bin/semgrep")
    @patch("os.path.isfile", return_value=True)
    @patch("os.access", return_value=True)
    @patch("subprocess.run")
    def test_semgrep_execution_blocking_exit_code_1_with_valid_json(self, mock_subp, mock_access, mock_isfile, mock_which):
        """Semgrep exit code 1 with valid JSON on stdout must be treated as successful scan."""
        mock_subp.return_value = subprocess.CompletedProcess(
            args=["semgrep"],
            returncode=1,
            stdout=json.dumps(SEMGREP_SAMPLE_RESULTS),
            stderr=""
        )
        result = self.runner.run_semgrep(["app"])
        self.assertEqual(result.status, "success")
        self.assertEqual(len(result.findings), 2)

    @patch("shutil.which", return_value=None)
    @patch.dict(os.environ, {}, clear=True)
    def test_missing_binary_fallback_bandit(self, mock_which):
        """When bandit is missing from PATH, runner must return unavailable status gracefully."""
        runner = BaselineRunner(bandit_bin=None)
        result = runner.run_bandit(["app"])
        self.assertEqual(result.status, "unavailable")
        self.assertEqual(result.version, "unavailable")
        self.assertEqual(len(result.findings), 0)

    @patch("shutil.which", return_value=None)
    @patch.dict(os.environ, {}, clear=True)
    def test_missing_binary_fallback_semgrep(self, mock_which):
        """When semgrep is missing from PATH, runner must return unavailable status gracefully."""
        runner = BaselineRunner(semgrep_bin=None)
        result = runner.run_semgrep(["app"])
        self.assertEqual(result.status, "unavailable")
        self.assertEqual(result.version, "unavailable")
        self.assertEqual(len(result.findings), 0)

    @patch("shutil.which", return_value="/usr/bin/bandit")
    @patch("os.path.isfile", return_value=True)
    @patch("os.access", return_value=True)
    @patch("subprocess.run", side_effect=FileNotFoundError("No such file or directory"))
    def test_subprocess_filenotfound_resilience(self, mock_subp, mock_access, mock_isfile, mock_which):
        """Subprocess FileNotFoundError must be caught and return unavailable status."""
        result = self.runner.run_bandit(["app"])
        self.assertEqual(result.status, "unavailable")
        self.assertEqual(len(result.findings), 0)

    @patch("shutil.which", return_value="/usr/bin/bandit")
    @patch("os.path.isfile", return_value=True)
    @patch("os.access", return_value=True)
    @patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="bandit", timeout=300))
    def test_subprocess_timeout_handling(self, mock_subp, mock_access, mock_isfile, mock_which):
        """Subprocess TimeoutExpired must set status=timeout without crashing."""
        result = self.runner.run_bandit(["app"])
        self.assertEqual(result.status, "timeout")

    @patch("shutil.which", side_effect=lambda bin_name: f"/usr/bin/{bin_name}")
    @patch("os.path.isfile", return_value=True)
    @patch("os.access", return_value=True)
    @patch("subprocess.run")
    def test_run_all(self, mock_subp, mock_access, mock_isfile, mock_which):
        """run_all must invoke both Bandit and Semgrep."""
        mock_subp.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps({"results": []}), stderr=""
        )
        results = self.runner.run_all(["app"], target_name="unified")
        self.assertIn("bandit", results)
        self.assertIn("semgrep", results)
        self.assertEqual(results["bandit"].status, "success")
        self.assertEqual(results["semgrep"].status, "success")


# ---------------------------------------------------------------------------
# Test Cases: Metadata, Version & Artifact Persistence
# ---------------------------------------------------------------------------

class TestBaselineMetadataAndPersistence(unittest.TestCase):
    def setUp(self):
        self.runner = BaselineRunner()

    @patch("shutil.which", return_value="/usr/bin/bandit")
    @patch("os.path.isfile", return_value=True)
    @patch("os.access", return_value=True)
    @patch("subprocess.run")
    def test_version_extraction_bandit(self, mock_subp, mock_access, mock_isfile, mock_which):
        """Bandit version must be extracted from --version stdout."""
        mock_subp.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="bandit 1.7.5\n", stderr="")
        v = self.runner.get_bandit_version()
        self.assertIn("1.7.5", v)

    @patch("shutil.which", return_value="/usr/bin/semgrep")
    @patch("os.path.isfile", return_value=True)
    @patch("os.access", return_value=True)
    @patch("subprocess.run")
    def test_version_extraction_semgrep(self, mock_subp, mock_access, mock_isfile, mock_which):
        """Semgrep version must be extracted from --version stdout."""
        mock_subp.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="1.50.0\n", stderr="")
        v = self.runner.get_semgrep_version()
        self.assertEqual(v, "1.50.0")

    @patch("shutil.which", return_value=None)
    @patch.dict(os.environ, {}, clear=True)
    def test_version_extraction_unavailable_fallback(self, mock_which):
        """When binaries are absent, version should return 'unavailable'."""
        runner = BaselineRunner(bandit_bin=None, semgrep_bin=None)
        self.assertEqual(runner.get_bandit_version(), "unavailable")
        self.assertEqual(runner.get_semgrep_version(), "unavailable")

    def test_ruleset_sha256_calculation(self):
        """Ruleset hashes must return 16-character hexadecimal strings."""
        h1 = self.runner.get_bandit_ruleset_hash()
        h2 = self.runner.get_semgrep_ruleset_hash()
        self.assertEqual(len(h1), 16)
        self.assertEqual(len(h2), 16)
        self.assertEqual(h1, self.runner.get_bandit_ruleset_hash())

    def test_ruleset_hash_determinism_and_sensitivity(self):
        """Ruleset hash should vary when a custom config file is provided."""
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("profiles: [custom]")
            temp_config = f.name
        try:
            custom_hash = self.runner.get_bandit_ruleset_hash(temp_config)
            default_hash = self.runner.get_bandit_ruleset_hash()
            self.assertEqual(len(custom_hash), 16)
            self.assertNotEqual(custom_hash, default_hash)
        finally:
            if os.path.exists(temp_config):
                os.remove(temp_config)

    @patch("shutil.which", return_value="/usr/bin/bandit")
    @patch("os.path.isfile", return_value=True)
    @patch("os.access", return_value=True)
    @patch("subprocess.run")
    def test_raw_json_artifact_persistence_bandit(self, mock_subp, mock_access, mock_isfile, mock_which):
        """Raw JSON output must be persisted to disk when out_dir is provided."""
        mock_subp.return_value = subprocess.CompletedProcess(
            args=[], returncode=1, stdout=json.dumps(BANDIT_SAMPLE_RESULTS), stderr=""
        )
        with tempfile.TemporaryDirectory() as tmp_dir:
            res = self.runner.run_bandit(["app"], out_dir=tmp_dir, target_name="flask")
            expected_path = Path(tmp_dir) / "bandit_flask_raw.json"
            self.assertTrue(expected_path.exists())
            with open(expected_path, "r", encoding="utf-8") as f:
                saved_json = json.load(f)
            self.assertEqual(saved_json["results"][0]["test_id"], "B602")
            self.assertEqual(res.raw_output_path, str(expected_path))

    @patch("shutil.which", return_value="/usr/bin/semgrep")
    @patch("os.path.isfile", return_value=True)
    @patch("os.access", return_value=True)
    @patch("subprocess.run")
    def test_raw_json_artifact_persistence_semgrep(self, mock_subp, mock_access, mock_isfile, mock_which):
        """Raw Semgrep JSON output must be persisted to disk when out_dir is provided."""
        mock_subp.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps(SEMGREP_SAMPLE_RESULTS), stderr=""
        )
        with tempfile.TemporaryDirectory() as tmp_dir:
            res = self.runner.run_semgrep(["app"], out_dir=tmp_dir, target_name="django")
            expected_path = Path(tmp_dir) / "semgrep_django_raw.json"
            self.assertTrue(expected_path.exists())
            self.assertEqual(res.raw_output_path, str(expected_path))

    @patch("shutil.which", return_value="/usr/bin/bandit")
    @patch("os.path.isfile", return_value=True)
    @patch("os.access", return_value=True)
    @patch("subprocess.run")
    def test_timing_duration_measurement(self, mock_subp, mock_access, mock_isfile, mock_which):
        """Duration seconds must be non-negative float."""
        mock_subp.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps({"results": []}), stderr=""
        )
        res = self.runner.run_bandit(["app"])
        self.assertIsInstance(res.duration_seconds, float)
        self.assertGreaterEqual(res.duration_seconds, 0.0)


# ---------------------------------------------------------------------------
# Test Cases: Finding Normalization & Sink Canonicalization
# ---------------------------------------------------------------------------

class TestFindingAndSinkNormalization(unittest.TestCase):
    def test_receiver_prefix_stripping(self):
        """normalize_sink must strip receiver prefixes while retaining method name."""
        self.assertEqual(normalize_sink("cursor.execute"), "execute")
        self.assertEqual(normalize_sink("cur.execute"), "execute")
        self.assertEqual(normalize_sink("conn.execute"), "execute")
        self.assertEqual(normalize_sink("connection.execute"), "execute")
        self.assertEqual(normalize_sink("db.execute"), "execute")
        self.assertEqual(normalize_sink("session.execute"), "execute")
        self.assertEqual(normalize_sink("cursor.executemany"), "execute")

    def test_subprocess_alias_canonicalization(self):
        """Subprocess aliases must canonicalize to 'subprocess.run'."""
        self.assertEqual(normalize_sink("subprocess.Popen"), "subprocess.run")
        self.assertEqual(normalize_sink("subprocess.call"), "subprocess.run")
        self.assertEqual(normalize_sink("subprocess.check_call"), "subprocess.run")
        self.assertEqual(normalize_sink("subprocess.check_output"), "subprocess.run")
        self.assertEqual(normalize_sink("subprocess.run"), "subprocess.run")
        self.assertEqual(normalize_sink("asyncio.create_subprocess_shell"), "subprocess.run")
        self.assertEqual(normalize_sink("asyncio.create_subprocess_exec"), "subprocess.run")

    def test_system_alias_canonicalization(self):
        """System execution aliases must canonicalize to 'os.system'."""
        self.assertEqual(normalize_sink("os.system"), "os.system")
        self.assertEqual(normalize_sink("os.popen"), "os.system")
        self.assertEqual(normalize_sink("posix.system"), "os.system")
        self.assertEqual(normalize_sink("system"), "os.system")

    def test_eval_exec_canonicalization(self):
        """Code evaluation sinks must canonicalize to 'eval'."""
        self.assertEqual(normalize_sink("eval"), "eval")
        self.assertEqual(normalize_sink("builtins.eval"), "eval")
        self.assertEqual(normalize_sink("exec"), "eval")
        self.assertEqual(normalize_sink("builtins.exec"), "eval")

    def test_file_traversal_canonicalization(self):
        """File opening / reading sinks must canonicalize to 'open'."""
        self.assertEqual(normalize_sink("open"), "open")
        self.assertEqual(normalize_sink("builtins.open"), "open")
        self.assertEqual(normalize_sink("io.open"), "open")
        self.assertEqual(normalize_sink("pathlib.Path.read_text"), "open")
        self.assertEqual(normalize_sink("Path.read_bytes"), "open")
        self.assertEqual(normalize_sink("Path.open"), "open")
        self.assertEqual(normalize_sink("flask.send_file"), "send_file")
        self.assertEqual(normalize_sink("django.http.FileResponse"), "FileResponse")

    def test_ssrf_canonicalization(self):
        """HTTP client sinks must canonicalize to 'requests.get' / 'httpx.get' / 'urllib.request.urlopen'."""
        self.assertEqual(normalize_sink("requests.get"), "requests.get")
        self.assertEqual(normalize_sink("requests.post"), "requests.get")
        self.assertEqual(normalize_sink("session.get"), "requests.get")
        self.assertEqual(normalize_sink("httpx.get"), "httpx.get")
        self.assertEqual(normalize_sink("httpx.Client.get"), "httpx.get")
        self.assertEqual(normalize_sink("urllib.request.urlopen"), "urllib.request.urlopen")

    def test_open_redirect_canonicalization(self):
        """Redirect sinks must canonicalize to 'redirect'."""
        self.assertEqual(normalize_sink("redirect"), "redirect")
        self.assertEqual(normalize_sink("flask.redirect"), "redirect")
        self.assertEqual(normalize_sink("django.shortcuts.redirect"), "redirect")
        self.assertEqual(normalize_sink("HttpResponseRedirect"), "redirect")

    def test_xss_canonicalization(self):
        """XSS sanitization/marking sinks must canonicalize to 'mark_safe'."""
        self.assertEqual(normalize_sink("mark_safe"), "mark_safe")
        self.assertEqual(normalize_sink("django.utils.safestring.mark_safe"), "mark_safe")

    def test_deserialization_canonicalization(self):
        """Deserialization sinks must canonicalize to 'pickle.loads' or 'yaml.load'."""
        self.assertEqual(normalize_sink("pickle.loads"), "pickle.loads")
        self.assertEqual(normalize_sink("pickle.load"), "pickle.loads")
        self.assertEqual(normalize_sink("yaml.load"), "yaml.load")
        self.assertEqual(normalize_sink("yaml.unsafe_load"), "yaml.load")

    def test_path_normalization_relative_posix(self):
        """Paths must be converted to relative POSIX format without leading slashes or redundant dots."""
        self.assertEqual(normalize_path("/base/app/views.py", "/base"), "app/views.py")
        self.assertEqual(normalize_path("app/views.py"), "app/views.py")
        self.assertEqual(normalize_path("./app/views.py"), "app/views.py")
        self.assertEqual(normalize_path("app\\views.py"), "app/views.py")

    def test_cwe_normalization(self):
        """CWE strings must normalize to canonical 'CWE-XX' format."""
        self.assertEqual(normalize_cwe("78"), "CWE-78")
        self.assertEqual(normalize_cwe("CWE-78"), "CWE-78")
        self.assertEqual(normalize_cwe("CWE-78: Command Injection"), "CWE-78")
        self.assertEqual(normalize_cwe(["CWE-89: SQL Injection"]), "CWE-89")
        self.assertEqual(normalize_cwe("B602"), "CWE-78")
        self.assertEqual(normalize_cwe("B608"), "CWE-89")

    def test_extract_sink_from_code(self):
        """extract_sink_from_code must parse AST call expressions."""
        self.assertEqual(extract_sink_from_code("os.system(cmd)"), "os.system")
        self.assertEqual(extract_sink_from_code("subprocess.run([a, b])"), "subprocess.run")
        self.assertEqual(extract_sink_from_code("cursor.execute(query)"), "cursor.execute")
        self.assertIsNone(extract_sink_from_code(""))

    def test_auditor_finding_normalization(self):
        """normalize_auditor_findings must extract NormalizedFinding properly."""
        class MockSink:
            file_path = "/root/app/service.py"
            line_no = 25
            symbol_name = "subprocess.Popen"

        class MockFinding:
            cwe = "CWE-78"
            severity = "HIGH"
            finding_id = "SEC-AUDIT-CWE-78"
            sink_node = MockSink()
            def to_dict(self):
                return {"id": "1"}

        norm = normalize_auditor_findings([MockFinding()], base_dir="/root")
        self.assertEqual(len(norm), 1)
        self.assertEqual(norm[0].tool, "sec-audit")
        self.assertEqual(norm[0].cwe, "CWE-78")
        self.assertEqual(norm[0].file, "app/service.py")
        self.assertEqual(norm[0].line, 25)
        self.assertEqual(norm[0].normalized_sink, "subprocess.run")

    def test_bandit_finding_normalization(self):
        """normalize_bandit_findings must convert Bandit raw output."""
        norm = normalize_bandit_findings(BANDIT_SAMPLE_RESULTS["results"], base_dir=None)
        self.assertEqual(len(norm), 2)
        self.assertEqual(norm[0].tool, "bandit")
        self.assertEqual(norm[0].cwe, "CWE-78")
        self.assertEqual(norm[0].file, "app/routes.py")
        self.assertEqual(norm[0].line, 14)
        self.assertEqual(norm[0].normalized_sink, "subprocess.run")

    def test_semgrep_finding_normalization(self):
        """normalize_semgrep_findings must convert Semgrep raw output."""
        norm = normalize_semgrep_findings(SEMGREP_SAMPLE_RESULTS["results"], base_dir=None)
        self.assertEqual(len(norm), 2)
        self.assertEqual(norm[0].tool, "semgrep")
        self.assertEqual(norm[0].cwe, "CWE-78")
        self.assertEqual(norm[0].file, "app/routes.py")
        self.assertEqual(norm[0].line, 14)
        self.assertEqual(norm[0].normalized_sink, "subprocess.run")


# ---------------------------------------------------------------------------
# Test Cases: Multi-Tier Match Matrix Computation
# ---------------------------------------------------------------------------

class TestMatchMatrixTiers(unittest.TestCase):
    def test_exact_match_positive(self):
        """Exact match requires identical CWE, file, and line."""
        f_a = NormalizedFinding(tool="sec-audit", cwe="CWE-78", file="app/routes.py", line=10, normalized_sink="subprocess.run")
        f_b = NormalizedFinding(tool="bandit", cwe="CWE-78", file="app/routes.py", line=10, normalized_sink="subprocess.run")
        report = compute_matches([f_a], [f_b], tool_a_name="sec-audit", tool_b_name="bandit")
        self.assertEqual(report.exact_matches.count, 1)
        self.assertEqual(report.exact_matches.pairs[0].line_delta, 0)
        self.assertEqual(report.exact_matches.pairs[0].tier, "EXACT")

    def test_exact_match_negatives(self):
        """Exact match fails if CWE, file, or line differs."""
        base = NormalizedFinding(tool="sec-audit", cwe="CWE-78", file="app/routes.py", line=10, normalized_sink="subprocess.run")
        diff_cwe = NormalizedFinding(tool="bandit", cwe="CWE-89", file="app/routes.py", line=10, normalized_sink="subprocess.run")
        diff_file = NormalizedFinding(tool="bandit", cwe="CWE-78", file="app/other.py", line=10, normalized_sink="subprocess.run")
        diff_line = NormalizedFinding(tool="bandit", cwe="CWE-78", file="app/routes.py", line=11, normalized_sink="subprocess.run")

        r1 = compute_matches([base], [diff_cwe])
        r2 = compute_matches([base], [diff_file])
        r3 = compute_matches([base], [diff_line])
        self.assertEqual(r1.exact_matches.count, 0)
        self.assertEqual(r2.exact_matches.count, 0)
        self.assertEqual(r3.exact_matches.count, 0)

    def test_near_match_boundary_conditions(self):
        """Near match requires identical CWE & file, and |line_a - line_b| <= 3."""
        base = NormalizedFinding(tool="sec-audit", cwe="CWE-78", file="app/routes.py", line=20, normalized_sink="subprocess.run")

        # Within boundary: delta = 0, 1, 2, 3
        for target_line, expected_delta in [(20, 0), (21, 1), (19, 1), (22, 2), (18, 2), (23, 3), (17, 3)]:
            cand = NormalizedFinding(tool="bandit", cwe="CWE-78", file="app/routes.py", line=target_line, normalized_sink="subprocess.run")
            rep = compute_matches([base], [cand])
            self.assertEqual(rep.near_matches.count, 1, f"Failed near match at line {target_line} (delta={expected_delta})")
            self.assertEqual(rep.near_matches.pairs[0].line_delta, expected_delta)

        # Outside boundary: delta = 4, 10
        for target_line in [24, 16, 30]:
            cand = NormalizedFinding(tool="bandit", cwe="CWE-78", file="app/routes.py", line=target_line, normalized_sink="subprocess.run")
            rep = compute_matches([base], [cand])
            self.assertEqual(rep.near_matches.count, 0, f"Expected NO near match at line {target_line}")

    def test_sink_match_positive_across_cwes_and_distant_lines(self):
        """Sink match succeeds on matching normalized sink and file regardless of CWE or line delta."""
        f_a = NormalizedFinding(tool="sec-audit", cwe="CWE-89", file="app/db.py", line=10, normalized_sink="execute")
        f_b = NormalizedFinding(tool="bandit", cwe="CWE-UNKNOWN", file="app/db.py", line=55, normalized_sink="execute")
        rep = compute_matches([f_a], [f_b])
        self.assertEqual(rep.exact_matches.count, 0)
        self.assertEqual(rep.near_matches.count, 0)
        self.assertEqual(rep.sink_matches.count, 1)
        self.assertEqual(rep.sink_matches.pairs[0].tier, "SINK")

    def test_sink_match_negatives(self):
        """Sink match fails if sink symbol or file differs."""
        f_a = NormalizedFinding(tool="sec-audit", cwe="CWE-78", file="app/routes.py", line=10, normalized_sink="subprocess.run")
        f_diff_sink = NormalizedFinding(tool="bandit", cwe="CWE-78", file="app/routes.py", line=10, normalized_sink="open")
        f_diff_file = NormalizedFinding(tool="bandit", cwe="CWE-78", file="app/db.py", line=10, normalized_sink="subprocess.run")

        self.assertEqual(compute_matches([f_a], [f_diff_sink]).sink_matches.count, 0)
        self.assertEqual(compute_matches([f_a], [f_diff_file]).sink_matches.count, 0)


# ---------------------------------------------------------------------------
# Test Cases: Greedy Bipartite Matching & Reporting
# ---------------------------------------------------------------------------

class TestBipartiteMatchingAndReporting(unittest.TestCase):
    def test_greedy_bipartite_one_to_one_pairing(self):
        """Multiple candidates within range must be paired 1-to-1 greedily without duplicate matching."""
        # Tool A has 2 findings at lines 10 and 12
        a1 = NormalizedFinding(tool="sec-audit", cwe="CWE-78", file="app.py", line=10, normalized_sink="subprocess.run")
        a2 = NormalizedFinding(tool="sec-audit", cwe="CWE-78", file="app.py", line=12, normalized_sink="subprocess.run")
        # Tool B has 1 finding at line 11
        b1 = NormalizedFinding(tool="bandit", cwe="CWE-78", file="app.py", line=11, normalized_sink="subprocess.run")

        rep = compute_matches([a1, a2], [b1])
        # B1 can only match one of A1 or A2
        self.assertEqual(rep.near_matches.count, 1)
        self.assertEqual(len(rep.unique_a_near), 1)
        self.assertEqual(len(rep.unique_b_near), 0)

    def test_pairwise_report_metrics_and_overlap_pct(self):
        """PairwiseMatchReport calculates accurate Jaccard overlap percentages."""
        f_a1 = NormalizedFinding(tool="sec-audit", cwe="CWE-78", file="app.py", line=10, normalized_sink="subprocess.run")
        f_a2 = NormalizedFinding(tool="sec-audit", cwe="CWE-89", file="db.py", line=20, normalized_sink="execute")
        f_b1 = NormalizedFinding(tool="bandit", cwe="CWE-78", file="app.py", line=10, normalized_sink="subprocess.run")

        rep = compute_matches([f_a1, f_a2], [f_b1])
        # 1 match out of (2 + 1 - 1) = 2 union -> 50.0%
        self.assertEqual(rep.exact_matches.count, 1)
        self.assertEqual(rep.exact_overlap_pct, 50.0)

    def test_match_matrix_to_dict_and_markdown(self):
        """MatchMatrix export formats to valid dictionary and Markdown tables."""
        f_a = NormalizedFinding(tool="sec-audit", cwe="CWE-78", file="app.py", line=10, normalized_sink="subprocess.run")
        f_b = NormalizedFinding(tool="bandit", cwe="CWE-78", file="app.py", line=10, normalized_sink="subprocess.run")
        matrix = MatchMatrix(
            target="test_target",
            tool_findings={"sec-audit": [f_a], "bandit": [f_b]},
            pairwise_reports={("sec-audit", "bandit"): compute_matches([f_a], [f_b])}
        )
        d = matrix.to_dict()
        self.assertEqual(d["target"], "test_target")
        self.assertIn("exact_matches", d["matrices"])

        md = matrix.to_markdown()
        self.assertIn("| Exact Match |", md)
        self.assertIn("test_target", md)

    def test_compute_multi_tool_matrix(self):
        """compute_multi_tool_matrix generates 3-way comparisons."""
        f_a = NormalizedFinding(tool="sec-audit", cwe="CWE-78", file="app.py", line=10, normalized_sink="subprocess.run")
        f_b = NormalizedFinding(tool="bandit", cwe="CWE-78", file="app.py", line=10, normalized_sink="subprocess.run")
        f_c = NormalizedFinding(tool="semgrep", cwe="CWE-78", file="app.py", line=10, normalized_sink="subprocess.run")

        matrix = compute_multi_tool_matrix({
            "sec-audit": [f_a],
            "bandit": [f_b],
            "semgrep": [f_c],
        }, target="trio")
        self.assertEqual(len(matrix.pairwise_reports), 3)
        self.assertIn(("sec-audit", "bandit"), matrix.pairwise_reports)
        self.assertIn(("sec-audit", "semgrep"), matrix.pairwise_reports)
        self.assertIn(("bandit", "semgrep"), matrix.pairwise_reports)

    def test_empty_findings_edge_cases(self):
        """compute_matches handles empty finding lists without zero division."""
        rep = compute_matches([], [])
        self.assertEqual(rep.exact_matches.count, 0)
        self.assertEqual(rep.exact_overlap_pct, 0.0)
        self.assertEqual(rep.near_overlap_pct, 0.0)
        self.assertEqual(rep.sink_overlap_pct, 0.0)

    def test_normalize_codeql_sarif_synthetic(self):
        """normalize_codeql_findings correctly extracts CWE, line, file, and trace from SARIF."""
        sample_sarif = {
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "CodeQL",
                            "rules": [
                                {
                                    "id": "py/sql-injection",
                                    "properties": {
                                        "tags": ["security", "external/cwe/cwe-089"],
                                        "problem.severity": "error"
                                    }
                                }
                            ]
                        }
                    },
                    "results": [
                        {
                            "ruleId": "py/sql-injection",
                            "message": {"text": "SQL injection detected"},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "app/db.py"},
                                        "region": {"startLine": 42}
                                    }
                                }
                            ],
                            "codeFlows": [
                                {
                                    "threadFlows": [
                                        {
                                            "locations": [
                                                {
                                                    "location": {
                                                        "physicalLocation": {
                                                            "artifactLocation": {"uri": "app/db.py"},
                                                            "region": {"startLine": 10}
                                                        },
                                                        "message": {"text": "source"}
                                                    }
                                                },
                                                {
                                                    "location": {
                                                        "physicalLocation": {
                                                            "artifactLocation": {"uri": "app/db.py"},
                                                            "region": {"startLine": 42}
                                                        },
                                                        "message": {"text": "sink"}
                                                    }
                                                }
                                            ]
                                        }
                                    ]
                                }
                            ]
                        }
                    ]
                }
            ]
        }

        findings = normalize_codeql_findings(sample_sarif)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.tool, "codeql")
        self.assertEqual(f.cwe, "CWE-89")
        self.assertEqual(f.file, "app/db.py")
        self.assertEqual(f.line, 42)
        self.assertEqual(f.normalized_sink, "execute")
        self.assertEqual(f.severity, "HIGH")
        self.assertEqual(len(f.raw_record["codeFlow_trace"]), 2)

    def test_codeql_availability_and_version(self):
        """BaselineRunner detects CodeQL binary availability and parses version."""
        runner = BaselineRunner()
        if runner.is_codeql_available():
            ver = runner.get_codeql_version()
            self.assertNotEqual(ver, "unavailable")
            self.assertTrue(len(ver) > 0)

    def test_normalize_sonarqube_synthetic(self):
        """SonarQube issue normalization produces structured NormalizedFinding records."""
        sample_issues = [
            {
                "key": "issue-001",
                "rule": "python:S2068",
                "severity": "CRITICAL",
                "component": "myproj:app/views.py",
                "line": 15,
                "message": "Credentials should not be hard-coded",
                "type": "VULNERABILITY"
            },
            {
                "key": "issue-002",
                "rule": "python:S4502",
                "severity": "MAJOR",
                "component": "myproj:app/api.py",
                "line": 28,
                "message": "Make sure disabling CSRF protection is safe here",
                "type": "VULNERABILITY"
            }
        ]

        findings = normalize_sonarqube_findings(sample_issues)
        self.assertEqual(len(findings), 2)
        
        f1 = findings[0]
        self.assertEqual(f1.tool, "sonarqube")
        self.assertEqual(f1.cwe, "CWE-798")
        self.assertEqual(f1.file, "app/views.py")
        self.assertEqual(f1.line, 15)
        self.assertEqual(f1.severity, "HIGH")

        f2 = findings[1]
        self.assertEqual(f2.tool, "sonarqube")
        self.assertEqual(f2.cwe, "CWE-352")
        self.assertEqual(f2.file, "app/api.py")
        self.assertEqual(f2.line, 28)
        self.assertEqual(f2.severity, "MEDIUM")

    def test_sonarqube_availability_and_version(self):
        """BaselineRunner detects SonarQube server availability and parses version."""
        runner = BaselineRunner()
        if runner.is_sonarqube_available():
            ver = runner.get_sonarqube_version()
            self.assertNotEqual(ver, "unavailable")
            self.assertTrue(len(ver) > 0)


if __name__ == "__main__":
    unittest.main()
