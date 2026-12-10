"""
Unit tests for GUN v2.0 SARIF 2.1.0 Exporter.
"""

import unittest
import json
from dataclasses import dataclass
from security_auditor.analysis.sarif_exporter import SARIFExporter
from security_auditor.analysis.llm_triager import TriageDecision, TriageStatus


@dataclass
class DummyFinding:
    finding_id: str
    cwe: str
    symbol_name: str
    file_path: str
    line_no: int
    code_snippet: str
    path_steps: list


class TestSARIFExporter(unittest.TestCase):

    def setUp(self):
        self.exporter = SARIFExporter(tool_version="2.0.0")

    def test_sarif_structure_and_codeflows(self):
        f = DummyFinding(
            finding_id="GUN-1001",
            cwe="CWE-78",
            symbol_name="os.system",
            file_path="/repo/src/executor.py",
            line_no=50,
            code_snippet="os.system(cmd)",
            path_steps=[
                {"file": "/repo/src/cli.py", "line": 10, "code": "cmd = sys.argv[1]", "message": "CLI Arg Source"},
                {"file": "/repo/src/executor.py", "line": 50, "code": "os.system(cmd)", "message": "Command Injection Sink"}
            ]
        )

        doc = self.exporter.export([f], repo_root="/repo")
        self.assertEqual(doc["version"], "2.1.0")
        self.assertIn("runs", doc)
        self.assertEqual(len(doc["runs"]), 1)
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "GUN")
        self.assertEqual(len(run["results"]), 1)

        res = run["results"][0]
        self.assertEqual(res["ruleId"], "GUN-CWE-78")
        self.assertEqual(res["level"], "error")
        self.assertEqual(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "src/executor.py")

        self.assertIn("codeFlows", res)
        thread_flows = res["codeFlows"][0]["threadFlows"]
        self.assertEqual(len(thread_flows[0]["locations"]), 2)
        self.assertEqual(thread_flows[0]["locations"][0]["location"]["message"]["text"], "CLI Arg Source")

    def test_sarif_llm_triage_annotation(self):
        f = DummyFinding(
            finding_id="GUN-1002",
            cwe="CWE-502",
            symbol_name="pickle.loads",
            file_path="/repo/src/cache.py",
            line_no=20,
            code_snippet="pickle.loads(raw)",
            path_steps=[{"file": "/repo/src/cache.py", "line": 20, "code": "pickle.loads(raw)", "message": "Sink"}]
        )

        triage_fp = {
            "GUN-1002": TriageDecision(
                status=TriageStatus.FALSE_POSITIVE_ENVIRONMENT,
                confidence=0.95,
                rationale_codes=["INTERNAL_SHM_CACHE_ONLY"],
                evidence_refs=["src/cache.py:20"],
                regression_test=None,
                model_id="claude-3-7-sonnet-20250219",
                prompt_hash="xyz789"
            )
        }

        doc = self.exporter.export([f], triage_decisions=triage_fp, repo_root="/repo")
        res = doc["runs"][0]["results"][0]
        self.assertEqual(res["level"], "note")
        self.assertIn("gunTriage", res["properties"])
        self.assertEqual(res["properties"]["gunTriage"]["status"], "FALSE_POSITIVE_ENVIRONMENT")
        self.assertTrue(res["properties"]["gunTriage"]["severityDemoted"])

    def test_sarif_unverified_fp_retains_severity(self):
        f = DummyFinding(
            finding_id="GUN-1003",
            cwe="CWE-78",
            symbol_name="os.system",
            file_path="/repo/src/server.py",
            line_no=42,
            code_snippet="os.system(cmd)",
            path_steps=[{"file": "/repo/src/server.py", "line": 42, "code": "os.system(cmd)", "message": "Sink"}]
        )

        # Triage claims FP but provides fake/unmatched evidence ref
        triage_unverified = {
            "GUN-1003": TriageDecision(
                status=TriageStatus.FALSE_POSITIVE_ENVIRONMENT,
                confidence=0.95,
                rationale_codes=["ASSUMED_SAFE_CLI"],
                evidence_refs=["nonexistent/file.py:999"],
                regression_test=None,
                model_id="claude-3-7-sonnet-20250219",
                prompt_hash="xyz789"
            )
        }

        doc = self.exporter.export([f], triage_decisions=triage_unverified, repo_root="/repo")
        res = doc["runs"][0]["results"][0]
        # Fail-closed: level must NOT be demoted to 'note'
        self.assertEqual(res["level"], "error")
        self.assertFalse(res["properties"]["gunTriage"]["severityDemoted"])
        self.assertTrue(res["properties"]["gunTriage"]["reviewRequired"])

    def test_real_engine_taintfinding_sarif_export(self):
        from security_auditor.analysis.engine import CrossModuleTaintEngine

        source = """
import os

def handle_request(user_cmd):
    # line 5
    os.system(user_cmd)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_sources({"/app/service.py": source}, root="/app")
        self.assertGreaterEqual(len(findings), 1)

        real_finding = findings[0]
        # Ensure finding is an authentic TaintFinding with sink_node
        self.assertIsNotNone(real_finding.sink_node)
        self.assertEqual(real_finding.sink_node.file_path, "/app/service.py")
        self.assertEqual(real_finding.sink_node.line_no, 6)
        self.assertEqual(real_finding.sink_node.symbol_name, "os.system")

        sarif_doc = self.exporter.export(findings, repo_root="/app")
        self.assertEqual(sarif_doc["version"], "2.1.0")
        results = sarif_doc["runs"][0]["results"]
        self.assertEqual(len(results), len(findings))

        res = results[0]
        self.assertEqual(res["ruleId"], "GUN-CWE-78")
        self.assertEqual(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "service.py")
        self.assertEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 6)
        self.assertIn("os.system", res["message"]["text"])
        self.assertIn("codeFlows", res)


if __name__ == "__main__":
    unittest.main()
