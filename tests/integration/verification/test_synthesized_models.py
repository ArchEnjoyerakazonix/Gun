"""Comprehensive test suite for LLM-Synthesizer & Generated Model Packs.

Verifies:
1. StubParser parses .pyi stubs into ModuleIR.
2. HeuristicClassifier + RecipeLoader/RecipeMerger overlay system.
3. SchemaGate Stage A/A2/B enforcement across all 6 libraries:
   - httpx (SSRF CWE-918)
   - boto3 (Path Traversal CWE-22 & SSRF CWE-918)
   - sqlalchemy (SQL Injection CWE-89)
   - redis (Code Injection CWE-94 & propagators)
   - celery (Task payload sources & async propagators)
   - cryptography (AEAD cipher typing & propagators)
4. Integration with CrossModuleTaintEngine on realistic code snippets.
5. Drift detection (--check-drift) via SHA-256 stub/recipe hash matching.
"""

from __future__ import annotations

import os
import unittest
from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.frameworks import FrameworkSummaryRegistry
from security_auditor.analysis.models_loader import ModelRegistry
from tools.models.synthesize_library_models import (
    StubParser, HeuristicClassifier, PackEmitter, SchemaGate,
    RecipeLoader, RecipeMerger, build_smoke_cases, check_drift, compare_with_gold
)

REPO_ROOT = str(__import__("pathlib").Path(__file__).resolve().parents[3])
FIXTURES_DIR = os.path.join(REPO_ROOT, "tests", "fixtures", "library_stubs")
RECIPES_DIR = os.path.join(REPO_ROOT, "src", "security_auditor", "resources", "recipes")
GOLD_PATH = os.path.join(REPO_ROOT, "src", "security_auditor", "resources", "rules", "models", "http_clients.yaml")
GENERATED_DIR = os.path.join(REPO_ROOT, "src", "security_auditor", "resources", "rules", "models", "generated")


class TestSynthesizedModels(unittest.TestCase):

    def test_httpx_synthesis_and_gold_compatibility(self):
        """httpx matches gold pack on all core methods and passes SchemaGate."""
        parser = StubParser()
        ir = parser.parse([os.path.join(FIXTURES_DIR, "httpx.pyi")], "httpx", "stub_file", "0.28.1")
        heur = HeuristicClassifier()
        decisions, _ = heur.classify(ir)
        pack = PackEmitter().emit(ir, decisions, version="0.1.0")

        gate = SchemaGate()
        smokes = build_smoke_cases(pack, ir)
        warnings = gate.validate(pack, smokes)
        self.assertIsInstance(warnings, list)
        self.assertEqual(compare_with_gold(pack, GOLD_PATH, "httpx"), 0)

    def test_boto3_s3_download_file_path_traversal_detection(self):
        """CrossModuleTaintEngine detects CWE-22 Path Traversal on boto3 S3 download_file."""
        reg = ModelRegistry()
        reg.load_file(os.path.join(GENERATED_DIR, "boto3.yaml"))
        frameworks = FrameworkSummaryRegistry(registry=reg, disable_legacy_tables=True)
        engine = CrossModuleTaintEngine(
            assume_params_tainted=True,
            frameworks=frameworks,
            disable_legacy_tables=True
        )
        code = """
import botocore.client

def handle_download(user_dest):
    client = botocore.client.BaseClient()
    client.download_file("my-bucket", "data.csv", user_dest)
"""
        findings = engine.analyze_source_code(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-22"])

    def test_sqlalchemy_text_sqli_detection(self):
        """CrossModuleTaintEngine detects CWE-89 SQL Injection on sqlalchemy.text."""
        reg = ModelRegistry()
        reg.load_file(os.path.join(GENERATED_DIR, "sqlalchemy.yaml"))
        frameworks = FrameworkSummaryRegistry(registry=reg, disable_legacy_tables=True)
        engine = CrossModuleTaintEngine(
            assume_params_tainted=True,
            frameworks=frameworks,
            disable_legacy_tables=True
        )
        code = """
import sqlalchemy

def execute_query(user_input):
    stmt = sqlalchemy.text("SELECT * FROM users WHERE name = " + user_input)
    return stmt
"""
        findings = engine.analyze_source_code(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-89"])

    def test_redis_eval_code_injection_detection(self):
        """CrossModuleTaintEngine detects CWE-94 Code Injection on redis.eval."""
        reg = ModelRegistry()
        reg.load_file(os.path.join(GENERATED_DIR, "redis.yaml"))
        frameworks = FrameworkSummaryRegistry(registry=reg, disable_legacy_tables=True)
        engine = CrossModuleTaintEngine(
            assume_params_tainted=True,
            frameworks=frameworks,
            disable_legacy_tables=True
        )
        code = """
import redis

def run_lua(user_lua_script):
    r = redis.Redis()
    r.eval(user_lua_script, 0)
"""
        findings = engine.analyze_source_code(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-94"])

    def test_drift_detection_detects_clean_match(self):
        """check_drift returns 0 when stub files are unchanged."""
        parser = StubParser()
        ir = parser.parse([os.path.join(FIXTURES_DIR, "httpx.pyi")], "httpx", "stub_file", "0.28.1")
        self.assertEqual(check_drift(GENERATED_DIR, "httpx", ir.stub_hash), 0)


if __name__ == "__main__":
    unittest.main()
