"""Adversarial pre-flight contracts for the 5,000-50,000 repository marathon."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.models_loader import ModelRegistry
from security_auditor.analysis.reporting import to_sarif


class TestWorklistChaos(unittest.TestCase):
    def test_mutual_recursion_budget_keeps_recall(self):
        source = """
import os
def f(value): return g(value)
def g(value): return f(value)
def run(): os.system(f(request.args['cmd']))
"""
        engine = CrossModuleTaintEngine(solver="worklist", max_rounds=1)
        findings = engine.analyze_source_code(source)
        self.assertIn("CWE-78", [finding.cwe for finding in findings])
        self.assertIn("WORKLIST_BUDGET_EXCEEDED",
                      [diagnostic.code for diagnostic in engine.diagnostics])

    def test_recursive_class_hierarchy_is_cycle_safe(self):
        source = """
import os
class A(B):
    def value(self, item): return item
class B(A):
    pass
def run(): os.system(A().value(request.args['cmd']))
"""
        findings = CrossModuleTaintEngine().analyze_source_code(source)
        self.assertIn("CWE-78", [finding.cwe for finding in findings])


class TestPythonSemantics(unittest.TestCase):
    @unittest.skipUnless(sys.version_info >= (3, 11), "except* syntax requires Python 3.11+")
    def test_exception_group_finally_and_dynamic_attribute(self):
        source = """
import os
class Box:
    def __getattr__(self, name):
        return request.args['cmd']
def run():
    box = Box()
    try:
        raise ValueError('x')
    except* ValueError:
        value = box.command
    finally:
        os.system(value)
"""
        self.assertIn("CWE-78", [f.cwe for f in CrossModuleTaintEngine().analyze_source_code(source)])

    def test_dynamic_setattr_and_nested_setdefault_append(self):
        source = """
import os
def run():
    values = {}
    values.setdefault('commands', []).append(request.args['cmd'])
    setattr(values, 'unused', request.args['other'])
    os.system(values['commands'][0])
"""
        self.assertIn("CWE-78", [f.cwe for f in CrossModuleTaintEngine().analyze_source_code(source)])

    def test_generator_and_async_for_flow(self):
        source = """
import os
def gen():
    yield request.args['cmd']
async def agen():
    yield request.args['other']
def run():
    for value in gen(): os.system(value)
async def arun():
    async for value in agen(): os.system(value)
"""
        cwes = [f.cwe for f in CrossModuleTaintEngine().analyze_source_code(source)]
        self.assertIn("CWE-78", cwes)


class TestInputResilience(unittest.TestCase):
    def test_malformed_yaml_isolated(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "broken.yaml"
            path.write_text("name: [broken", encoding="utf-8")
            registry = ModelRegistry()
            loaded = registry.load_directory(root)
            self.assertEqual(loaded, [])
            self.assertTrue(registry.load_errors)

    def test_syntax_errors_and_oversized_files_are_reported(self):
        with tempfile.TemporaryDirectory() as root:
            repo = Path(root)
            (repo / "broken.py").write_text("def broken(:\n", encoding="utf-8")
            (repo / "huge.py").write_bytes(b"x = 1\n" * 100)
            engine = CrossModuleTaintEngine()
            engine.analyze_repository(root, max_files=10, max_file_bytes=32)
            self.assertTrue(engine.index.parse_errors)
            self.assertIn("max_file_bytes", " ".join(engine.index.parse_errors.values()))

    def test_deep_ast_reports_recursion_diagnostic_or_parse_error(self):
        source = "x = " + "(" * 2500 + "1" + ")" * 2500
        engine = CrossModuleTaintEngine()
        engine.analyze_source_code(source)
        codes = {item.code for item in engine.diagnostics}
        self.assertTrue(codes & {"UNIT_RECURSION_LIMIT", "FIXPOINT_NOT_CONVERGED"} or
                        engine.index.parse_errors)


class TestParallelDeterminism(unittest.TestCase):
    def test_parallel_mode_preserves_cross_module_flow(self):
        with tempfile.TemporaryDirectory() as root:
            repo = Path(root)
            (repo / "helper.py").write_text(
                "import os\ndef execute(value): os.system(value)\n",
                encoding="utf-8")
            (repo / "app.py").write_text(
                "from helper import execute\ndef run(): execute(request.args['cmd'])\n",
                encoding="utf-8")
            command = [sys.executable, "-m", "security_auditor.scan", root, "--workers", "2",
                       "--no-cache", "--no-sca", "--json"]
            result = subprocess.run(command, capture_output=True, text=True,
                                    check=False)
            self.assertEqual(result.returncode, 1)
            self.assertIn("CWE-78", result.stdout)

    def test_parallel_sarif_is_deterministic(self):
        with tempfile.TemporaryDirectory() as root:
            repo = Path(root)
            for name in ("a.py", "b.py", "c.py"):
                (repo / name).write_text(
                    "import os\ndef run(): os.system(request.args['cmd'])\n",
                    encoding="utf-8")
            command = [sys.executable, "-m", "security_auditor.scan", root, "--workers", "2",
                       "--no-cache", "--no-sca", "--sarif"]
            first = subprocess.run(command, capture_output=True, text=True,
                                   check=False)
            second = subprocess.run(command, capture_output=True, text=True,
                                    check=False)
            self.assertEqual(first.returncode, second.returncode)
            self.assertEqual(json.loads(first.stdout), json.loads(second.stdout))

    def test_sarif_has_complete_regions(self):
        source = "import os\ndef run(): os.system(request.args['cmd'])\n"
        finding = CrossModuleTaintEngine().analyze_source_code(source)[0]
        result = to_sarif([finding])["runs"][0]
        region = result["results"][0]["locations"][0]["physicalLocation"]["region"]
        self.assertLessEqual(region["startColumn"], region["endColumn"])
        self.assertLessEqual(region["startLine"], region["endLine"])


if __name__ == "__main__":
    unittest.main()
