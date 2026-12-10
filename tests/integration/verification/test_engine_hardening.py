import os
import shutil
import tempfile
import unittest
from security_auditor.taint.engine import InterproceduralTaintEngine

class TestEngineHardening(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp(prefix="sast_harden_test_")
        self.engine = InterproceduralTaintEngine(assume_params_tainted=True)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_scope_isolation_no_leakage(self):
        code = """
import os

def func_vulnerable(user_data):
    cmd = user_data
    os.system(cmd)

def func_clean_isolated(safe_input):
    clean_cmd = "echo static"
    os.system(clean_cmd)
"""
        with open(os.path.join(self.temp_dir, "scope_test.py"), "w") as f:
            f.write(code)

        findings = self.engine.analyze_python_repository(self.temp_dir)
        # Should find 1 vulnerability in func_vulnerable, 0 in func_clean_isolated
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].cwe, "CWE-78")
        self.assertIn("user_data", findings[0].source_node.symbol_name)

    def test_single_letter_variable_no_false_positives(self):
        code = """
import os

def process_data(s, e):
    # 's' and 'e' are parameters, but constant command string shouldn't collide with single letters
    os.system("ls -la /tmp")
"""
        with open(os.path.join(self.temp_dir, "single_letter.py"), "w") as f:
            f.write(code)

        findings = self.engine.analyze_python_repository(self.temp_dir)
        self.assertEqual(len(findings), 0)

    def test_oop_method_invocation_resolution(self):
        code = """
import os

class CommandHandler:
    def execute_raw(self, payload):
        os.system(payload)

    def handle_request(self, user_input):
        self.execute_raw(user_input)
"""
        with open(os.path.join(self.temp_dir, "oop_test.py"), "w") as f:
            f.write(code)

        findings = self.engine.analyze_python_repository(self.temp_dir)
        self.assertGreaterEqual(len(findings), 1)
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_dictionary_subscript_mutation(self):
        code = """
import os

def run_job(user_cmd):
    config = {}
    config["exec"] = user_cmd
    os.system(config["exec"])
"""
        with open(os.path.join(self.temp_dir, "dict_test.py"), "w") as f:
            f.write(code)

        findings = self.engine.analyze_python_repository(self.temp_dir)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].cwe, "CWE-78")

if __name__ == "__main__":
    unittest.main()
