"""Test suite for Wave 1 Innovation #3: Structured Function Summaries.

Verifies:
1. Argument-sensitive return values (clean arg -> clean return, tainted arg -> tainted return).
2. Branch-sensitive conditional returns based on constant arguments.
3. Multi-parameter selection flow (pick(a, b, first)).
4. Parameter field mutation side effects (helper mutating arg0.attr reflects in caller).
5. Receiver self/cls mutation side effects in helper methods.
6. Clean parameter mutation does not taint other fields.
7. Global variable side effect summaries across functions.
8. Purity detection and function summary extraction.
"""

import ast
import unittest
from typing import List

from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.symbols import FunctionInfo
from security_auditor.analysis.summaries import extract_function_summary


def run_analysis(code: str) -> List[str]:
    engine = CrossModuleTaintEngine(assume_params_tainted=False)
    findings = engine.analyze_source_code(code)
    return [f.cwe for f in findings]


class TestStructuredFunctionSummaries(unittest.TestCase):
    """Test structured interprocedural function summaries."""

    def test_argument_sensitive_return_isolation(self):
        """Two call sites to the same function: clean call site stays clean, tainted is flagged."""
        code = """
import os

def sanitize_or_pass(val, mode):
    if mode == "raw":
        return val
    return "clean_constant"

def handler(request):
    tainted = request.GET["cmd"]
    safe_out = sanitize_or_pass(tainted, "safe")
    os.system(safe_out)
"""
        self.assertEqual(run_analysis(code), [])

        code_vuln = """
import os

def sanitize_or_pass(val, mode):
    if mode == "raw":
        return val
    return "clean_constant"

def handler(request):
    tainted = request.GET["cmd"]
    vuln_out = sanitize_or_pass(tainted, "raw")
    os.system(vuln_out)
"""
        self.assertEqual(run_analysis(code_vuln), ["CWE-78"])

    def test_multi_parameter_conditional_flow(self):
        """pick(a, b, flag): only chosen parameter flows to return value."""
        code_clean = """
import os

def pick(a, b, choose_first):
    if choose_first == "yes":
        return a
    return b

def handler(request):
    tainted = request.GET["cmd"]
    clean = "echo safe"
    out = pick(tainted, clean, "no")
    os.system(out)
"""
        self.assertEqual(run_analysis(code_clean), [])

        code_tainted = """
import os

def pick(a, b, choose_first):
    if choose_first == "yes":
        return a
    return b

def handler(request):
    tainted = request.GET["cmd"]
    clean = "echo safe"
    out = pick(tainted, clean, "yes")
    os.system(out)
"""
        self.assertEqual(run_analysis(code_tainted), ["CWE-78"])

    def test_parameter_mutation_side_effect(self):
        """Helper function mutates parameter attribute/field, caller sees updated field."""
        code = """
import os

class Profile:
    def __init__(self):
        self.bio = "default"

def update_bio(profile, new_bio):
    profile.bio = new_bio

def handler(request):
    p = Profile()
    update_bio(p, request.GET["bio"])
    os.system(p.bio)
"""
        self.assertEqual(run_analysis(code), ["CWE-78"])

    def test_receiver_method_mutation_side_effect(self):
        """Method mutates self.attr, caller sees updated self field."""
        code = """
import os

class Runner:
    def __init__(self):
        self.command = "echo default"

    def set_command(self, cmd):
        self.command = cmd

    def run(self):
        os.system(self.command)

def handler(request):
    r = Runner()
    r.set_command(request.GET["cmd"])
    r.run()
"""
        self.assertEqual(run_analysis(code), ["CWE-78"])

    def test_clean_parameter_mutation_does_not_taint_other_fields(self):
        """Mutating user.bio with clean value leaves user.bio safe even if other vars are tainted."""
        code = """
import os

class User:
    def __init__(self):
        self.bio = "safe"
        self.secret = "clean"

def set_safe_bio(u):
    u.bio = "static_safe"

def handler(request):
    u = User()
    u.secret = request.GET["s"]
    set_safe_bio(u)
    os.system(u.bio)
"""
        self.assertEqual(run_analysis(code), [])

    def test_global_write_side_effect_summary(self):
        """Helper writing to a global variable is reflected in reader function."""
        code = """
import os

CACHE_ENTRY = "safe"

def set_cache(val):
    global CACHE_ENTRY
    CACHE_ENTRY = val

def handler(request):
    set_cache(request.GET["cmd"])
    os.system(CACHE_ENTRY)
"""
        self.assertEqual(run_analysis(code), ["CWE-78"])

    def test_summary_purity_flag(self):
        """Verify is_pure is True for pure transformation and False for mutator."""
        code_pure = "def identity(x): return x"
        mod_pure = ast.parse(code_pure)
        info_pure = FunctionInfo(name="identity", fqn="mod.identity", module="mod", file="f.py",
                                 lineno=1, node=mod_pure.body[0], params=("x",))
        summary_pure = extract_function_summary(info_pure)
        self.assertTrue(summary_pure.is_pure)
        self.assertEqual(len(summary_pure.return_paths), 1)
        self.assertEqual(summary_pure.return_paths[0].source_param, 0)

        code_mut = "def mutate(obj, val): obj.attr = val"
        mod_mut = ast.parse(code_mut)
        info_mut = FunctionInfo(name="mutate", fqn="mod.mutate", module="mod", file="f.py",
                                lineno=1, node=mod_mut.body[0], params=("obj", "val"))
        summary_mut = extract_function_summary(info_mut)
        self.assertFalse(summary_mut.is_pure)
        self.assertIn(0, summary_mut.param_mutations)
        self.assertEqual(summary_mut.param_mutations[0]["attr"], 1)


if __name__ == "__main__":
    unittest.main()
