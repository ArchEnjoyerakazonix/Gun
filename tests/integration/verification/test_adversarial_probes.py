import unittest
try:
    from security_auditor.taint.engine import InterproceduralTaintEngine
except ModuleNotFoundError:
    from security_auditor.taint.engine import InterproceduralTaintEngine

class AdversarialProbesTests(unittest.TestCase):
    def setUp(self):
        self.engine = InterproceduralTaintEngine(assume_params_tainted=False)

    def test_probe_1_unquote_does_not_sanitize_command_injection(self):
        """Probe 1: os.system(urllib.parse.unquote(cmd)) -> Must detect CWE-78 (unquote is not quote)."""
        code = """
import os
import urllib.parse

def handler(request):
    cmd = request.args['cmd']
    decoded = urllib.parse.unquote(cmd)
    os.system(decoded)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "urllib.parse.unquote must NOT act as a sanitizer for CWE-78")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_2_json_loads_does_not_sanitize_command_injection(self):
        """Probe 2: cmd = json.loads(request.body); os.system(cmd) -> Must detect CWE-78."""
        code = """
import os
import json

def handler(request):
    cmd = json.loads(request.body)
    os.system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "json.loads must NOT act as a sanitizer for CWE-78")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_3_constant_reassignment_kills_taint(self):
        """Probe 3: cmd = request.args['c']; cmd = 'ls'; os.system(cmd) -> Must be CLEAN (Kill semantics)."""
        code = """
import os

def handler(request):
    cmd = request.args['c']
    cmd = "ls"
    os.system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 0, "Reassignment to safe constant must kill taint on cmd")

    def test_probe_4_variable_named_user_input_is_not_source(self):
        """Probe 4: user_input = '/etc/hostname'; os.system('cat ' + user_input) -> Must be CLEAN."""
        code = """
import os

def handler():
    user_input = "/etc/hostname"
    os.system("cat " + user_input)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 0, "Variable name 'user_input' must not falsely match source 'input'")

    def test_probe_5_print_inside_sink_does_not_sanitize_via_int(self):
        """Probe 5: os.system(print(cmd)) -> Must detect CWE-78 (print contains substring int)."""
        code = """
import os

def handler(request):
    cmd = request.args['c']
    os.system(print(cmd))
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "print() must not match int sanitizer for CWE-78")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_6_unreachable_branch_pruned(self):
        """Probe 6: if False: os.system(cmd) -> Must be CLEAN (Dead code pruning)."""
        code = """
import os

def handler(request):
    cmd = request.args['c']
    if False:
        os.system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 0, "Unreachable branch 'if False:' must be pruned from findings")

    def test_probe_7_re_compile_is_not_cwe_94(self):
        """Probe 7: re.compile(pattern) -> Must NOT be flagged as CWE-94 Code Execution.

        Since the CWE-1333 regex-injection rule was added, a *tainted* pattern
        reaching re.compile is reported as CWE-1333 (ReDoS), never as CWE-94.
        """
        code = """
import re

def handler(request):
    pattern = request.args['p']
    compiled = re.compile(pattern)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertNotIn("CWE-94", {f.cwe for f in findings},
                         "re.compile must NOT match dangerous built-in compile for CWE-94")
        self.assertEqual({f.cwe for f in findings}, {"CWE-1333"},
                         "tainted pattern into re.compile is exactly CWE-1333")

    def test_probe_8_cwe_specific_shlex_quote_vs_cwe79_mark_safe(self):
        """Probe 8: shlex.quote only sanitizes CWE-78, NOT CWE-79 mark_safe."""
        code = """
import shlex
from django.utils.safestring import mark_safe

def handler(request):
    y = shlex.quote(request.args["x"])
    mark_safe(y)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "shlex.quote must not sanitize CWE-79 mark_safe")
        self.assertEqual(findings[0].cwe, "CWE-79")

    def test_probe_9_cwe_specific_html_escape_vs_cwe78_os_system(self):
        """Probe 9: html.escape only sanitizes CWE-79, NOT CWE-78 os.system."""
        code = """
import html
import os

def handler(request):
    y = html.escape(request.args["x"])
    os.system(y)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "html.escape must not sanitize CWE-78 os.system")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_10_if_branch_taint_persists_when_not_sanitized_on_all_paths(self):
        """Probe 10: Taint must persist if an if branch reassignment is conditional."""
        code = """
import os

def handler(request):
    cmd = request.args["c"]
    if request.args["safe"]:
        cmd = "ls"
    os.system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "Conditional reassignment must preserve taint for unchecked branch")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_11_either_branch_tainted_persists(self):
        """Probe 11: Taint in then-branch must persist when merged with safe else-branch."""
        code = """
import os

def handler(request):
    if request.args["which"]:
        cmd = request.args["c"]
    else:
        cmd = "ls"
    os.system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "Taint from then-branch must persist across conditional merge")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_12_interprocedural_tracing_through_assignment(self):
        """Probe 12: Interprocedural callee must track through intermediate assignments."""
        code = """
import os

def sink(p):
    tmp = p
    os.system(tmp)

def handler(request):
    x = request.args["x"]
    sink(x)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "Interprocedural seeded analysis must trace tmp = p to os.system")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_14_sink_in_assign_rhs(self):
        """Probe 14: Sinks on Assign RHS must be analyzed."""
        code = """
import os

def handler(request):
    result = os.system(request.args["cmd"])
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "Assign RHS call to os.system must trigger finding")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_15_callee_in_assign_rhs(self):
        """Probe 15: Interprocedural callee on Assign RHS must be analyzed."""
        code = """
import os

def sink(p):
    os.system(p)

def handler(request):
    result = sink(request.args["cmd"])
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "Assign RHS call to sink helper must trace taint")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_16_for_loop_sink(self):
        """Probe 16: Calls inside for loops must be analyzed."""
        code = """
import os

def handler(request):
    cmd = request.args["cmd"]
    for item in [1, 2, 3]:
        os.system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "Calls inside For loop body must trigger finding")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_17_while_loop_sink(self):
        """Probe 17: Calls inside while loops must be analyzed."""
        code = """
import os

def handler(request):
    cmd = request.args["cmd"]
    while True:
        os.system(cmd)
        break
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "Calls inside While loop body must trigger finding")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_18_try_except_path_sensitive(self):
        """Probe 18: Try/Except branch merge must preserve taint from normal path."""
        code = """
import os

def handler(request):
    cmd = request.args["cmd"]
    try:
        pass
    except Exception:
        cmd = "ls"
    os.system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "Try/Except must preserve taint from normal execution path")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_19_nested_call_walk(self):
        """Probe 19: Nested sink call arguments must be evaluated."""
        code = """
import os

def wrapper(x):
    return x

def handler(request):
    wrapper(os.system(request.args["cmd"]))
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "Nested call os.system inside wrapper() must be evaluated")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_20_short_circuit_and_unreachable(self):
        """Probe 20: Short-circuit 'and' with False left operand must prune RHS sink."""
        code = """
import os

def handler(request):
    cmd = request.args["cmd"]
    False and os.system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 0, "Short-circuit False and ... must not execute RHS sink")

    def test_probe_21_short_circuit_or_unreachable(self):
        """Probe 21: Short-circuit 'or' with True left operand must prune RHS sink."""
        code = """
import os

def handler(request):
    cmd = request.args["cmd"]
    True or os.system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 0, "Short-circuit True or ... must not execute RHS sink")

    def test_probe_22_constant_ifexp_unreachable(self):
        """Probe 22: Constant ternary (IfExp) with False condition must prune true branch."""
        code = """
import os

def handler(request):
    cmd = request.args["cmd"]
    x = os.system(cmd) if False else 0
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 0, "IfExp if False branch must be pruned")

    def test_probe_23_lambda_definition_not_executed(self):
        """Probe 23: Defining a lambda must not execute its body immediately."""
        code = """
import os

def handler(request):
    cmd = request.args["cmd"]
    f = lambda: os.system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 0, "Defining lambda must not immediately trigger findings")

    def test_probe_24_tainted_loop_target_inheritance(self):
        """Probe 24: Loop target variable must inherit taint from iterable source."""
        code = """
import os

def handler(request):
    for cmd in request.args.getlist("cmd"):
        os.system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "Loop target 'cmd' must inherit taint from request iterable")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_25_walrus_operator_assignment(self):
        """Probe 25: Walrus operator (NamedExpr :=) must assign taint in-flight."""
        code = """
import os

def handler(request):
    if (cmd := request.args["cmd"]):
        os.system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "Walrus operator assignment := must propagate taint")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_26_from_import_alias_resolution(self):
        """Probe 26: from os import system alias must resolve to os.system sink."""
        code = """
from os import system

def handler(request):
    cmd = request.args["cmd"]
    system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "from os import system alias must be recognized as CWE-78 sink")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_27_import_as_alias_resolution(self):
        """Probe 27: import os as operating alias must resolve to os.system sink."""
        code = """
import os as operating

def handler(request):
    cmd = request.args["cmd"]
    operating.system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "import os as operating alias must be recognized as CWE-78 sink")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_28_list_comprehension_taint_flow(self):
        """Probe 28: List comprehension must execute with scoped generator target taint."""
        code = """
import os

def handler(request):
    results = [os.system(cmd) for cmd in request.args.getlist("cmd")]
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 1, "List comprehension must trace taint through generator target")
        self.assertEqual(findings[0].cwe, "CWE-78")

    def test_probe_29_generator_expression_lazy_not_executed(self):
        """Probe 29: Generator expression must be lazy and not trigger sinks at definition."""
        code = """
import os

def handler(request):
    cmd = request.args["cmd"]
    g = (os.system(cmd) for _ in [1, 2])
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 0, "Lazy generator expression definition must not trigger sink")

    def test_probe_30_match_case_constant_branch_clean(self):
        """Probe 30: Match/Case statement with constant literal pattern must reassign taint."""
        code = """
import os

def handler(request):
    cmd = request.args["cmd"]
    match 1:
        case 1:
            cmd = "ls"
    os.system(cmd)
"""
        findings = self.engine.analyze_source_code(code)
        self.assertEqual(len(findings), 0, "Constant match/case must reassign cmd to clean string")

if __name__ == "__main__":
    unittest.main()
