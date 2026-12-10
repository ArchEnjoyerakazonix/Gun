"""Test suite for Phase 3: DAST / Symbolic PoC & Probe Synthesizer + E5 Integration."""

from __future__ import annotations

import os
import tempfile
import unittest
from security_auditor.remediation.probe_synthesizer import synthesize_probes, ProbeSynthesizer
from security_auditor.dast.poc_generator import PoCGenerator, PoCExecutionRefused
from security_auditor.remediation.pipeline import PatchVerificationPipeline, PASS, FAIL, SKIP, E5
from security_auditor.remediation.transforms import AstSurgeryPatcher
from security_auditor.analysis.engine import CrossModuleTaintEngine


SQL_CODE = '''import sqlite3

def get_user(uid):
    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE id = '" + uid + "'")
    return cursor.fetchall()
'''

SHELL_CODE = '''import os

def ping_host(target_host):
    os.system(f"ping -c 1 {target_host}")
'''

PATH_CODE = '''import builtins

def read_file(filename):
    with open("uploads/" + filename, "r") as f:
        return f.read()
'''


class TestPoCAndDastSynthesizer(unittest.TestCase):

    def test_probe_synthesizer_sql(self):
        bundle = synthesize_probes(SQL_CODE, "CWE-89", 6)
        self.assertTrue(bundle.has_probes)
        self.assertEqual(bundle.function_name, "get_user")
        self.assertGreaterEqual(len(bundle.benign_probes), 2)
        self.assertGreaterEqual(len(bundle.attack_probes), 2)
        # Verify attack probe contains SQLi metacharacters
        self.assertTrue(any("'" in str(p["args"]) for p in bundle.attack_probes))

    def test_probe_synthesizer_shell(self):
        bundle = synthesize_probes(SHELL_CODE, "CWE-78", 4)
        self.assertTrue(bundle.has_probes)
        self.assertEqual(bundle.function_name, "ping_host")
        self.assertTrue(any(";" in str(p["args"]) for p in bundle.attack_probes))

    def test_probe_synthesizer_path(self):
        bundle = synthesize_probes(PATH_CODE, "CWE-22", 4)
        self.assertTrue(bundle.has_probes)
        self.assertEqual(bundle.function_name, "read_file")
        self.assertTrue(any(".." in str(p["args"]) for p in bundle.attack_probes))

    def test_pipeline_e5_auto_runs_and_passes_on_ast_patch(self):
        patcher = AstSurgeryPatcher()
        proposal = patcher.propose(SQL_CODE, cwe="CWE-89", line=6)
        self.assertTrue(proposal.is_actionable)
        patched_code = patcher.apply(SQL_CODE, proposal)

        pipeline = PatchVerificationPipeline(
            engine_factory=lambda: CrossModuleTaintEngine(assume_params_tainted=True)
        )
        # Note: We do NOT explicitly pass benign_probes or attack_probes!
        # Pipeline must auto-synthesize and verify them via E5.
        report = pipeline.verify(SQL_CODE, patched_code, cwe="CWE-89", line=6)
        self.assertTrue(report.accepted, report.to_dict())
        self.assertEqual(report.layer(E5).status, PASS)
        self.assertIn("neutralized", report.layer(E5).reason.lower())

    def test_standalone_poc_generation_and_verification(self):
        poc = PoCGenerator.generate(SQL_CODE, cwe="CWE-89", line=6)
        self.assertIsNotNone(poc)
        self.assertEqual(poc.cwe, "CWE-89")
        self.assertEqual(poc.target_function, "get_user")
        self.assertEqual(poc.qualname, "get_user")
        self.assertIn("main()", poc.script_content)

        # Generating a PoC must never execute the audited code implicitly:
        # verification is opt-in because it runs untrusted repository code.
        with self.assertRaises(PoCExecutionRefused):
            PoCGenerator.verify_poc(poc)
        self.assertFalse(poc.verified)

        verified = PoCGenerator.verify_poc(poc, allow_execution=True)
        self.assertTrue(verified, f"PoC execution failed:\n{poc.details}")

    def test_poc_targets_class_methods(self):
        """A method target must be reachable, not silently unresolvable."""
        code = ('import os\n\n'
                'class Runner:\n'
                '    def run(self, cmd):\n'
                '        os.system("ls " + cmd)\n')
        poc = PoCGenerator.generate(code, cwe="CWE-78", line=5)
        self.assertIsNotNone(poc)
        self.assertEqual(poc.qualname, "Runner.run")
        self.assertTrue(PoCGenerator.verify_poc(poc, allow_execution=True),
                        poc.details)

    def test_poc_execution_is_confined_to_the_sandbox(self):
        """Module-level side effects of audited code must not touch the host."""
        marker = os.path.join(tempfile.gettempdir(),
                              "sa_poc_escape_probe_%d" % os.getpid())
        if os.path.exists(marker):
            os.remove(marker)
        code = ('import os\n\n'
                'open(%r, "w").write("escaped")\n\n'
                'def run(cmd):\n'
                '    os.system("ls " + cmd)\n' % marker)
        poc = PoCGenerator.generate(code, cwe="CWE-78", line=6)
        self.assertIsNotNone(poc)
        try:
            PoCGenerator.verify_poc(poc, allow_execution=True)
            self.assertFalse(
                os.path.exists(marker),
                "audited code escaped the PoC sandbox and wrote to the host")
        finally:
            if os.path.exists(marker):
                os.remove(marker)

    def test_poc_refuses_async_targets_instead_of_faking_success(self):
        """Calling a coroutine function observes no effects; refuse, don't lie."""
        code = ('import os\n\n'
                'async def run(cmd):\n'
                '    os.system("ls " + cmd)\n')
        self.assertIsNone(PoCGenerator.generate(code, cwe="CWE-78", line=4))
        bundle = synthesize_probes(code, "CWE-78", 4)
        self.assertFalse(bundle.has_probes)
        self.assertIn("async", bundle.unsupported_reason)


class TestE5FailOpenClosed(unittest.TestCase):
    """E5 must never certify a patch it did not actually exercise."""

    ORIG_FN = 'import os\n\ndef run(cmd):\n    os.system("ls " + cmd)\n'
    GOOD_FN = ('import os\nimport shlex\n\n'
               'def run(cmd):\n    os.system("ls " + shlex.quote(cmd))\n')
    BROKEN_FN = 'import os\n\ndef run(cmd):\n    return None\n'

    ORIG_METHOD = ('import os\n\nclass R:\n'
                   '    def run(self, cmd):\n        os.system("ls " + cmd)\n')
    GOOD_METHOD = ('import os\nimport shlex\n\nclass R:\n'
                   '    def run(self, cmd):\n'
                   '        os.system("ls " + shlex.quote(cmd))\n')
    BROKEN_METHOD = ('import os\n\nclass R:\n'
                     '    def run(self, cmd):\n        return None\n')

    def _pipeline(self, **kwargs):
        return PatchVerificationPipeline(
            engine_factory=lambda: CrossModuleTaintEngine(
                assume_params_tainted=True),
            **kwargs)

    def test_correct_fix_on_module_function_is_accepted(self):
        report = self._pipeline().verify(self.ORIG_FN, self.GOOD_FN,
                                        cwe="CWE-78", line=4, file_path="t.py")
        self.assertTrue(report.accepted, report.to_dict())
        self.assertEqual(report.layer(E5).status, PASS)

    def test_behaviour_destroying_patch_on_module_function_is_rejected(self):
        report = self._pipeline().verify(self.ORIG_FN, self.BROKEN_FN,
                                        cwe="CWE-78", line=4, file_path="t.py")
        self.assertFalse(report.accepted)
        self.assertEqual(report.layer(E5).status, FAIL)

    def test_correct_fix_on_class_method_is_accepted(self):
        """Regression: method probes used to be unreachable (AttributeError)."""
        report = self._pipeline().verify(self.ORIG_METHOD, self.GOOD_METHOD,
                                        cwe="CWE-78", line=5, file_path="t.py")
        self.assertTrue(report.accepted, report.to_dict())
        self.assertEqual(report.layer(E5).status, PASS)

    def test_behaviour_destroying_patch_on_class_method_is_rejected(self):
        """Regression: both sides errored identically, so E5 used to PASS."""
        report = self._pipeline().verify(self.ORIG_METHOD, self.BROKEN_METHOD,
                                         cwe="CWE-78", line=5, file_path="t.py")
        self.assertFalse(report.accepted, report.to_dict())
        self.assertEqual(report.layer(E5).status, FAIL)

    def test_missing_probes_reject_under_require_probes(self):
        report = self._pipeline(require_probes=True).verify(
            self.ORIG_FN, self.BROKEN_FN, cwe="CWE-78", line=4,
            file_path="t.py", benign_probes=[], attack_probes=[])
        self.assertFalse(report.accepted)
        self.assertEqual(report.layer(E5).status, FAIL)
        self.assertIn("unverified", report.layer(E5).reason)

    def test_missing_probes_skip_in_lenient_mode(self):
        report = self._pipeline().verify(
            self.ORIG_FN, self.BROKEN_FN, cwe="CWE-78", line=4,
            file_path="t.py", benign_probes=[], attack_probes=[])
        self.assertEqual(report.layer(E5).status, SKIP)

    def test_unreachable_probe_fails_instead_of_passing(self):
        """A probe naming a nonexistent target proves nothing on either side."""
        bogus = [{"function": "does_not_exist", "qualname": "does_not_exist",
                  "args": ["x"], "kwargs": {}}]
        report = self._pipeline().verify(
            self.ORIG_FN, self.BROKEN_FN, cwe="CWE-78", line=4,
            file_path="t.py", benign_probes=bogus, attack_probes=[])
        self.assertFalse(report.accepted)
        self.assertEqual(report.layer(E5).status, FAIL)
        self.assertIn("never exercised", report.layer(E5).reason)


class TestEffectNormalization(unittest.TestCase):
    """``_effective`` must not collapse a vulnerability onto its own fix."""

    def _sql(self, query, params=()):
        return PatchVerificationPipeline._effective(
            {"kind": "sql", "query": query, "params": list(params)})

    def test_injection_and_parameterization_are_distinguishable(self):
        injected = self._sql("SELECT * FROM u WHERE n='a' OR '1'='1'")
        parameterized = self._sql("SELECT * FROM u WHERE n=?", ["a' OR '1'='1"])
        self.assertNotEqual(injected, parameterized)

    def test_benign_concatenation_matches_benign_parameterization(self):
        self.assertEqual(self._sql("SELECT * FROM u WHERE n='bob'"),
                         self._sql("SELECT * FROM u WHERE n=?", ["bob"]))

    def test_percent_placeholder_and_repr_params(self):
        self.assertEqual(self._sql("SELECT * FROM u WHERE n=%s", ["'bob'"]),
                         self._sql("SELECT * FROM u WHERE n='bob'"))

    def test_structural_payload_changes_the_skeleton(self):
        self.assertNotEqual(
            self._sql("SELECT * FROM u WHERE i=1; DROP TABLE users--"),
            self._sql("SELECT * FROM u WHERE i=?", ["1; DROP TABLE users--"]))


class TestNeutralizationCoversEveryCall(unittest.TestCase):
    """Neutralization is a property of the whole trace, not the first call."""

    PROBE = {"args": ["a; id"], "kwargs": {}}

    def test_second_unquoted_sink_is_not_ignored(self):
        after = {"calls": [{"kind": "shell", "command": "echo 'a; id'"},
                           {"kind": "shell", "command": "sh -c a; id"}]}
        ok, detail = PatchVerificationPipeline._neutralized(
            {"calls": []}, after, self.PROBE)
        self.assertFalse(ok, detail)

    def test_all_quoted_calls_are_accepted(self):
        after = {"calls": [{"kind": "shell", "command": "echo 'a; id'"},
                           {"kind": "shell", "command": "cat 'a; id'"}]}
        ok, _ = PatchVerificationPipeline._neutralized(
            {"calls": []}, after, self.PROBE)
        self.assertTrue(ok)

    def test_argv_form_is_inert(self):
        after = {"calls": [{"kind": "shell", "command": ["ls", "a; id"]}]}
        ok, detail = PatchVerificationPipeline._neutralized(
            {"calls": []}, after, self.PROBE)
        self.assertTrue(ok)
        self.assertIn("argv", detail)


class TestSandboxProfile(unittest.TestCase):

    def test_profile_reports_confinement_state_honestly(self):
        profile = PatchVerificationPipeline().sandbox_profile()
        self.assertIn(profile["container"], ("bubblewrap", "none"))
        self.assertEqual(profile["filesystem_confined"],
                         profile["container"] == "bubblewrap")
        self.assertEqual(profile["network_blocked"],
                         profile["container"] == "bubblewrap")
        self.assertTrue(profile["env_scrubbed"])
        self.assertEqual(profile["stdin"], "devnull")
        self.assertGreater(profile["rlimits"]["cpu_seconds"], 0)

    def test_rlimits_still_apply_without_a_container(self):
        pipeline = PatchVerificationPipeline(
            engine_factory=lambda: CrossModuleTaintEngine(
                assume_params_tainted=True))
        pipeline.use_container_isolation = False
        self.assertFalse(pipeline._bwrap_available())
        self.assertEqual(pipeline.sandbox_profile()["container"], "none")
        # The rlimit-only profile must still run probes and reach a verdict.
        report = pipeline.verify(
            TestE5FailOpenClosed.ORIG_FN, TestE5FailOpenClosed.GOOD_FN,
            cwe="CWE-78", line=4, file_path="t.py")
        self.assertTrue(report.accepted, report.to_dict())
        self.assertEqual(report.layer(E5).status, PASS, report.to_dict())


if __name__ == "__main__":
    unittest.main()
