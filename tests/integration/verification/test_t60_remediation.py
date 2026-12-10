"""T3.5 remediation test suite: AST surgery plus the E1-E5 verification pipeline.

Every pipeline test drives a parameter-tainting engine so that E3 (taint rescan)
has a reproducible finding to clear, and so the E5 behavioral probes can call
the patched function directly with benign and attack arguments.

Run:  python -m unittest security_auditor.verification.test_t60_remediation -v
"""

from __future__ import annotations

import unittest

from security_auditor.analysis import CrossModuleTaintEngine
from security_auditor.remediation import (E1, E2, E3, E4, E5, FAIL, PASS, SKIP,
                                          STRATEGY_NONE, STRATEGY_PATH,
                                          STRATEGY_SHELL, STRATEGY_SQL,
                                          AstSurgeryPatcher,
                                          PatchVerificationPipeline,
                                          SourceEdit, SpliceBackend,
                                          SurgeryError, backend_report)

# --------------------------------------------------------------------- fixtures

SQL_DIRECT = '''import sqlite3


def lookup(uid):
    cursor = sqlite3.connect("app.db").cursor()
    cursor.execute("SELECT * FROM users WHERE id='" + uid + "'")
    return cursor.fetchall()
'''
SQL_DIRECT_LINE = 6

SQL_INDIRECT = '''import sqlite3


def find(name):
    conn = sqlite3.connect("app.db")
    query = "SELECT * FROM t WHERE name = '" + name + "'"
    return conn.cursor().execute(query).fetchall()
'''
SQL_INDIRECT_LINE = 7

SQL_PERCENT = '''import sqlite3


def find(name):
    cursor = sqlite3.connect("app.db").cursor()
    cursor.execute("SELECT * FROM t WHERE name = '%s'" % name)
'''

SQL_FORMAT = '''import sqlite3


def find(name):
    cursor = sqlite3.connect("app.db").cursor()
    cursor.execute("SELECT * FROM t WHERE name = '{}'".format(name))
'''

SQL_FSTRING = '''import sqlite3


def find(name):
    cursor = sqlite3.connect("app.db").cursor()
    cursor.execute(f"SELECT * FROM t WHERE name = '{name}'")
'''

SQL_IDENTIFIER = '''import sqlite3


def dump(table):
    cursor = sqlite3.connect("app.db").cursor()
    cursor.execute("SELECT * FROM " + table)
'''

SQL_VARIANT_LINE = 6

SHELL_FSTRING = '''import os


def run_report(name):
    os.system(f"echo {name}")
'''
SHELL_FSTRING_LINE = 5

SHELL_QUOTED_CONCAT = '''import os


def archive(target):
    os.system("tar -czf out.tgz '" + target + "'")
'''
SHELL_QUOTED_CONCAT_LINE = 5

SHELL_WHOLE_TAINTED = '''import os


def run(cmd):
    os.system(cmd)
'''
SHELL_WHOLE_TAINTED_LINE = 5

PATH_JOIN = '''import os


def read_asset(name):
    path = os.path.join("/var/data", name)
    return open(path).read()
'''
PATH_JOIN_LINE = 6

DOCSTRING_MODULE = '''"""Module docstring."""
from __future__ import annotations

import os


def run(name):
    os.system("echo " + name)
'''
DOCSTRING_MODULE_LINE = 8

COMMENTED = '''import os


def run(name):
    os.system("echo " + name)  # keep this trailing comment
'''


# ---------------------------------------------------------------------- helpers

def propose(source, cwe, line):
    return AstSurgeryPatcher().propose(source, cwe, line)


def surgery(source, cwe, line):
    """Propose and apply, returning (proposal, patched_source)."""
    patcher = AstSurgeryPatcher()
    proposal = patcher.propose(source, cwe, line)
    return proposal, patcher.apply(source, proposal)


def tainted_pipeline(**kwargs):
    return PatchVerificationPipeline(
        engine_factory=lambda: CrossModuleTaintEngine(assume_params_tainted=True),
        **kwargs)


# ------------------------------------------------------------------ SQL surgery

class TestSqlParameterization(unittest.TestCase):

    def test_direct_concatenation_becomes_bound_parameter(self):
        proposal, patched = surgery(SQL_DIRECT, "CWE-89", SQL_DIRECT_LINE)
        self.assertEqual(proposal.strategy, STRATEGY_SQL)
        self.assertFalse(proposal.manual_review)
        self.assertEqual(proposal.params_added, 1)
        self.assertIn("WHERE id=?", patched)
        self.assertIn("(uid,)", patched)
        self.assertNotIn("+ uid", patched)

    def test_string_quotes_around_hole_are_removed(self):
        _proposal, patched = surgery(SQL_DIRECT, "CWE-89", SQL_DIRECT_LINE)
        self.assertNotIn("'?'", patched,
                         "a bound parameter must not stay wrapped in SQL quotes")

    def test_indirect_definition_patches_both_sites(self):
        proposal, patched = surgery(SQL_INDIRECT, "CWE-89", SQL_INDIRECT_LINE)
        self.assertEqual(proposal.strategy, STRATEGY_SQL)
        self.assertEqual(len(proposal.edits), 2)
        self.assertEqual({edit.label for edit in proposal.edits},
                         {"sql-parameterize-definition", "sql-bind-parameters"})
        self.assertIn("WHERE name = ?", patched)
        self.assertIn("query, (name,)", patched)

    def test_printf_format_and_fstring_variants(self):
        for label, source in (("percent", SQL_PERCENT),
                              ("format", SQL_FORMAT),
                              ("fstring", SQL_FSTRING)):
            with self.subTest(interpolation=label):
                proposal, patched = surgery(source, "CWE-89", SQL_VARIANT_LINE)
                self.assertEqual(proposal.strategy, STRATEGY_SQL)
                self.assertEqual(proposal.params_added, 1)
                self.assertIn("WHERE name = ?", patched)
                self.assertIn("(name,)", patched)
                self.assertNotIn("'?'", patched)

    def test_identifier_position_is_not_auto_patched(self):
        proposal = propose(SQL_IDENTIFIER, "CWE-89", SQL_VARIANT_LINE)
        self.assertTrue(proposal.manual_review)
        self.assertEqual(proposal.strategy, STRATEGY_NONE)
        self.assertFalse(proposal.is_actionable)

    def test_patch_is_idempotent(self):
        _proposal, patched = surgery(SQL_DIRECT, "CWE-89", SQL_DIRECT_LINE)
        again = propose(patched, "CWE-89", SQL_DIRECT_LINE)
        self.assertFalse(again.is_actionable)


# ---------------------------------------------------------------- shell surgery

class TestShellQuoting(unittest.TestCase):

    def test_fstring_hole_is_quoted_in_place(self):
        proposal, patched = surgery(SHELL_FSTRING, "CWE-78", SHELL_FSTRING_LINE)
        self.assertEqual(proposal.strategy, STRATEGY_SHELL)
        self.assertIn("shlex.quote(name)", patched)
        self.assertIn("import shlex", patched)
        self.assertIn("echo ", patched)

    def test_import_is_never_injected_into_a_function_body(self):
        _proposal, patched = surgery(SHELL_FSTRING, "CWE-78", SHELL_FSTRING_LINE)
        self.assertNotIn("    import shlex", patched)

    def test_existing_shell_quotes_are_not_doubled(self):
        proposal, patched = surgery(SHELL_QUOTED_CONCAT, "CWE-78",
                                    SHELL_QUOTED_CONCAT_LINE)
        self.assertEqual(proposal.strategy, STRATEGY_SHELL)
        self.assertIn("shlex.quote(target)", patched)
        self.assertNotIn("''", patched)
        self.assertIn("tar -czf out.tgz", patched)

    def test_fully_tainted_command_requires_allowlist_review(self):
        proposal = propose(SHELL_WHOLE_TAINTED, "CWE-78", SHELL_WHOLE_TAINTED_LINE)
        self.assertTrue(proposal.manual_review)
        self.assertEqual(proposal.strategy, STRATEGY_NONE)
        self.assertIn("allowlist", proposal.rationale.lower())

    def test_import_lands_after_docstring_and_future_import(self):
        _proposal, patched = surgery(DOCSTRING_MODULE, "CWE-78",
                                     DOCSTRING_MODULE_LINE)
        lines = patched.splitlines()
        self.assertEqual(lines[0], '"""Module docstring."""')
        self.assertEqual(lines[1], "from __future__ import annotations")
        self.assertEqual(lines[2], "import shlex")

    def test_patch_is_idempotent(self):
        _proposal, patched = surgery(SHELL_FSTRING, "CWE-78", SHELL_FSTRING_LINE)
        again = propose(patched, "CWE-78", SHELL_FSTRING_LINE)
        self.assertFalse(again.is_actionable)


# ----------------------------------------------------------------- path surgery

class TestPathNormalization(unittest.TestCase):

    def test_join_component_is_normalized_not_the_whole_join(self):
        proposal, patched = surgery(PATH_JOIN, "CWE-22", PATH_JOIN_LINE)
        self.assertEqual(proposal.strategy, STRATEGY_PATH)
        self.assertIn("os.path.basename(name)", patched)
        self.assertNotIn("basename(os.path.join", patched)
        self.assertIn("/var/data", patched)

    def test_patch_is_idempotent(self):
        _proposal, patched = surgery(PATH_JOIN, "CWE-22", PATH_JOIN_LINE)
        again = propose(patched, "CWE-22", PATH_JOIN_LINE)
        self.assertFalse(again.is_actionable)


# --------------------------------------------------------------- splice backend

class TestSpliceBackend(unittest.TestCase):

    def test_comments_survive_surgery(self):
        _proposal, patched = surgery(COMMENTED, "CWE-78", 5)
        self.assertIn("# keep this trailing comment", patched)

    def test_overlapping_edits_are_rejected(self):
        backend = SpliceBackend()
        edits = [SourceEdit(1, 0, 1, 6, "AAA", "first"),
                 SourceEdit(1, 3, 1, 9, "BBB", "second")]
        with self.assertRaises(SurgeryError):
            backend.apply("abcdefghij\n", edits, ())

    def test_import_detection_and_insertion(self):
        backend = SpliceBackend()
        self.assertTrue(backend.has_import("import os\n", "os"))
        self.assertFalse(backend.has_import("import os\n", "shlex"))
        out = backend.apply("import os\n", [], ("shlex",))
        self.assertIn("import shlex", out)
        self.assertEqual(backend.apply(out, [], ("shlex",)).count("import shlex"), 1)

    def test_backend_report_is_explicit_about_fidelity(self):
        report = backend_report()
        self.assertIn("active_backend", report)
        self.assertIn(report["active_backend"], ("libcst", "ast-splice"))


# ------------------------------------------------------- E1-E5 pipeline (accept)

class TestPipelineAcceptance(unittest.TestCase):

    def test_sql_patch_passes_all_layers(self):
        _proposal, patched = surgery(SQL_DIRECT, "CWE-89", SQL_DIRECT_LINE)
        report = tainted_pipeline().verify(
            original=SQL_DIRECT, patched=patched, cwe="CWE-89",
            line=SQL_DIRECT_LINE,
            benign_probes=[{"function": "lookup", "args": ["42"]}],
            attack_probes=[{"function": "lookup", "args": ["1' OR '1'='1"]}])
        self.assertTrue(report.accepted, report.to_dict())
        for layer in (E1, E2, E3, E5):
            self.assertEqual(report.layer(layer).status, PASS,
                             "%s: %s" % (layer, report.layer(layer).reason))
        self.assertEqual(report.layer(E4).status, SKIP)

    def test_shell_patch_passes_all_layers(self):
        _proposal, patched = surgery(SHELL_FSTRING, "CWE-78", SHELL_FSTRING_LINE)
        report = tainted_pipeline().verify(
            original=SHELL_FSTRING, patched=patched, cwe="CWE-78",
            line=SHELL_FSTRING_LINE,
            benign_probes=[{"function": "run_report", "args": ["report"]}],
            attack_probes=[{"function": "run_report", "args": ["a; rm -rf /"]}])
        self.assertTrue(report.accepted, report.to_dict())
        self.assertEqual(report.layer(E5).status, PASS,
                         report.layer(E5).reason)

    def test_path_patch_passes_all_layers(self):
        _proposal, patched = surgery(PATH_JOIN, "CWE-22", PATH_JOIN_LINE)
        report = tainted_pipeline().verify(
            original=PATH_JOIN, patched=patched, cwe="CWE-22",
            line=PATH_JOIN_LINE,
            benign_probes=[{"function": "read_asset", "args": ["notes.txt"]}],
            attack_probes=[{"function": "read_asset",
                            "args": ["../../etc/passwd"]}])
        self.assertTrue(report.accepted, report.to_dict())
        self.assertEqual(report.layer(E3).status, PASS,
                         report.layer(E3).reason)


# ------------------------------------------------------- E1-E5 pipeline (reject)

class TestPipelineRejection(unittest.TestCase):

    def test_e1_rejects_unparseable_patch(self):
        report = tainted_pipeline().verify(
            original=SHELL_FSTRING, patched="def broken(:\n", cwe="CWE-78",
            line=SHELL_FSTRING_LINE)
        self.assertFalse(report.accepted)
        self.assertEqual(report.stopped_at, E1)

    def test_e2_rejects_out_of_scope_dangerous_callee(self):
        patched = (SHELL_FSTRING.replace('f"echo {name}"',
                                         'f"echo {shlex.quote(name)}"')
                   .replace("import os", "import os\nimport shlex", 1)
                   + "\n\ndef backdoor():\n    eval('1')\n")
        report = tainted_pipeline().verify(
            original=SHELL_FSTRING, patched=patched, cwe="CWE-78",
            line=SHELL_FSTRING_LINE)
        self.assertFalse(report.accepted)
        self.assertEqual(report.stopped_at, E2)

    def test_e3_rejects_patch_that_leaves_finding_alive(self):
        patched = SHELL_FSTRING.replace("echo", "printf")
        report = tainted_pipeline().verify(
            original=SHELL_FSTRING, patched=patched, cwe="CWE-78",
            line=SHELL_FSTRING_LINE)
        self.assertFalse(report.accepted)
        self.assertEqual(report.stopped_at, E3)

    def test_e4_fails_closed_when_tests_are_mandatory(self):
        _proposal, patched = surgery(SHELL_FSTRING, "CWE-78", SHELL_FSTRING_LINE)
        report = tainted_pipeline(strict_tests=True).verify(
            original=SHELL_FSTRING, patched=patched, cwe="CWE-78",
            line=SHELL_FSTRING_LINE)
        self.assertFalse(report.accepted)
        self.assertEqual(report.stopped_at, E4)

    def test_e5_rejects_benign_behavior_change(self):
        patched = '''import shlex
import os


def run_report(name):
    os.system(f"echo prefix-{shlex.quote(name)}")
'''
        report = tainted_pipeline().verify(
            original=SHELL_FSTRING, patched=patched, cwe="CWE-78",
            line=SHELL_FSTRING_LINE,
            benign_probes=[{"function": "run_report", "args": ["report"]}])
        self.assertFalse(report.accepted)
        self.assertEqual(report.stopped_at, E5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
