"""Focused production contracts for GUN v1.2 Sprint 2."""

from __future__ import annotations

import unittest

from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.reporting import to_sarif
from security_auditor.analysis.values import (KEY_IN_ALLOWLIST, VALUE_IN_CONST_ALLOWLIST,
                             Value, constraint_token)


class TestConstraintDomain(unittest.TestCase):
    def test_structured_allowlist_tokens_are_queryable(self):
        value = Value().with_allowlist(KEY_IN_ALLOWLIST, ["id", "name"])
        self.assertTrue(value.has_constraint(KEY_IN_ALLOWLIST))
        self.assertEqual(value.constraints_of(KEY_IN_ALLOWLIST), {"id", "name"})
        self.assertEqual(constraint_token(VALUE_IN_CONST_ALLOWLIST, ["a"]),
                         "VALUE_IN_CONST_ALLOWLIST:a")

    def test_numeric_and_uuid_coercions_clear_injection_cwes(self):
        source = """
import os
import uuid

def run():
    os.system(int(request.args['cmd']))
    os.system(float(request.args['cmd']))
    os.system(str(uuid.UUID(request.args['cmd'])))
"""
        findings = CrossModuleTaintEngine().analyze_source_code(source)
        self.assertEqual([f.cwe for f in findings], [])

    def test_known_false_branch_is_not_analyzed(self):
        source = """
import os
def run():
    if not True:
        os.system(request.args['cmd'])
"""
        self.assertEqual(CrossModuleTaintEngine().analyze_source_code(source), [])


class TestCallbacksAndSummaries(unittest.TestCase):
    def test_completion_and_signal_callbacks_preserve_taint(self):
        source = """
import os
import signal
from concurrent.futures import as_completed

def handler(signum, frame):
    os.system(request.args['cmd'])

def run(futures):
    signal.signal(signal.SIGTERM, handler)
    for future in as_completed(futures):
        os.system(future.result())
"""
        cwes = [f.cwe for f in CrossModuleTaintEngine().analyze_source_code(source)]
        self.assertIn("CWE-78", cwes)


class TestReporting(unittest.TestCase):
    def test_sarif_has_help_regions_categories_and_invocation(self):
        source = """
import os
def run(): os.system(request.args['cmd'])
"""
        finding = CrossModuleTaintEngine().analyze_source_code(source)[0]
        sarif = to_sarif([finding])
        run = sarif["runs"][0]
        result = run["results"][0]
        self.assertEqual(result["properties"]["category"], "dataflow_vulnerability")
        self.assertIn("help", run["tool"]["driver"]["rules"][0])
        region = result["locations"][0]["physicalLocation"]["region"]
        self.assertIn("endColumn", region)
        self.assertTrue(run["invocations"][0]["executionSuccessful"])


if __name__ == "__main__":
    unittest.main()
