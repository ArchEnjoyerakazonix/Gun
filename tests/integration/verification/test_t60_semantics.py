"""T6.0 taint-semantics test suite.

Drives the full 39-probe adversarial battery through the cross-module engine and
adds targeted tests for the analysis invariants that battery cannot express
(termination on recursive SCCs, widening bounds, per-CWE sanitizer
discrimination, symbol canonicalization).

Run:  python -m unittest security_auditor.verification.test_t60_semantics -v
"""

from __future__ import annotations

import unittest

from security_auditor.analysis import CrossModuleTaintEngine
from security_auditor.analysis.values import MAX_FACTS_PER_VALUE
from tests.integration.verification import t60_probe_corpus as corpus


def scan(sources, assume_params_tainted=False, **kwargs):
    engine = CrossModuleTaintEngine(assume_params_tainted=assume_params_tainted,
                                    **kwargs)
    findings = engine.analyze_sources(sources)
    return engine, findings


def cwes(sources, **kwargs):
    _engine, findings = scan(sources, **kwargs)
    return sorted({finding.cwe for finding in findings})


class TestAdversarialBattery(unittest.TestCase):
    """Ground-truth battery: every probe must match its declared expectation."""

    def test_full_battery(self):
        failures = []
        for probe in corpus.PROBES:
            with self.subTest(probe=probe["id"], title=probe["title"]):
                got = cwes(corpus.sources_for(probe))
                if got != probe["expect"]:
                    failures.append((probe["id"], probe["expect"], got))
                self.assertEqual(got, probe["expect"],
                                 "%s (%s): expected %s, got %s"
                                 % (probe["id"], probe["category"],
                                    probe["expect"], got))
        self.assertEqual(failures, [])

    def test_battery_has_negative_controls(self):
        negatives = [p for p in corpus.PROBES if not p["expect"]]
        self.assertGreaterEqual(len(negatives), 8,
                                "battery must contain negative controls to "
                                "detect precision regressions")

    def test_no_finding_lacks_provenance(self):
        for probe in corpus.PROBES:
            if not probe["expect"]:
                continue
            _engine, findings = scan(corpus.sources_for(probe))
            for finding in findings:
                with self.subTest(probe=probe["id"], finding=finding.finding_id):
                    self.assertIsNotNone(finding.source_node)
                    self.assertIsNotNone(finding.sink_node)
                    self.assertTrue(finding.taint_path,
                                    "every finding must carry a taint path")
                    self.assertGreater(finding.sink_node.line_no, 0)


class TestCrossModuleResolution(unittest.TestCase):

    def test_sink_in_another_module(self):
        sources = {
            "app.py": "from pkg.helpers import run_it\n"
                      "c = request.args['c']\n"
                      "run_it(c)\n",
            "pkg/__init__.py": "",
            "pkg/helpers.py": "import os\n\n\ndef run_it(x):\n    os.system(x)\n",
        }
        self.assertEqual(cwes(sources), ["CWE-78"])

    def test_sanitizer_in_another_module_suppresses_finding(self):
        sources = {
            "app.py": "import os\n"
                      "from pkg.helpers import clean\n"
                      "c = request.args['c']\n"
                      "os.system('ls ' + clean(c))\n",
            "pkg/__init__.py": "",
            "pkg/helpers.py": "import shlex\n\n\n"
                              "def clean(x):\n    return shlex.quote(x)\n",
        }
        self.assertEqual(cwes(sources), [])

    def test_aliased_import_is_canonicalized(self):
        sources = {
            "app.py": "from pkg.helpers import run_it as go\n"
                      "go(request.args['c'])\n",
            "pkg/__init__.py": "",
            "pkg/helpers.py": "import os as operating\n\n\n"
                              "def run_it(x):\n    operating.system(x)\n",
        }
        self.assertEqual(cwes(sources), ["CWE-78"])

    def test_transitive_three_module_chain(self):
        sources = {
            "app.py": "from a import step1\nstep1(request.args['c'])\n",
            "a.py": "from b import step2\n\n\ndef step1(x):\n    step2(x)\n",
            "b.py": "import os\n\n\ndef step2(y):\n    os.system(y)\n",
        }
        self.assertEqual(cwes(sources), ["CWE-78"])

    def test_repository_index_stats(self):
        sources = {
            "app.py": "from pkg.helpers import run_it\nrun_it('ls')\n",
            "pkg/__init__.py": "",
            "pkg/helpers.py": "import os\n\n\ndef run_it(x):\n    os.system(x)\n",
        }
        engine, _findings = scan(sources)
        stats = engine.stats()
        self.assertGreaterEqual(stats["index"]["modules"], 3)
        self.assertEqual(stats["index"]["parse_errors"], 0)
        self.assertTrue(stats["converged"])
        self.assertGreaterEqual(stats["call_edges"], 1)


class TestClassOrientedDataflow(unittest.TestCase):

    def test_attribute_mutation_across_methods(self):
        code = ("import os\n"
                "class H:\n"
                "    def load(self):\n"
                "        self.payload = request.args['c']\n"
                "    def dispatch(self):\n"
                "        os.system(self.payload)\n"
                "h = H()\nh.load()\nh.dispatch()\n")
        self.assertEqual(cwes({"app.py": code}), ["CWE-78"])

    def test_inherited_method_resolution(self):
        code = ("import os\n"
                "class Base:\n"
                "    def run(self):\n"
                "        os.system(self.cmd)\n"
                "class Child(Base):\n"
                "    def __init__(self, raw):\n"
                "        self.cmd = raw\n"
                "Child(request.args['c']).run()\n")
        self.assertEqual(cwes({"app.py": code}), ["CWE-78"])

    def test_constant_attribute_is_not_flagged(self):
        code = ("import os\n"
                "class H:\n"
                "    def __init__(self):\n"
                "        self.cmd = 'ls -la'\n"
                "    def go(self):\n"
                "        os.system(self.cmd)\n"
                "H().go()\n")
        self.assertEqual(cwes({"app.py": code}), [])

    def test_cross_module_class_dataflow(self):
        sources = {
            "app.py": "from svc.runner import Runner\n"
                      "r = Runner()\n"
                      "r.load(request.args['c'])\n"
                      "r.dispatch()\n",
            "svc/__init__.py": "",
            "svc/runner.py": "import os\n\n\nclass Runner:\n"
                             "    def load(self, raw):\n"
                             "        self.cmd = raw\n"
                             "    def dispatch(self):\n"
                             "        os.system(self.cmd)\n",
        }
        self.assertEqual(cwes(sources), ["CWE-78"])


class TestAnalysisInvariants(unittest.TestCase):

    def test_mutual_recursion_terminates(self):
        code = ("import os\n"
                "def ping(x):\n"
                "    return pong(x)\n"
                "def pong(x):\n"
                "    if x:\n"
                "        return ping(x)\n"
                "    os.system(x)\n"
                "ping(request.args['c'])\n")
        self.assertEqual(cwes({"app.py": code}), ["CWE-78"])

    def test_self_recursion_terminates(self):
        code = ("import os\n"
                "def loop(x, n):\n"
                "    if n <= 0:\n"
                "        os.system(x)\n"
                "        return None\n"
                "    return loop(x, n - 1)\n"
                "loop(request.args['c'], 5)\n")
        self.assertEqual(cwes({"app.py": code}), ["CWE-78"])

    def test_widening_bounds_fact_count(self):
        lines = ["import os", "acc = ''"]
        for index in range(MAX_FACTS_PER_VALUE * 3):
            lines.append("acc = acc + request.args['k%d']" % index)
        lines.append("os.system(acc)")
        engine, findings = scan({"app.py": "\n".join(lines) + "\n"})
        self.assertEqual(sorted({f.cwe for f in findings}), ["CWE-78"])
        self.assertTrue(engine.stats()["converged"])

    def test_findings_are_deduplicated(self):
        code = ("import os\n"
                "c = request.args['c']\n"
                "for _ in range(3):\n"
                "    os.system(c)\n")
        _engine, findings = scan({"app.py": code})
        keys = [(f.cwe, f.sink_node.line_no) for f in findings]
        self.assertEqual(len(keys), len(set(keys)),
                         "the reporting round must emit one finding per site")

    def test_dead_branch_is_not_reported(self):
        code = ("import os\n"
                "c = request.args['c']\n"
                "if False:\n"
                "    os.system(c)\n")
        self.assertEqual(cwes({"app.py": code}), [])

    def test_syntax_error_in_one_file_does_not_abort_repository(self):
        sources = {
            "app.py": "import os\nos.system(request.args['c'])\n",
            "broken.py": "def oops(:\n",
        }
        engine, findings = scan(sources)
        self.assertEqual(sorted({f.cwe for f in findings}), ["CWE-78"])
        self.assertTrue(engine.index.parse_errors)


class TestSanitizerDiscrimination(unittest.TestCase):

    def test_shlex_quote_does_not_sanitize_path_traversal(self):
        code = ("import shlex\n"
                "p = request.args['f']\n"
                "open(shlex.quote(p)).read()\n")
        self.assertEqual(cwes({"app.py": code}), ["CWE-22"])

    def test_basename_does_not_sanitize_command_injection(self):
        code = ("import os\n"
                "c = request.args['c']\n"
                "os.system('cat ' + os.path.basename(c))\n")
        self.assertEqual(cwes({"app.py": code}), ["CWE-78"])

    def test_int_cast_removes_strict_sql_taint_but_retains_audit_candidate(self):
        code = ("import sqlite3\n"
                "uid = int(request.args['id'])\n"
                "cur = sqlite3.connect('a.db').cursor()\n"
                "cur.execute('SELECT * FROM t WHERE id=' + str(uid))\n")
        _, findings = scan({"app.py": code})
        self.assertTrue(findings)
        self.assertTrue(all(f.tier == "audit" for f in findings))
        self.assertTrue(all(e["kind"] == "syntactic_heuristic" for f in findings for e in f.evidence))


if __name__ == "__main__":
    unittest.main(verbosity=2)
