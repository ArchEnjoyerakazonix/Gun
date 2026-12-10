"""Enterprise competitive vectors: SSRF URL abstract domain, persistent
storage taint (ORM/Redis/Celery), and supply-chain reachability.

Run:  python -m unittest security_auditor.verification.test_enterprise_vectors -v
"""

from __future__ import annotations

import json
import sqlite3
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from security_auditor.analysis import CrossModuleTaintEngine, IncrementalAnalyzer
from security_auditor.analysis.supplychain import (
    SupplyChainAnalyzer, parse_dependencies, revision_range_vulnerable,
    version_satisfies,
)


def cwes(code, **kwargs):
    engine = CrossModuleTaintEngine(**kwargs)
    return sorted({f.cwe for f in engine.analyze_source_code(code)})


class TestSSRFUrlDomain(unittest.TestCase):

    def test_requests_get_tainted_url(self):
        self.assertEqual(cwes('import requests\nrequests.get(request.args["url"])\n'),
                         ["CWE-918"])

    def test_fstring_tainted_host(self):
        code = 'import requests\nrequests.get(f"https://{request.args[\'h\']}/x")\n'
        self.assertEqual(cwes(code), ["CWE-918"])

    def test_path_only_taint_is_not_ssrf(self):
        code = ('import requests\n'
                'requests.get("https://api.internal/" + request.args["path"])\n')
        self.assertEqual(cwes(code), [])

    def test_literal_url_is_clean(self):
        self.assertEqual(cwes('import requests\nrequests.get("https://example.com")\n'), [])

    def test_urllib_urlopen(self):
        code = 'import urllib.request\nurllib.request.urlopen(request.args["u"])\n'
        self.assertEqual(cwes(code), ["CWE-918"])

    def test_httpx_client_method(self):
        code = 'import httpx\nclient = httpx.Client()\nclient.get(request.args["u"])\n'
        self.assertEqual(cwes(code), ["CWE-918"])

    def test_aiohttp_session_method(self):
        code = ('import aiohttp\nasync def f():\n'
                '    s = aiohttp.ClientSession()\n'
                '    await s.get(request.args["u"])\n')
        self.assertEqual(cwes(code), ["CWE-918"])

    def test_allowlist_validator_return_is_clean(self):
        code = ('import requests\n'
                'from django.utils.http import url_has_allowed_host_and_scheme\n'
                'u = request.args["u"]\n'
                'requests.get(url_has_allowed_host_and_scheme(u, {"example.com"}))\n')
        self.assertEqual(cwes(code), [])

    def test_ssrf_cross_module(self):
        sources = {
            "app.py": "from lib import fetch\nfetch(request.args['u'])\n",
            "lib.py": "import requests\n\ndef fetch(u):\n    return requests.get(u)\n",
        }
        engine = CrossModuleTaintEngine()
        self.assertEqual(sorted({f.cwe for f in engine.analyze_sources(sources)}),
                         ["CWE-918"])


class TestPersistentStorageTaint(unittest.TestCase):

    def test_django_save_then_fetch(self):
        code = ('from django.db import models\nimport sqlite3\n'
                'class User(models.Model):\n    pass\n'
                'def signup(request):\n'
                '    u = User()\n'
                '    u.name = request.POST["name"]\n'
                '    u.save()\n'
                'def profile(request):\n'
                '    u = User.objects.get(id=1)\n'
                '    cur = sqlite3.connect("a.db").cursor()\n'
                '    cur.execute("SELECT * FROM t WHERE name = " + u.name)\n')
        self.assertEqual(cwes(code), ["CWE-89"])

    def test_django_create_then_get(self):
        code = ('from django.db import models\nimport sqlite3\n'
                'class User(models.Model):\n    pass\n'
                'def s(request):\n'
                '    User.objects.create(name=request.POST["n"])\n'
                'def p(request):\n'
                '    u = User.objects.get(id=1)\n'
                '    cur = sqlite3.connect("a.db").cursor()\n'
                '    cur.execute("SELECT " + u.name)\n')
        self.assertEqual(cwes(code), ["CWE-89"])

    def test_django_clean_store_is_not_presented_as_proven_taint(self):
        code = ('from django.db import models\nimport sqlite3\n'
                'class User(models.Model):\n    pass\n'
                'def s(request):\n'
                '    User.objects.create(name="static")\n'
                'def p(request):\n'
                '    u = User.objects.get(id=1)\n'
                '    cur = sqlite3.connect("a.db").cursor()\n'
                '    cur.execute("SELECT " + u.name)\n')
        findings = CrossModuleTaintEngine().analyze_source_code(code)
        # The current engine intentionally retains dynamic SQL as an audit
        # candidate. A clean store must not turn it into a strict taint proof.
        self.assertTrue(findings)
        self.assertTrue(all(f.tier == "audit" for f in findings))
        self.assertTrue(all(e["kind"] == "syntactic_heuristic" for f in findings for e in f.evidence))

    def test_sqlalchemy_add_then_query(self):
        code = ('from sqlalchemy.orm import Session\nimport sqlite3\n'
                'class User:\n    pass\n'
                'def s(session, request):\n'
                '    u = User()\n'
                '    u.name = request.form["n"]\n'
                '    session.add(u)\n'
                'def p(session):\n'
                '    u = session.query(User).first()\n'
                '    cur = sqlite3.connect("a.db").cursor()\n'
                '    cur.execute("SELECT " + u.name)\n')
        self.assertEqual(cwes(code), ["CWE-89"])

    def test_redis_same_key(self):
        code = ('import redis, os\nr = redis.Redis()\n'
                'r.set("cmd", request.args["c"])\nos.system(r.get("cmd"))\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_redis_different_key_clean(self):
        code = ('import redis, os\nr = redis.Redis()\n'
                'r.set("cmd", request.args["c"])\nos.system(r.get("other"))\n')
        self.assertEqual(cwes(code), [])

    def test_celery_delay(self):
        code = ('from celery import Celery\nimport os\n'
                'app = Celery("tasks")\n'
                '@app.task\ndef run(cmd):\n    os.system(cmd)\n'
                'run.delay(request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_celery_apply_async(self):
        code = ('from celery import Celery\nimport os\n'
                'app = Celery("tasks")\n'
                '@app.task\ndef run(cmd):\n    os.system(cmd)\n'
                'run.apply_async(args=[request.args["c"]])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_celery_send_task_by_name(self):
        code = ('from celery import current_app\nimport os\n'
                '@current_app.task\ndef run(cmd):\n    os.system(cmd)\n'
                'current_app.send_task("snippet.run", args=[request.args["c"]])\n')
        self.assertEqual(cwes(code), ["CWE-78"])


# ----------------------------------------------------------- supply chain

SECURITY_CASES_SCHEMA = """
CREATE TABLE security_cases (
    case_id TEXT PRIMARY KEY, identifiers_json TEXT, severity TEXT,
    cisa_kev_listed INTEGER, evidence_status TEXT, affected_ecosystems_json TEXT,
    affected_packages_json TEXT, vulnerable_revisions_json TEXT,
    fixed_revisions_json TEXT, sources_json TEXT, sinks_json TEXT,
    security_diffs_json TEXT, provenance_json TEXT, created_at REAL)
"""


def make_intel_db(path, package="requests", fixed="2.20.0", kev=1,
                  cve="CVE-2018-18074", vulnerable_functions=()):
    conn = sqlite3.connect(str(path))
    conn.execute(SECURITY_CASES_SCHEMA)
    conn.execute("INSERT INTO security_cases VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (
        "CASE-001",
        json.dumps({"cve": cve, "ghsa": "GHSA-x84v-xcm2-53pg", "cwe": ["CWE-522"]}),
        "HIGH", kev, "CONFIRMED", json.dumps(["PyPI"]), json.dumps([package]),
        json.dumps([{"introduced": "0", "fixed": fixed}]), json.dumps([fixed]),
        json.dumps([]),
        json.dumps([{"symbol": fn} for fn in vulnerable_functions]),
        json.dumps([]), json.dumps({"source": "test"}), 0.0))
    conn.commit()
    conn.close()


class TestSupplyChainReachability(unittest.TestCase):

    @staticmethod
    def _repo(root, req_text, app_code):
        (Path(root) / "requirements.txt").write_text(req_text)
        (Path(root) / "app.py").write_text(app_code)

    def test_parse_requirements(self):
        with TemporaryDirectory() as d:
            self._repo(d, "requests==2.19.0\nflask>=2.0\n# comment\n", "")
            deps = parse_dependencies(d)
            self.assertEqual([dep.name for dep in deps], ["flask", "requests"])
            self.assertEqual(deps[1].version, "2.19.0")

    def test_version_matchers(self):
        self.assertTrue(version_satisfies("2.19.0", ">=2.0,<2.20"))
        self.assertFalse(version_satisfies("2.31.0", "<2.20"))
        self.assertTrue(revision_range_vulnerable(
            "2.19.0", [{"introduced": "0", "fixed": "2.20.0"}]))
        self.assertFalse(revision_range_vulnerable(
            "2.20.0", [{"introduced": "0", "fixed": "2.20.0"}]))

    def test_reachable_vulnerable_dependency(self):
        with TemporaryDirectory() as d:
            self._repo(d, "requests==2.19.0\n",
                       "import requests\nrequests.get('https://example.com')\n")
            db = Path(d) / "intel.sqlite"
            make_intel_db(db)
            engine = CrossModuleTaintEngine()
            engine.analyze_repository(d)
            result = SupplyChainAnalyzer(str(db)).analyze(d, engine)
            self.assertEqual(len(result.findings), 1)
            finding = result.findings[0]
            self.assertEqual(finding.advisory.cve, "CVE-2018-18074")
            self.assertTrue(finding.advisory.kev)
            self.assertTrue(finding.reachable_from_entrypoint)
            self.assertTrue(finding.entrypoint_chain)
            self.assertEqual(finding.callee, "requests.get")
            self.assertEqual(finding.cwe, "CWE-522")

    def test_fixed_version_not_flagged(self):
        with TemporaryDirectory() as d:
            self._repo(d, "requests==2.31.0\n",
                       "import requests\nrequests.get('https://example.com')\n")
            db = Path(d) / "intel.sqlite"
            make_intel_db(db)
            engine = CrossModuleTaintEngine()
            engine.analyze_repository(d)
            result = SupplyChainAnalyzer(str(db)).analyze(d, engine)
            self.assertEqual(result.findings, [])

    def test_unused_dependency_not_flagged(self):
        with TemporaryDirectory() as d:
            self._repo(d, "requests==2.19.0\n", "import os\nos.getcwd()\n")
            db = Path(d) / "intel.sqlite"
            make_intel_db(db)
            engine = CrossModuleTaintEngine()
            engine.analyze_repository(d)
            result = SupplyChainAnalyzer(str(db)).analyze(d, engine)
            self.assertEqual(result.findings, [])

    def test_unpinned_dependency_is_suspect(self):
        with TemporaryDirectory() as d:
            self._repo(d, "requests\n",
                       "import requests\nrequests.get('https://example.com')\n")
            db = Path(d) / "intel.sqlite"
            make_intel_db(db)
            engine = CrossModuleTaintEngine()
            engine.analyze_repository(d)
            result = SupplyChainAnalyzer(str(db)).analyze(d, engine)
            self.assertEqual(len(result.findings), 1)

    def test_vulnerable_function_not_called_is_unreachable(self):
        with TemporaryDirectory() as d:
            self._repo(d, "requests==2.19.0\n",
                       "import requests\nrequests.get('https://example.com')\n")
            db = Path(d) / "intel.sqlite"
            make_intel_db(db, vulnerable_functions=("sessions.merge_environment_settings",))
            engine = CrossModuleTaintEngine()
            engine.analyze_repository(d)
            result = SupplyChainAnalyzer(str(db)).analyze(d, engine)
            self.assertEqual(result.findings, [])
            self.assertGreaterEqual(result.stats["unreachable"], 1)


class TestEnterpriseIncremental(unittest.TestCase):

    def test_cache_hit_preserves_ssrf_and_sca(self):
        with TemporaryDirectory() as d:
            root = Path(d)
            (root / "requirements.txt").write_text("requests==2.19.0\n")
            (root / "app.py").write_text(
                'import requests\nrequests.get(request.args["u"])\n')
            db = root / "intel.sqlite"
            make_intel_db(db)
            analyzer = IncrementalAnalyzer()
            first = analyzer.analyze_repository(d)
            self.assertIn("CWE-918", {f.cwe for f in first.findings})
            second = analyzer.analyze_repository(d)
            self.assertEqual(second.stats["mode"], "cache-hit")
            self.assertIn("CWE-918", {f.cwe for f in second.findings})
            # the cache-hit engine shim still exposes the call graph and the
            # external-call surface for supply-chain reachability
            sca = SupplyChainAnalyzer(str(db)).analyze(d, analyzer.last_engine)
            self.assertEqual(len(sca.findings), 1)
            self.assertTrue(sca.findings[0].reachable_from_entrypoint)


if __name__ == "__main__":
    unittest.main()
