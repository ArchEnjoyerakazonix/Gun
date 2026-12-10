from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from security_auditor.analysis import CrossModuleTaintEngine, IncrementalAnalyzer
from security_auditor.analysis.reporting import stable_fingerprint, to_sarif


def cwes(code):
    return [f.cwe for f in CrossModuleTaintEngine().analyze_source_code(code)]


class TestFrameworkSummaries(unittest.TestCase):
    def test_fastapi_typed_request_redirect(self):
        code = '''from fastapi import FastAPI, Request\nfrom fastapi.responses import RedirectResponse\napp=FastAPI()\n@app.get("/go")\nasync def go(req: Request):\n return RedirectResponse(req.query_params["next"])\n'''
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_fastapi_route_parameter_and_validated_int(self):
        unsafe = '''from fastapi import FastAPI\nimport os\napp=FastAPI()\n@app.get("/x")\ndef x(cmd: str): os.system(cmd)\n'''
        safe = unsafe.replace("cmd: str", "cmd: int")
        self.assertEqual(cwes(unsafe), ["CWE-78"])
        self.assertEqual(cwes(safe), [])

    def test_flask_alias_and_template_string(self):
        code = '''from flask import request as req, render_template_string as r\nr(req.args["x"])\n'''
        self.assertEqual(cwes(code), ["CWE-79"])

    def test_sqlalchemy_text_execute_and_bound_safe(self):
        prefix = '''from sqlalchemy import create_engine, text\nengine=create_engine("sqlite://")\nwith engine.connect() as conn:\n q=request.args["q"]\n'''
        self.assertEqual(cwes(prefix + ' conn.execute(text("SELECT "+q))\n'), ["CWE-89"])
        self.assertEqual(cwes(prefix + ' conn.execute(text("SELECT * FROM t WHERE x=:x"), {"x":q})\n'), [])


class TestTypedDispatch(unittest.TestCase):
    def test_unrelated_execute_is_not_sql_sink(self):
        self.assertEqual(cwes('x=request.args["x"]\nworker.execute(x)\n'), [])

    def test_annotated_union_dispatch(self):
        code = '''import os\nclass A:\n def run(self, x): os.system(x)\nclass B:\n def run(self, x): pass\ndef go(obj: A | B, x): obj.run(x)\ngo(A(), request.args["x"])\n'''
        self.assertEqual(cwes(code), ["CWE-78"])


class TestIncrementalAnalysis(unittest.TestCase):
    def test_cache_hit_and_component_diff(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.py").write_text('from b import run\nrun(request.args["x"])\n')
            (root / "b.py").write_text('import os\ndef run(x): os.system(x)\n')
            (root / "isolated.py").write_text('VALUE=1\n')
            (root / "other.py").write_text('from isolated import VALUE\n')
            analyzer = IncrementalAnalyzer(max_incremental_fraction=1.0)
            first = analyzer.analyze_repository(directory)
            second = analyzer.analyze_repository(directory)
            self.assertEqual(first.stats["mode"], "full")
            self.assertEqual(second.stats["mode"], "cache-hit")
            (root / "b.py").write_text('import os, shlex\ndef run(x): os.system(shlex.quote(x))\n')
            third = analyzer.analyze_repository(directory)
            self.assertEqual(third.stats["mode"], "incremental")
            self.assertEqual(third.findings, [])
            self.assertLess(third.stats["invalidated_modules"], third.stats["total_modules"])


class TestEnterpriseReporting(unittest.TestCase):
    def test_stable_fingerprint_and_sarif(self):
        findings = CrossModuleTaintEngine().analyze_source_code(
            'import os\nos.system(request.args["x"])\n', "app.py")
        self.assertEqual(stable_fingerprint(findings[0]), stable_fingerprint(findings[0]))
        sarif = to_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("securityAuditor/v1", sarif["runs"][0]["results"][0]["partialFingerprints"])


if __name__ == "__main__":
    unittest.main()
