"""aiohttp server-side request modelling.

This gap was found by ``benchmark_real_world.py``, not by a hand-written unit
test: the planted SSRF in the aiohttp fixture was missed under *every* route
registration style. Unlike Flask (thread-local proxy) or FastAPI (declared
parameters), an aiohttp handler receives ``web.Request`` as an ordinary
parameter, so the annotated type is the only static signal that the value is
attacker-controlled.

Run:  python -m unittest security_auditor.verification.test_aiohttp_model -v
"""

from __future__ import annotations

import unittest

try:
    from security_auditor.analysis import CrossModuleTaintEngine
    from security_auditor.analysis.frameworks import (REQUEST_TYPES,
                                                      SOURCE_ATTRIBUTES,
                                                      SOURCE_METHODS)
except ModuleNotFoundError:
    from security_auditor.analysis import CrossModuleTaintEngine
    from security_auditor.analysis.frameworks import (REQUEST_TYPES,
                                     SOURCE_ATTRIBUTES,
                                     SOURCE_METHODS)

SESSION_GET = ('    async with aiohttp.ClientSession() as s:\n'
               '        async with s.get(%s) as r:\n'
               '            return await r.json()\n')


def cwes(code: str, **kwargs):
    return sorted({f.cwe for f in
                   CrossModuleTaintEngine(**kwargs).analyze_source_code(code)})


class TestAiohttpRequestModel(unittest.TestCase):
    """The request type is registered and its attributes are sources."""

    def test_request_type_is_registered(self):
        self.assertIn("aiohttp.web.Request", REQUEST_TYPES)
        self.assertIn("aiohttp.web.Request", SOURCE_ATTRIBUTES)

    def test_documented_source_attributes(self):
        attrs = SOURCE_ATTRIBUTES["aiohttp.web.Request"]
        for name in ("query", "match_info", "headers", "cookies", "rel_url",
                     "query_string", "path_qs"):
            with self.subTest(attribute=name):
                self.assertIn(name, attrs)

    def test_awaitable_body_readers_are_sources(self):
        for method in ("json", "text", "read", "post", "multipart"):
            with self.subTest(method=method):
                self.assertIn(("aiohttp.web.Request", method), SOURCE_METHODS)


class TestAiohttpTaintFlow(unittest.TestCase):
    """End-to-end flows through the async client and ordinary sinks."""

    def test_query_parameter_to_client_session_is_ssrf(self):
        code = ('import aiohttp\n'
                'from aiohttp import web\n'
                'routes = web.RouteTableDef()\n'
                '@routes.get("/p")\n'
                'async def proxy(request: web.Request):\n'
                + SESSION_GET % 'request.query["url"]')
        self.assertEqual(cwes(code), ["CWE-918"])

    def test_fully_qualified_annotation_resolves(self):
        code = ('import aiohttp\n'
                'import aiohttp.web\n'
                'async def proxy(request: aiohttp.web.Request):\n'
                + SESSION_GET % 'request.query["url"]')
        self.assertEqual(cwes(code), ["CWE-918"])

    def test_awaited_json_body_reaches_shell_sink(self):
        code = ('import os\n'
                'from aiohttp import web\n'
                'async def h(request: web.Request):\n'
                '    body = await request.json()\n'
                '    os.system(body["cmd"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_match_info_reaches_file_open(self):
        code = ('from aiohttp import web\n'
                'async def h(request: web.Request):\n'
                '    return open(request.match_info["name"]).read()\n')
        self.assertEqual(cwes(code), ["CWE-22"])


class TestAiohttpNegatives(unittest.TestCase):
    """The new source must not manufacture findings."""

    def test_constant_url_is_not_ssrf(self):
        code = ('import aiohttp\n'
                'from aiohttp import web\n'
                'async def proxy(request: web.Request):\n'
                + SESSION_GET % '"https://api.internal/health"')
        self.assertEqual(cwes(code), [])

    def test_unannotated_non_request_parameter_is_not_a_source(self):
        """An arbitrary parameter must stay untainted by default."""
        code = ('import aiohttp\n'
                'async def proxy(cfg):\n'
                + SESSION_GET % 'cfg')
        self.assertEqual(cwes(code), [])

    def test_unannotated_handler_is_a_documented_limitation(self):
        """Pins the known gap so a future fix shows up as a test change.

        An unannotated ``request`` parameter carries no static type, so it is
        only reported under ``--assume-params-tainted``. See the "Known
        limitations" section of ENTERPRISE_AUDIT_REPORT.md.
        """
        code = ('import aiohttp\n'
                'from aiohttp import web\n'
                'routes = web.RouteTableDef()\n'
                '@routes.get("/p")\n'
                'async def proxy(request):\n'
                + SESSION_GET % 'request.query["url"]')
        self.assertEqual(cwes(code), [])
        self.assertEqual(cwes(code, assume_params_tainted=True), ["CWE-918"])


if __name__ == "__main__":
    unittest.main(verbosity=2)


def test_aiohttp_annotation_coverage():
    engine = CrossModuleTaintEngine()
    engine.analyze_source_code("""
from aiohttp import web as w
routes = w.RouteTableDef()
@routes.get("/")
@routes.get("/home")
async def home(req): pass
@routes.post("/")
async def save(req: w.Request): pass
routes = OtherTable()
@routes.get("/other")
async def unrelated(req): pass
""")
    assert engine.stats()["aiohttp_route_parameters"] == {"annotated": 1, "unannotated": 1}
