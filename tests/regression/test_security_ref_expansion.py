"""Regression tests for Security Reference Expansion (Steps 2, 3, and 4).

Covers paired True Positive (TP) and True Negative (TN) cases for newly modeled
sources/sinks, unsafe keyword configuration sinks, strict schema validation,
and AST-based hardcoded secret detection with redaction, SARIF, and cache parity.
"""

import json
import unittest

from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.incremental import finding_from_data, finding_to_data
from security_auditor.analysis.models_loader import ModelRegistry
from security_auditor.analysis.models_schema import SchemaValidationError
from security_auditor.analysis.reporting import finding_record, new_findings, stable_fingerprint
from security_auditor.analysis.sarif_exporter import SARIFExporter


def _scan(code: str):
    engine = CrossModuleTaintEngine(assume_params_tainted=False)
    return engine.analyze_source_code(code, "app.py")


def _cwes(code: str):
    return [f.cwe for f in _scan(code)]


class TestStep2ModelsAndSources(unittest.TestCase):
    """Verify Step 2 sources, propagators, and sink models (paired TP/TN)."""

    def test_flask_sources_and_markupsafe_xss(self):
        tp_data = """
from flask import request
from markupsafe import Markup
def view():
    return Markup(request.data)
"""
        tp_get_data = """
from flask import request
from markupsafe import Markup
def view():
    return Markup(request.get_data(as_text=True))
"""
        tp_get_json = """
from flask import request
from markupsafe import Markup
def view():
    payload = request.get_json()
    return Markup(payload["html"])
"""
        tp_qs = """
from flask import request
from markupsafe import Markup
def view():
    return Markup(request.query_string)
"""
        tn = """
from markupsafe import Markup
def view():
    return Markup("<b>static</b>")
"""
        self.assertIn("CWE-79", _cwes(tp_data))
        self.assertIn("CWE-79", _cwes(tp_get_data))
        self.assertIn("CWE-79", _cwes(tp_get_json))
        self.assertIn("CWE-79", _cwes(tp_qs))
        self.assertEqual(_cwes(tn), [])

    def test_http_clients_ssrf(self):
        tp_cases = [
            """
import requests
from flask import request
def f():
    s = requests.Session()
    return s.put(request.args.get("u"))
""",
            """
import httpx
from flask import request
async def f():
    async with httpx.AsyncClient() as c:
        return await c.post(request.args.get("u"))
""",
            """
import urllib3
from flask import request
def f():
    http = urllib3.PoolManager()
    return http.request("GET", request.args.get("u"))
""",
            """
import http.client
from flask import request
def f():
    conn = http.client.HTTPSConnection("api.example.com")
    conn.request("GET", request.args.get("u"))
""",
        ]
        for code in tp_cases:
            with self.subTest(code=code[:40]):
                self.assertIn("CWE-918", _cwes(code))

        tn_const_host = """
import requests
from flask import request
def f():
    s = requests.Session()
    uid = request.args.get("id")
    return s.put(f"https://api.example.com/users/{uid}")
"""
        self.assertEqual(_cwes(tn_const_host), [])

    def test_deserialization_and_archive_traversal(self):
        tp_cloudpickle = """
import cloudpickle
from flask import request
def f():
    return cloudpickle.loads(request.data)
"""
        tp_unpickler = """
import io, pickle
from flask import request
def f():
    return pickle.Unpickler(io.BytesIO(request.data)).load()
"""
        tp_shelve = """
import shelve
from flask import request
def f():
    return shelve.DbfilenameShelf(request.args.get("p"))
"""
        tn_deser = """
import cloudpickle
def f():
    return cloudpickle.loads(b"const")
"""
        self.assertIn("CWE-502", _cwes(tp_cloudpickle))
        self.assertIn("CWE-502", _cwes(tp_unpickler))
        self.assertIn("CWE-502", _cwes(tp_shelve))
        self.assertEqual(_cwes(tn_deser), [])

        tp_shutil = """
import shutil
from flask import request
def f():
    shutil.unpack_archive(request.args.get("a"), "/tmp/out")
"""
        tp_tar = """
import io, tarfile
from flask import request
def f():
    with tarfile.open(fileobj=io.BytesIO(request.data)) as tf:
        tf.extractall("/tmp/out")
"""
        tp_zip = """
import io, zipfile
from flask import request
def f():
    with zipfile.ZipFile(io.BytesIO(request.data)) as zf:
        zf.extractall("/tmp/out")
"""
        tn_tar_safe = """
import io, tarfile
from flask import request
def f():
    with tarfile.open(fileobj=io.BytesIO(request.data)) as tf:
        tf.extractall("/tmp/out", filter="data")
"""
        self.assertIn("CWE-22", _cwes(tp_shutil))
        self.assertIn("CWE-22", _cwes(tp_tar))
        self.assertIn("CWE-22", _cwes(tp_zip))
        self.assertEqual(_cwes(tn_tar_safe), [])

    def test_exec_importlib_ssti_ldap_xpath_xxe(self):
        tp_ssh = """
import paramiko
from flask import request
def f():
    c = paramiko.SSHClient()
    return c.exec_command(request.args.get("cmd"))
"""
        tn_ssh = """
import paramiko
def f():
    c = paramiko.SSHClient()
    return c.exec_command("uptime")
"""
        self.assertIn("CWE-78", _cwes(tp_ssh))
        self.assertEqual(_cwes(tn_ssh), [])

        tp_imp = """
import importlib
from flask import request
def f():
    return importlib.import_module(request.args.get("m"))
"""
        tn_imp = """
import importlib
def f():
    return importlib.import_module("json")
"""
        self.assertIn("CWE-94", _cwes(tp_imp))
        self.assertEqual(_cwes(tn_imp), [])

        tp_django_tpl = """
from django.template import Template
from flask import request
def f():
    return Template(request.args.get("t"))
"""
        tp_chameleon = """
from chameleon import PageTemplate
from flask import request
def f():
    return PageTemplate(request.args.get("t"))
"""
        tn_tpl = """
from django.template import Template
def f():
    return Template("<h1>Hello</h1>")
"""
        self.assertIn("CWE-94", _cwes(tp_django_tpl))
        self.assertIn("CWE-94", _cwes(tp_chameleon))
        self.assertEqual(_cwes(tn_tpl), [])

        tp_ldap = """
import ldap
from flask import request
def f(conn: ldap.ldapobject.LDAPObject):
    q = f"(uid={request.args.get('u')})"
    return conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, q)
"""
        tp_ldap3 = """
import ldap3
from flask import request
def f():
    conn = ldap3.Connection(None)
    q = f"(uid={request.args.get('u')})"
    return conn.search("dc=example,dc=com", q)
"""
        tn_ldap = """
import ldap
from ldap.filter import escape_filter_chars
from flask import request
def f(conn: ldap.ldapobject.LDAPObject):
    safe_u = escape_filter_chars(request.args.get("u"))
    return conn.search_s("dc=example,dc=com", ldap.SCOPE_SUBTREE, f"(uid={safe_u})")
"""
        self.assertIn("CWE-90", _cwes(tp_ldap))
        self.assertIn("CWE-90", _cwes(tp_ldap3))
        self.assertEqual(_cwes(tn_ldap), [])

        tp_xpath_compiled = """
from lxml import etree
from flask import request
def f():
    return etree.XPath(request.args.get("q"))
"""
        tp_xpath_elem = """
from lxml import etree
from flask import request
def f():
    doc = etree.fromstring("<r/>")
    return doc.xpath(request.args.get("q"))
"""
        tn_xpath = """
from lxml import etree
from flask import request
def f():
    doc = etree.fromstring("<r/>")
    return doc.xpath("//user[@name=$u]", u=request.args.get("q"))
"""
        self.assertIn("CWE-643", _cwes(tp_xpath_compiled))
        self.assertIn("CWE-643", _cwes(tp_xpath_elem))
        self.assertEqual(_cwes(tn_xpath), [])

        tp_xxe = """
import xml.etree.ElementTree as ET
from flask import request
def f():
    return ET.fromstring(request.data)
"""
        tn_xxe = """
import defusedxml.ElementTree as ET
from flask import request
def f():
    return ET.fromstring(request.data)
"""
        self.assertIn("CWE-611", _cwes(tp_xxe))
        self.assertEqual(_cwes(tn_xxe), [])


class TestStep3ConfigSinksAndSchema(unittest.TestCase):
    """Verify Step 3 unsafe keyword configuration sinks and strict schema validation."""

    def test_tls_verification_and_unconditional_config_sinks(self):
        self.assertEqual(_cwes('import requests\nrequests.get("https://x.com", verify=False)'), ["CWE-295"])
        self.assertEqual(_cwes('import requests\nrequests.get("https://x.com", verify=True)'), [])
        self.assertEqual(_cwes('import requests\ns = requests.Session()\ns.post("https://x.com", verify=False)'), ["CWE-295"])
        self.assertEqual(_cwes('import httpx\nc = httpx.Client(verify=False)'), ["CWE-295"])
        self.assertEqual(_cwes('import httpx\nc = httpx.Client(verify=True)'), [])
        self.assertEqual(_cwes('import ssl\nctx = ssl._create_unverified_context()'), ["CWE-295"])
        self.assertEqual(_cwes('import paramiko\np = paramiko.AutoAddPolicy()'), ["CWE-295"])
        self.assertEqual(_cwes('import logging.config\nlogging.config.listen(9999)'), ["CWE-94"])
        self.assertEqual(_cwes('import tempfile\ntempfile.mktemp()'), ["CWE-377"])
        self.assertEqual(_cwes('import tempfile\ntempfile.NamedTemporaryFile()'), [])

    def test_jinja_jwt_flask_debug_paired_tp_tn(self):
        self.assertEqual(_cwes('import jinja2\njinja2.Environment(autoescape=False)'), ["CWE-79"])
        self.assertEqual(_cwes('import jinja2\njinja2.Environment(autoescape=True)'), [])
        self.assertEqual(_cwes('import jwt\njwt.decode("t", "k", algorithms=["HS256"], options={"verify_signature": False})'), ["CWE-347"])
        self.assertEqual(_cwes('import jwt\njwt.decode("t", "k", algorithms=["HS256"])'), [])
        self.assertEqual(_cwes('from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)'), ["CWE-489"])
        self.assertEqual(_cwes('from flask import Flask\napp = Flask(__name__)\napp.run(debug=False)'), [])

    def test_strict_schema_rejects_malformed_unsafe_keyword_values(self):
        reg = ModelRegistry()
        with self.assertRaises(SchemaValidationError):
            reg.load_pack_dict({
                "name": "bad_unsafe_kw_map",
                "version": "1.0.0",
                "framework": "test",
                "sinks": [{
                    "cwe": "CWE-295",
                    "fqns": ["corp.req"],
                    "configuration_sink": True,
                    "unsafe_keyword_values": ["not-a-dict"],
                }],
            })
        with self.assertRaises(SchemaValidationError):
            reg.load_pack_dict({
                "name": "bad_unsafe_kw_vals",
                "version": "1.0.0",
                "framework": "test",
                "sinks": [{
                    "cwe": "CWE-295",
                    "fqns": ["corp.req"],
                    "configuration_sink": True,
                    "unsafe_keyword_values": {"verify": "false"},
                }],
            })


class TestStep4AstSecretDetection(unittest.TestCase):
    """Verify AST secret detection, redaction, SARIF export, and cache serialization."""

    def test_secret_tp_redaction_sarif_and_cache(self):
        aws = "AKIA" + "Q7X2M5P4L3Z6R4W7"
        ghp = "ghp_" + "9xK2mP7qL4zR8vW3nJ6bT5cY1dF0hG2aS4eQ"
        label = "RSA PRIVATE KEY"
        pem = (
            f"-----BEGIN {label}-----\n"
            + "MIIEowIBAAKCAQEA7xK2mP9qL4zR8vW3nJ6bT5cY1dF0hG2aS4eQ9xK2mP7qL4zR8vW3\n"
            + f"-----END {label}-----"
        )
        code = f'AWS = "{aws}"\nGH = "{ghp}"\nKEY = {pem!r}\n'
        findings = _scan(code)
        self.assertEqual(len(findings), 3)
        for f in findings:
            self.assertEqual(f.cwe, "CWE-798")
            self.assertEqual(f.tier, "strict")
            self.assertEqual(f.category, "hardcoded_secret")
        self.assertNotIn(aws, findings[0].sink_node.code_snippet)
        self.assertNotIn(ghp, findings[1].sink_node.code_snippet)
        self.assertIn("[REDACTED]", findings[2].sink_node.code_snippet)

        sarif = SARIFExporter().export(findings)
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 3)
        self.assertEqual(results[0]["ruleId"], "GUN-CWE-798")

        rehydrated = finding_from_data(finding_to_data(findings[0]))
        self.assertEqual(rehydrated.cwe, "CWE-798")
        self.assertEqual(rehydrated.tier, "strict")
        self.assertEqual(rehydrated.category, "hardcoded_secret")
        self.assertEqual(rehydrated.sink_node.symbol_name, findings[0].sink_node.symbol_name)

    def test_secret_tn_filters(self):
        aws = "AKIA" + "Q7X2M5P4L3Z6R4W7"
        low = "ghp_" + ("a" * 36)
        stripe_test = "sk_test_" + "9xK2mP7qL4zR8vW3nJ6bT5cY1dF"
        placeholder = "AKIA" + "IOSFODNN7EXAMPLE"
        code = (
            f"# {aws}\n"
            f'EX = "{placeholder}"\n'
            f'LOW = "{low}"\n'
            f'ST = "{stripe_test}"\n'
        )
        self.assertEqual(_scan(code), [])


class TestStageBHighPrecisionExpansion(unittest.TestCase):
    """Verify Stage B high-precision rules (B1-B6 paired TP/TN)."""

    def test_redos_catastrophic_tp_and_linear_tn(self):
        tp_direct = """
import re
from flask import request
def f():
    return re.search(r"^([0-9a-zA-Z]([-.\\w]*[0-9a-zA-Z])*)$", request.args.get("email"))
"""
        tp_compiled = """
import re
from flask import request
PATTERN = r"((a)+)+"
def f():
    pat = re.compile(PATTERN)
    return pat.match(request.args.get("u"))
"""
        tp_sub = """
import re
from flask import request
def f():
    return re.sub(r"(a+)+", "x", request.args.get("u"))
"""
        tn_def_only = """
import re
PATTERN = r"((a)+)+"
"""
        tn_linear = """
import re
from flask import request
def f():
    return re.search(r"^[a-z0-9]+[\\._]?[a-z0-9]+[@]\\w+[.]\\w{2,3}$", request.args.get("email"))
"""
        self.assertIn("CWE-1333", _cwes(tp_direct))
        self.assertIn("CWE-1333", _cwes(tp_compiled))
        self.assertIn("CWE-1333", _cwes(tp_sub))
        self.assertEqual(_cwes(tn_def_only), [])
        self.assertEqual(_cwes(tn_linear), [])

    def test_weak_hash_tp_and_usedforsecurity_tn(self):
        self.assertEqual(_cwes('import hashlib\nhashlib.md5(b"x")'), ["CWE-328"])
        self.assertEqual(_cwes('import hashlib\nhashlib.sha1()'), ["CWE-328"])
        self.assertEqual(_cwes('import hashlib\nhashlib.new("SHA1")'), ["CWE-328"])
        self.assertEqual(_cwes('import hashlib\nhashlib.new("SHA256")'), [])
        self.assertEqual(_cwes('import hashlib\nhashlib.md5(b"x", usedforsecurity=False)'), [])
        self.assertEqual(_cwes('import hashlib\nhashlib.new("MD5", usedforsecurity=False)'), [])

    def test_django_csrf_exempt_tp_and_tn(self):
        tp = """
from django.views.decorators.csrf import csrf_exempt
@csrf_exempt
def transfer(request):
    if request.user.is_authenticated:
        return request.POST.get("amount")
    return None
"""
        tn_protected = """
from django.views.decorators.csrf import csrf_protect
@csrf_protect
def transfer(request):
    if request.user.is_authenticated:
        return request.POST.get("amount")
    return None
"""
        tn_unrelated = """
def csrf_exempt(fn):
    return fn
@csrf_exempt
def helper(request):
    if request.user.is_authenticated:
        return request.POST.get("x")
    return None
"""
        tn_webhook = """
from django.views.decorators.csrf import csrf_exempt
@csrf_exempt
def webhook(request):
    return None
"""
        tn_readonly_get = """
from django.views.decorators.csrf import csrf_exempt
@csrf_exempt
def page(request):
    if request.user.is_authenticated:
        return render(request, "x.html")
    return None
"""
        self.assertIn("CWE-352", _cwes(tp))
        self.assertEqual(_cwes(tn_protected), [])
        self.assertEqual(_cwes(tn_unrelated), [])
        self.assertEqual(_cwes(tn_webhook), [])
        self.assertEqual(_cwes(tn_readonly_get), [])

    def test_insecure_random_security_context_and_tainted_seed(self):
        tp_context_fn = """
import random
def generate_api_key():
    return "".join(random.choices("abc", k=16))
"""
        tp_context_var = """
from random import randint
def send_code():
    otp_code = randint(100, 999)
    return otp_code
"""
        tp_seeded = """
import random
from flask import request
def gen():
    random.seed(request.args.get("s"))
    return str(random.random())
"""
        tn_normal = """
import random
def roll_dice():
    step_count = random.randint(1, 6)
    return step_count
"""
        self.assertIn("CWE-330", _cwes(tp_context_fn))
        self.assertIn("CWE-330", _cwes(tp_context_var))
        self.assertIn("CWE-330", _cwes(tp_seeded))
        self.assertEqual(_cwes(tn_normal), [])

    def test_elementtree_lxml_findall_and_httpclient_putrequest(self):
        tp_et = """
import xml.etree.ElementTree as ET
from flask import request
def f():
    node = ET.fromstring("<r/>")
    return node.findall(request.args.get("q"))
"""
        tp_lxml_root = """
from lxml import etree
from flask import request
def f():
    tree = etree.parse("data.xml")
    root = tree.getroot()
    return root.findtext(request.args.get("q"))
"""
        tn_et = """
import xml.etree.ElementTree as ET
def f():
    node = ET.fromstring("<r><a/></r>")
    return node.findall("./a")
"""
        tp_putreq = """
import http.client
from flask import request
def f():
    conn = http.client.HTTPSConnection("api.example.com")
    conn.putrequest("GET", request.args.get("u"))
"""
        self.assertIn("CWE-643", _cwes(tp_et))
        self.assertIn("CWE-643", _cwes(tp_lxml_root))
        self.assertEqual(_cwes(tn_et), [])
        self.assertIn("CWE-918", _cwes(tp_putreq))

    def test_framework_secrets_debug_connexion_and_jinja_loader(self):
        tp_django_settings = """
INSTALLED_APPS = ["app"]
SECRET_KEY = "django-" + ""
SECRET_COOKIE_KEY = "cookie-secret"
DEBUG = True
"""
        tp_django_literal = """
INSTALLED_APPS = ["app"]
SECRET_KEY = "dev-hardcoded"
DEBUG = True
"""
        tp_flask_jwt_jinja = """
import flask, jwt, connexion, jinja2
app = connexion.App(__name__)
app.secret_key = "hardcoded"
tok = jwt.encode({"a": 1}, "jwt-secret", algorithm="HS256")
env = jinja2.Environment(loader=jinja2.FileSystemLoader("templates"))
app.run(debug=True)
"""
        tn_safe = """
import os, jwt, connexion, jinja2
app = connexion.App(__name__)
app.secret_key = os.environ["SECRET"]
tok = jwt.encode({"a": 1}, os.environ["JWT_SECRET"], algorithm="HS256")
env = jinja2.Environment(loader=jinja2.FileSystemLoader("templates"), autoescape=True)
app.run(debug=False)
"""
        self.assertIn("CWE-489", _cwes(tp_django_settings))
        self.assertIn("CWE-798", _cwes(tp_django_literal))
        self.assertIn("CWE-489", _cwes(tp_django_literal))
        cwes_combo = _cwes(tp_flask_jwt_jinja)
        self.assertIn("CWE-798", cwes_combo)
        self.assertIn("CWE-79", cwes_combo)
        self.assertIn("CWE-489", cwes_combo)
        self.assertEqual(_cwes(tn_safe), [])

    def test_adjacent_finding_redacts_secrets_in_sarif_and_json(self):
        ghp = "ghp_" + "9xK2mP7qL4zR8vW3nJ6bT5cY1dF0hG2aS4eQ"
        aws = "AKIA" + "Q7X2M5P4L3Z6R4W7"
        code = f"""
import os
import requests
from flask import request

def handler():
    requests.get(request.args.get("u"), headers={{"Authorization": "Bearer {ghp}"}}, verify=False)
    os.system("curl -H 'X-AWS: {aws}' " + request.args.get("c"))
"""
        findings = _scan(code)
        cwes = {f.cwe for f in findings}
        self.assertTrue({"CWE-295", "CWE-918", "CWE-78", "CWE-798"} <= cwes, f"Missing expected CWEs in {cwes}")
        for f in findings:
            self.assertNotIn(ghp, f.sink_node.code_snippet)
            self.assertNotIn(aws, f.sink_node.code_snippet)
            self.assertNotIn(ghp, f.source_node.code_snippet)
            self.assertNotIn(aws, f.source_node.code_snippet)
            record_json = json.dumps(finding_record(f))
            self.assertNotIn(ghp, record_json)
            self.assertNotIn(aws, record_json)
        sarif_json = json.dumps(SARIFExporter().export(findings))
        self.assertNotIn(ghp, sarif_json)
        self.assertNotIn(aws, sarif_json)

    def test_multiple_secrets_in_same_literal_all_reported(self):
        ghp1 = "ghp_" + "9xK2mP7qL4zR8vW3nJ6bT5cY1dF0hG2aS4eQ"
        ghp2 = "ghp_" + "2mP7qL4zR8vW3nJ6bT5cY1dF0hG2aS4eQ9xK"
        aws = "AKIA" + "Q7X2M5P4L3Z6R4W7"
        code_same_line = f'TOKENS = "first={ghp1} second={ghp2}"\n'
        findings_same = [f for f in _scan(code_same_line) if f.cwe == "CWE-798"]
        self.assertEqual(len(findings_same), 2)

        code_multiline = f'CREDS = """\naws={aws}\ngh={ghp1}\n"""\n'
        findings_multi = [f for f in _scan(code_multiline) if f.cwe == "CWE-798"]
        self.assertEqual(len(findings_multi), 2)
        self.assertNotEqual(findings_multi[0].sink_node.line_no, findings_multi[1].sink_node.line_no)

    def test_distinct_secrets_have_distinct_stable_fingerprints_and_baseline_diff(self):
        ghp1 = "ghp_" + "9xK2mP7qL4zR8vW3nJ6bT5cY1dF0hG2aS4eQ"
        ghp2 = "ghp_" + "9xK2mP7qL4zR8vW3nJ6bT5cY1dF0hG2aS4eQ"[:4] + "Zm9Kp3Qr7Vt2Wx8Ny5Bc1Df0Hg4Ja6Se2Lm3"[:32]
        v1 = f'A = "{ghp1}"\n'
        v2 = f'# shifted line 1\n# shifted line 2\nA = "{ghp1}"\nB = "{ghp2}"\n'
        f1 = [f for f in _scan(v1) if f.cwe == "CWE-798"]
        f2 = [f for f in _scan(v2) if f.cwe == "CWE-798"]
        self.assertEqual(len(f1), 1)
        self.assertEqual(len(f2), 2)
        self.assertNotEqual(stable_fingerprint(f2[0]), stable_fingerprint(f2[1]))
        baseline = {stable_fingerprint(f) for f in f1}
        added = new_findings(f2, baseline)
        self.assertEqual(len(added), 1)
        self.assertEqual(added[0].sink_node.line_no, 4)

        rehydrated = finding_from_data(finding_to_data(f1[0]))
        self.assertEqual(stable_fingerprint(rehydrated), stable_fingerprint(f1[0]))

        csrf_code = """
from django.views.decorators.csrf import csrf_exempt
@csrf_exempt
def view_a(request):
    if request.user.is_authenticated:
        return request.POST.get("x")
@csrf_exempt
def view_b(request):
    if request.user.is_authenticated:
        return request.POST.get("y")
"""
        csrf_findings = [f for f in _scan(csrf_code) if f.cwe == "CWE-352"]
        self.assertEqual(len(csrf_findings), 2)
        self.assertNotEqual(stable_fingerprint(csrf_findings[0]), stable_fingerprint(csrf_findings[1]))

    def test_escaped_newline_in_string_reports_exact_physical_line(self):
        ghp = "ghp_" + "9xK2mP7qL4zR8vW3nJ6bT5cY1dF0hG2aS4eQ"
        single_line = f'S = "header\\nline2\\n{ghp}"\n'
        f_single = [f for f in _scan(single_line) if f.cwe == "CWE-798"]
        self.assertEqual(len(f_single), 1)
        self.assertEqual(f_single[0].sink_node.line_no, 1)

        multiline_escaped = f'CREDS = """\nfoo\\nbar {ghp}\n"""\n'
        f_multi = [f for f in _scan(multiline_escaped) if f.cwe == "CWE-798"]
        self.assertEqual(len(f_multi), 1)
        self.assertEqual(f_multi[0].sink_node.line_no, 2)


if __name__ == "__main__":
    unittest.main()
