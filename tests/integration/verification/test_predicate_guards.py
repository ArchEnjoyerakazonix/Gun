"""Tests for branch-sensitive predicate guard refinement (Milestone 1 / R4).

Covers:
- True branch guard attaches URL_HOST_VALIDATED constraint and suppresses CWE-601/CWE-918.
- Ignored predicate calls (un-guarded expressions) preserve active taint -> reports CWE-601.
- False branches (else) preserve active taint -> reports CWE-601.
- Guard clauses with early termination (return/raise) refine post-condition -> safe.
- Ternary expressions (IfExp) condition refinement.
- Non-URL sinks (e.g. CWE-78 command injection, CWE-89 SQL injection) remain active.
- Assert statements and match case guards.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]

from security_auditor.analysis import CrossModuleTaintEngine


def cwes(code: str, **kwargs) -> list[str]:
    engine = CrossModuleTaintEngine(**kwargs)
    return sorted({f.cwe for f in engine.analyze_source_code(code)})


def findings(code: str, **kwargs):
    engine = CrossModuleTaintEngine(**kwargs)
    return list(engine.analyze_source_code(code))


class TestPredicateGuards(unittest.TestCase):

    def test_guarded_true_branch_safe(self):
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    url = request.GET.get('next')\n"
            "    if url_has_allowed_host_and_scheme(url, allowed_hosts={'example.com'}):\n"
            "        return redirect(url)\n"
            "    return redirect('/')\n"
        )
        self.assertEqual(cwes(code), [])

    def test_ignored_predicate_call_vulnerable(self):
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    url = request.GET.get('next')\n"
            "    url_has_allowed_host_and_scheme(url, allowed_hosts={'example.com'})\n"
            "    return redirect(url)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_unsafe_fallback_branch_vulnerable(self):
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    url = request.GET.get('next')\n"
            "    if url_has_allowed_host_and_scheme(url, allowed_hosts={'example.com'}):\n"
            "        pass\n"
            "    else:\n"
            "        return redirect(url)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_guard_clause_early_return_safe(self):
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    url = request.GET.get('next')\n"
            "    if not url_has_allowed_host_and_scheme(url, allowed_hosts={'example.com'}):\n"
            "        return redirect('/')\n"
            "    return redirect(url)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_guard_clause_early_raise_safe(self):
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    url = request.GET.get('next')\n"
            "    if not url_has_allowed_host_and_scheme(url, allowed_hosts={'example.com'}):\n"
            "        raise ValueError('unsafe url')\n"
            "    return redirect(url)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_is_safe_url_predicate_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    url = request.GET.get('next')\n"
            "    if is_safe_url(url, allowed_hosts={'example.com'}):\n"
            "        return redirect(url)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_predicate_keyword_argument_safe(self):
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    url = request.GET.get('next')\n"
            "    if url_has_allowed_host_and_scheme(url=url, allowed_hosts={'example.com'}):\n"
            "        return redirect(url)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_ternary_guarded_safe(self):
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    raw_url = request.GET.get('next')\n"
            "    dest = raw_url if url_has_allowed_host_and_scheme(raw_url) else '/'\n"
            "    return redirect(dest)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_ternary_fallback_vulnerable(self):
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    raw_url = request.GET.get('next')\n"
            "    fallback = request.GET.get('fallback')\n"
            "    dest = raw_url if url_has_allowed_host_and_scheme(raw_url) else fallback\n"
            "    return redirect(dest)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_cross_cwe_command_injection_guarded_vulnerable(self):
        code = (
            "import os\n"
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "def view(request):\n"
            "    cmd = request.GET.get('cmd')\n"
            "    if url_has_allowed_host_and_scheme(cmd, allowed_hosts={'example.com'}):\n"
            "        os.system(cmd)\n"
        )
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_cross_cwe_sql_injection_guarded_vulnerable(self):
        code = (
            "import sqlite3\n"
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "def view(request):\n"
            "    q = request.GET.get('q')\n"
            "    db = sqlite3.connect('test.db')\n"
            "    if url_has_allowed_host_and_scheme(q, allowed_hosts={'example.com'}):\n"
            "        db.cursor().execute(q)\n"
        )
        self.assertEqual(cwes(code), ["CWE-89"])

    def test_ssrf_allowlist_guarded_safe(self):
        code = (
            "import requests\n"
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "def view(request):\n"
            "    url = request.GET.get('url')\n"
            "    if url_has_allowed_host_and_scheme(url, allowed_hosts={'example.com'}):\n"
            "        return requests.get(url)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_match_case_guard_safe(self):
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request, mode):\n"
            "    url = request.GET.get('next')\n"
            "    match mode:\n"
            "        case 'safe' if url_has_allowed_host_and_scheme(url):\n"
            "            return redirect(url)\n"
            "        case _:\n"
            "            return redirect('/')\n"
        )
        self.assertEqual(cwes(code), [])

    def test_boolean_compare_is_true_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    url = request.GET.get('next')\n"
            "    if is_safe_url(url) is True:\n"
            "        return redirect(url)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_boolean_compare_eq_false_guard_clause_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    url = request.GET.get('next')\n"
            "    if is_safe_url(url) == False:\n"
            "        return redirect('/')\n"
            "    return redirect(url)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_and_conjunction_guarded_safe(self):
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    url = request.GET.get('next')\n"
            "    if True and url_has_allowed_host_and_scheme(url):\n"
            "        return redirect(url)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_requests_request_payload_data_not_ssrf(self):
        """Tainted POST payload in data= of requests.request must not trigger CWE-918 without tainted URL."""
        code = (
            "import requests\n"
            "def view(request):\n"
            "    payload = {'token': request.POST.get('token')}\n"
            "    url = 'http://127.0.0.1:8000/api/log'\n"
            "    requests.request('PATCH', url, data=payload)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_requests_request_tainted_url_reported_as_ssrf(self):
        """Tainted destination URL in requests.request positional arg 1 must trigger CWE-918."""
        code = (
            "import requests\n"
            "def view(request):\n"
            "    url = request.POST.get('target')\n"
            "    requests.request('GET', url)\n"
        )
        self.assertEqual(cwes(code), ["CWE-918"])

    def test_image_open_uploaded_file_stream_not_path_traversal(self):
        """UploadedFile stream passed to Image.open must not trigger CWE-22 Path Traversal."""
        code = (
            "from PIL import Image\n"
            "def view(request):\n"
            "    file = request.FILES['file']\n"
            "    img = Image.open(file)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_image_open_tainted_path_string_reported_as_path_traversal(self):
        """Tainted path string from request.GET passed to Image.open must trigger CWE-22."""
        code = (
            "from PIL import Image\n"
            "def view(request):\n"
            "    path = request.GET['path']\n"
            "    img = Image.open(path)\n"
        )
        self.assertEqual(cwes(code), ["CWE-22"])

    def test_uploaded_file_stream_still_carries_taint_for_deserialization(self):
        """UploadedFile stream passed to yaml.load must still trigger CWE-502 Deserialization."""
        code = (
            "from django.http import HttpRequest\n"
            "import yaml\n"
            "def view(request: HttpRequest):\n"
            "    file = request.FILES['file']\n"
            "    data = yaml.load(file)\n"
        )
        self.assertEqual(cwes(code), ["CWE-502"])

    def test_arbitrary_object_files_not_django_source(self):
        """Arbitrary custom object with attribute FILES is not a Django request source without framework typing."""
        code = (
            "import yaml\n"
            "def helper(custom_obj):\n"
            "    data = custom_obj.FILES['file']\n"
            "    yaml.load(data)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_image_open_bytesio_stream_not_path_traversal(self):
        """io.BytesIO stream wrapping tainted body passed to Image.open is clean for CWE-22."""
        code = (
            "from io import BytesIO\n"
            "from PIL import Image\n"
            "from django.http import HttpRequest\n"
            "def view(request: HttpRequest):\n"
            "    stream = BytesIO(request.body)\n"
            "    img = Image.open(stream)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_attacker_controlled_allowed_hosts_not_sanitized(self):
        """Attacker-controlled allowed_hosts argument must NOT attach validation constraint."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    url = request.GET['url']\n"
            "    hosts = {request.GET['host']}\n"
            "    if url_has_allowed_host_and_scheme(url, allowed_hosts=hosts):\n"
            "        return redirect(url)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_assert_guard_unsafe_by_default(self):
        """assert url_has_allowed_host_and_scheme must NOT suppress finding by default (Python -O strips assert)."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    url = request.GET.get('next')\n"
            "    assert url_has_allowed_host_and_scheme(url, allowed_hosts={'example.com'})\n"
            "    return redirect(url)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_assert_guard_with_assertions_trusted(self):
        """With assertions_trusted=True, assert url_has_allowed_host_and_scheme refines condition."""
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    url = request.GET.get('next')\n"
            "    assert url_has_allowed_host_and_scheme(url, allowed_hosts={'example.com'})\n"
            "    return redirect(url)\n"
        )
        self.assertEqual(cwes(code, assertions_trusted=True), [])

    def test_requests_session_request_destination_role(self):
        """requests.Session().request positional arg 1 and keyword url= are destination sinks."""
        code = (
            "import requests\n"
            "def view(request):\n"
            "    sess = requests.Session()\n"
            "    sess.request('POST', request.GET['target'])\n"
        )
        self.assertEqual(cwes(code), ["CWE-918"])

    def test_httpx_request_destination_role(self):
        """httpx.request positional arg 1 is destination sink."""
        code = (
            "import httpx\n"
            "def view(request):\n"
            "    httpx.request('GET', request.GET['target'])\n"
        )
        self.assertEqual(cwes(code), ["CWE-918"])


if __name__ == "__main__":
    unittest.main()
