"""CWE-918 precision: a request whose scheme://host is a compile-time constant
is not SSRF -- the attacker controls at most the path/query, never the host.

Grounded in GoogleCloudPlatform/python-docs-samples
alm/ui-examples/app.py, whose deploy URL is an f-string with a constant
`https://apigee.googleapis.com` host and tainted path/query components. GUN
used to flag it because an inherited (polluted) url shape looked host-unknown;
the sink now checks the URL argument's AST host directly.
"""
import os
import sys

import pytest


from security_auditor.analysis import CrossModuleTaintEngine


def cwes(src: str):
    engine = CrossModuleTaintEngine()
    return {f.cwe for f in engine.analyze_source_code(src, file_path="t.py")}


def test_const_host_fstring_path_tainted_is_clean():
    src = (
        "import requests\n"
        "def v(request):\n"
        "    org = request.form.get('org')\n"
        "    url = f'https://apigee.googleapis.com/v1/organizations/{org}/apis'\n"
        "    requests.post(url, headers={})\n"
    )
    assert "CWE-918" not in cwes(src)


def test_const_host_multi_fstring_is_clean():
    # Implicitly-concatenated f-strings with several tainted path/query parts,
    # constant host -- the real alm deploy-URL shape.
    src = (
        "import requests\n"
        "def v(request):\n"
        "    org = request.form.get('org')\n"
        "    sa = request.form.get('sa')\n"
        "    url = (\n"
        "        f'https://apigee.googleapis.com/v1/organizations/{org}/'\n"
        "        f'environments/prod/apis/x/revisions/1/'\n"
        "        f'deployments?serviceAccount={sa}&override=true'\n"
        "    )\n"
        "    requests.post(url, headers={})\n"
    )
    assert "CWE-918" not in cwes(src)


def test_const_host_concat_is_clean():
    src = (
        "import requests\n"
        "def v(request):\n"
        "    p = request.form.get('p')\n"
        "    requests.get('https://api.example.com/' + p)\n"
    )
    assert "CWE-918" not in cwes(src)


def test_tainted_host_fstring_still_flags():
    src = (
        "import requests\n"
        "def v(request):\n"
        "    h = request.form.get('h')\n"
        "    requests.get(f'https://{h}/path')\n"
    )
    assert "CWE-918" in cwes(src)


def test_tainted_full_url_still_flags():
    # The urlfetch migration sample shape: entire URL is attacker-controlled.
    src = (
        "import requests\n"
        "def v(request):\n"
        "    url = request.form['url']\n"
        "    requests.get(url, headers={})\n"
    )
    assert "CWE-918" in cwes(src)


def test_scheme_then_tainted_host_concat_still_flags():
    src = (
        "import requests\n"
        "def v(request):\n"
        "    h = request.form.get('h')\n"
        "    requests.get('https://' + h + '/x')\n"
    )
    assert "CWE-918" in cwes(src)


def test_const_host_via_variable_is_clean():
    src = (
        "import requests\n"
        "def v(request):\n"
        "    p = request.form.get('p')\n"
        "    base = f'https://api.example.com/v1/{p}'\n"
        "    requests.get(base)\n"
    )
    assert "CWE-918" not in cwes(src)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
