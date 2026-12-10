"""Second-order (stored) taint: value stashed in a durable store in one unit
reaches a sink when read back in another. Exercises the persist_out store for
the Django cache framework and the HTTP session mapping.
"""
import os
import sys

import pytest


from security_auditor.analysis import CrossModuleTaintEngine


def cwes(src: str):
    engine = CrossModuleTaintEngine()
    return {f.cwe for f in engine.analyze_source_code(src, file_path="t.py")}


# ---------------------------------------------------------------- Django cache

def test_cache_stored_taint_is_reported():
    src = (
        "import os\n"
        "from django.core.cache import cache\n"
        "def stash():\n"
        "    cache.set('k', request.args['x'])\n"
        "def emit():\n"
        "    os.system(cache.get('k'))\n"
    )
    assert "CWE-78" in cwes(src)


def test_cache_sanitized_before_store_is_clean():
    src = (
        "import os, shlex\n"
        "from django.core.cache import cache\n"
        "def stash():\n"
        "    cache.set('k', shlex.quote(request.args['x']))\n"
        "def emit():\n"
        "    os.system(cache.get('k'))\n"
    )
    assert "CWE-78" not in cwes(src)


def test_cache_distinct_key_does_not_leak():
    src = (
        "import os\n"
        "from django.core.cache import cache\n"
        "def stash():\n"
        "    cache.set('a', request.args['x'])\n"
        "def emit():\n"
        "    os.system(cache.get('b'))\n"
    )
    assert "CWE-78" not in cwes(src)


# --------------------------------------------------------------- HTTP session

def test_session_subscript_stored_taint_is_reported():
    src = (
        "import os\n"
        "def stash():\n"
        "    request.session['note'] = request.args['x']\n"
        "def emit():\n"
        "    os.system(request.session['note'])\n"
    )
    assert "CWE-78" in cwes(src)


def test_session_method_read_stored_taint_is_reported():
    src = (
        "import os\n"
        "def stash():\n"
        "    request.session['note'] = request.args['x']\n"
        "def emit():\n"
        "    os.system(request.session.get('note'))\n"
    )
    assert "CWE-78" in cwes(src)


def test_session_sanitized_before_store_is_clean():
    src = (
        "import os, shlex\n"
        "def stash():\n"
        "    request.session['note'] = shlex.quote(request.args['x'])\n"
        "def emit():\n"
        "    os.system(request.session['note'])\n"
    )
    assert "CWE-78" not in cwes(src)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
