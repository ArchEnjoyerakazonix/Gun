"""CWE-89 recall: SQLAlchemy Query methods that run a raw SQL text fragment.

``query.filter/.having/.group_by/.order_by/.distinct(<raw sql string>)`` and the
``text(<raw sql string>)`` wrapper are SQL injection sinks -- but ONLY when the
argument is a string built by formatting/concatenation. An ORM column
expression, a bound parameter, a bare variable inside ``text()``, or a constant
is parameterized/safe and must not be flagged (that precision guard is what
lets these very common ORM methods be modelled at all).

Grounded in the semgrep-rules corpus (pyramid/sqlalchemy-sql-injection.py,
sqlalchemy/security/audit/avoid-sqlalchemy-text.py).
"""
import os
import sys

import pytest


from security_auditor.analysis import CrossModuleTaintEngine


def cwes(src: str):
    engine = CrossModuleTaintEngine()
    return {f.cwe for f in engine.analyze_source_code(src, file_path="t.py")}


HEAD = (
    "from pyramid.view import view_config\n"
    "def v(request):\n"
    "    param = request.params['foo']\n"
    "    query = request.dbsession.query(M)\n"
)


@pytest.mark.parametrize("method", ["filter", "having", "group_by", "order_by", "distinct"])
def test_fragment_method_with_format_string_flags(method):
    src = HEAD + f"    query.{method}('col={{}}'.format(param))\n"
    assert "CWE-89" in cwes(src)


def test_fragment_fstring_flags():
    assert "CWE-89" in cwes(HEAD + "    query.order_by(f'name {param}')\n")


def test_fragment_concat_flags():
    assert "CWE-89" in cwes(HEAD + "    query.filter('a=' + param)\n")


def test_fragment_percent_format_flags():
    assert "CWE-89" in cwes(HEAD + "    query.having('x %s' % param)\n")


def test_text_wrapper_concat_flags():
    assert "CWE-89" in cwes(HEAD + "    query.distinct(text('foo' + param))\n")


def test_fragment_via_variable_flags():
    src = HEAD + "    frag = 'col={}'.format(param)\n    query.distinct(frag)\n"
    assert "CWE-89" in cwes(src)


def test_text_wrapper_via_variable_flags():
    src = HEAD + "    frag = 'foo' + param\n    query.distinct(text(frag))\n"
    assert "CWE-89" in cwes(src)


# --------------------------------------------------------------- precision

def test_orm_column_expression_is_clean():
    assert "CWE-89" not in cwes(HEAD + "    query.filter(M.name == param)\n")


def test_keyword_filter_is_clean():
    assert "CWE-89" not in cwes(HEAD + "    query.filter(name=param)\n")


def test_constant_fragment_is_clean():
    assert "CWE-89" not in cwes(HEAD + "    query.order_by('name')\n")


def test_text_bare_variable_is_clean():
    # text(param) with a bare tainted variable is marked ok by the corpus rule;
    # only formatting/concatenation inside text() is the injectable shape.
    assert "CWE-89" not in cwes(HEAD + "    query.distinct(text(param))\n")


def test_distinct_no_args_is_clean():
    assert "CWE-89" not in cwes(HEAD + "    query.distinct()\n")


# ------------------------------------------------------- pyramid source model

def test_pyramid_params_is_a_source():
    src = (
        "import os\n"
        "def v(request):\n"
        "    p = request.params['x']\n"
        "    os.system(p)\n"
    )
    assert "CWE-78" in cwes(src)


def test_pyramid_matchdict_is_a_source():
    src = (
        "import os\n"
        "def v(request):\n"
        "    p = request.matchdict['x']\n"
        "    os.system(p)\n"
    )
    assert "CWE-78" in cwes(src)


def test_view_config_route_is_recognised():
    src = (
        "import os\n"
        "from pyramid.view import view_config\n"
        "@view_config(route_name='r')\n"
        "def v(request):\n"
        "    p = request.params.get('p', '')\n"
        "    os.system('pre' + p + 'suf')\n"
    )
    assert "CWE-78" in cwes(src)


def test_view_config_disambiguates_over_flask_import():
    # A module importing BOTH flask and pyramid: the @view_config decorator
    # must pin the request to pyramid so request.params is still a source
    # (a bare `request` would otherwise resolve to flask, which has no .params).
    src = (
        "import os\n"
        "import flask\n"
        "from pyramid.view import view_config\n"
        "app = flask.Flask(__name__)\n"
        "@view_config(route_name='r')\n"
        "def v(request):\n"
        "    p = request.params.get('p', '')\n"
        "    os.system('pre' + p + 'suf')\n"
    )
    assert "CWE-78" in cwes(src)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
