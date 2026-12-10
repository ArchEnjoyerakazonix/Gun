"""CWE-89 recall: raw ``cursor.execute(<dynamically-built SQL string>)``.

A query string assembled by concatenation, ``%`` formatting, ``str.format`` or
an f-string with a runtime (non-constant) component reaching ``cursor.execute``
/ ``.executemany`` is SQL injection -- the classic raw-SQL signal -- regardless
of whether a taint source has been pinned. A fully constant query, a
parameterized query (placeholders + params passed separately), and psycopg2's
``sql.SQL(...).format(sql.Identifier(...))` safe-composition API are NOT
injection and must stay clean (precision is sacred: 0 FP).

The receiver is recognised by name (``cursor``/``cur``/``conn``/``session``/
``db``/``engine`` and cursor/conn/session substrings such as ``mydbCursor``);
the dynamic-SQL argument gate is what keeps that permissive match precise.

Grounded in the semgrep-rules corpus (lang/security/audit/sqli/psycopg-sqli.py,
flask/security/injection/tainted-sql-string.py,
aws-lambda/security/mysql-sqli.py).
"""
import os
import sys

import pytest


from security_auditor.analysis import CrossModuleTaintEngine


def cwes(src: str):
    engine = CrossModuleTaintEngine()
    return {f.cwe for f in engine.analyze_source_code(src, file_path="t.py")}


HEAD = (
    "import psycopg2\n"
    "def run(user_input):\n"
    "    conn = psycopg2.connect('dbname=test')\n"
    "    cur = conn.cursor()\n"
)


# --------------------------------------------------------------- recall (flag)

def test_concat_flags():
    assert "CWE-89" in cwes(HEAD + "    cur.execute('SELECT * FROM t WHERE a=' + user_input)\n")


def test_percent_format_flags():
    assert "CWE-89" in cwes(HEAD + "    cur.execute('SELECT * FROM %s' % (user_input))\n")


def test_str_format_flags():
    assert "CWE-89" in cwes(HEAD + "    cur.execute('SELECT * FROM {}'.format(user_input))\n")


def test_fstring_flags():
    assert "CWE-89" in cwes(HEAD + "    cur.execute(f'SELECT * FROM {user_input}')\n")


def test_via_variable_flags():
    src = HEAD + "    q = 'SELECT * FROM {}'.format(user_input)\n    cur.execute(q)\n"
    assert "CWE-89" in cwes(src)


def test_executemany_flags():
    assert "CWE-89" in cwes(HEAD + "    cur.executemany('INSERT INTO t VALUES (' + user_input + ')')\n")


def test_engine_receiver_flags():
    src = (
        "import flask\n"
        "from flask_sqlalchemy import SQLAlchemy\n"
        "engine = SQLAlchemy()\n"
        "def v():\n"
        "    name = flask.request.args.get('name')\n"
        "    engine.execute(\"INSERT INTO person (name) VALUES ('\" + name + \"')\")\n"
    )
    assert "CWE-89" in cwes(src)


def test_prefixed_cursor_name_flags():
    src = (
        "def lambda_handler(event, context):\n"
        "    ip = event['q']['ip']\n"
        "    sql = 'UPDATE t SET x = %s' % (ip)\n"
        "    mydbCursor.execute(sql)\n"
    )
    assert "CWE-89" in cwes(src)


# --------------------------------------------------------------- precision (clean)

def test_constant_query_is_clean():
    assert "CWE-89" not in cwes(HEAD + "    cur.execute('SELECT * FROM users')\n")


def test_parameterized_query_is_clean():
    # Constant SQL string + params passed separately -- the safe DB-API idiom.
    assert "CWE-89" not in cwes(HEAD + "    cur.execute('SELECT * FROM t WHERE a=%s', (user_input,))\n")


def test_concat_of_constants_is_clean():
    assert "CWE-89" not in cwes(HEAD + "    cur.execute('SELECT * FROM t WHERE a=' + '3')\n")


def test_fstring_without_interpolation_is_clean():
    assert "CWE-89" not in cwes(HEAD + "    cur.execute(f'SELECT * FROM users')\n")


def test_format_no_args_is_clean():
    assert "CWE-89" not in cwes(HEAD + "    cur.execute('SELECT * FROM users'.format())\n")


def test_percent_empty_tuple_is_clean():
    assert "CWE-89" not in cwes(HEAD + "    cur.execute('SELECT * FROM users' % ())\n")


def test_constant_via_variable_is_clean():
    src = HEAD + "    lastname = 'fixed'\n    cur.execute('SELECT * FROM t WHERE n=' + lastname)\n"
    assert "CWE-89" not in cwes(src)


def test_psycopg2_sql_compose_is_clean():
    # sql.SQL("... {} ...").format(sql.Identifier(x)) is the safe composition API.
    src = (
        "from psycopg2 import sql\n"
        "def run(user_input):\n"
        "    cur = get_cursor()\n"
        "    q = sql.SQL('select {f} from t').format(f=sql.Identifier(user_input))\n"
        "    cur.execute(q)\n"
    )
    assert "CWE-89" not in cwes(src)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
