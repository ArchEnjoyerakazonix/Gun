"""Precision: the bound-parameter argument of ``execute`` is not injectable.

The DBAPI / SQLAlchemy execute family takes the statement first and the bound
parameters second -- ``cursor.execute(sql, params)``,
``session.execute(text(q), parameters)``, ``executemany(sql, seq)``. The driver
binds the second argument, so taint arriving only through it is not SQL
injection.

Found on chainlit ``backend/chainlit/data/sql_alchemy.py:85``: a configured
``user_thread_limit`` reaching ``parameters={"limit": ...}`` of a *constant*
query string was reported as CWE-89.

The counterexample matters as much as the fix: dynamic construction of the
statement itself stays a finding, and a parameterized query is only safe with
respect to the parts that are actually parameterized.
"""
import os
import sys

import pytest


from security_auditor.analysis import CrossModuleTaintEngine


def cwes(src: str):
    engine = CrossModuleTaintEngine(assume_params_tainted=True)
    return {f.cwe for f in engine.analyze_source_code(src, file_path="t.py")}


# ------------------------------------------------------------------- precision

def test_taint_in_bound_parameters_of_constant_query_is_clean():
    src = (
        "from sqlalchemy import text\n"
        "Q = 'SELECT * FROM threads WHERE u = :u LIMIT :limit'\n"
        "def go(session, limit):\n"
        "    return session.execute(text(Q), {'u': 'me', 'limit': limit})\n"
    )
    assert "CWE-89" not in cwes(src)


def test_taint_in_dbapi_params_tuple_is_clean():
    src = (
        "def go(cursor, value):\n"
        "    cursor.execute('SELECT * FROM t WHERE c = %s', (value,))\n"
    )
    assert "CWE-89" not in cwes(src)


def test_taint_in_executemany_sequence_is_clean():
    src = (
        "def go(cursor, rows):\n"
        "    cursor.executemany('INSERT INTO t VALUES (%s)', rows)\n"
    )
    assert "CWE-89" not in cwes(src)


# ------------------------------------------- counterexamples (must still flag)

def test_dynamic_statement_with_bound_params_still_flags():
    # Only the placeholder is parameterized; the column name is interpolated.
    src = (
        "def go(session, col, value):\n"
        "    q = f'SELECT * FROM t WHERE {col} = %s'\n"
        "    return session.execute(q, (value,))\n"
    )
    assert "CWE-89" in cwes(src)


def test_dynamic_statement_inside_text_still_flags():
    src = (
        "from sqlalchemy import text\n"
        "def go(session, table):\n"
        "    return session.execute(text(f'SELECT * FROM {table}'), {})\n"
    )
    assert "CWE-89" in cwes(src)


def test_tainted_statement_keyword_still_flags():
    src = (
        "def go(cursor, table):\n"
        "    cursor.execute(sql='SELECT * FROM ' + table, params=())\n"
    )
    assert "CWE-89" in cwes(src)
