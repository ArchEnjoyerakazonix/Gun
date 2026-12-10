"""Precision: the bare ``exec``/``compile`` entries are builtin sinks only.

The CWE-94 ``code_execution`` rule lists ``exec`` and ``compile`` without a
module, and a bare policy entry tail-matches the last segment of a canonical
name.  That pulled in three unrelated APIs on the September 2026 bounty
snapshot:

* SQLModel ``Session.exec(select(Model))`` -- an ORM statement executor
  (autogen-studio ``db_manager.py:182,234,259``),
* Daytona ``sandbox.process.exec(command)`` -- a remote-sandbox command API
  (crewai-tools ``daytona_exec_tool.py:47``),
* ``celpy`` ``Environment.compile(expression)`` -- a CEL expression compiler
  (crewai ``flow/expressions.py:445``).

None of them executes Python in this process.  They are not thereby declared
safe: ``Session.exec`` is routed to the CWE-89 rule and gated on a raw SQL
string, and the other two still need models of their own.

Separately, ``compile`` returns a code object and runs nothing -- autogen's
``infer_lang`` (``_common.py:195``) uses it as a syntax probe and discards the
result.  It is now a propagator, so provenance survives into the code object
and ``exec(compile(src, ...))`` is still reported, at the ``exec``.
"""
import os
import sys

import pytest


from security_auditor.analysis import CrossModuleTaintEngine


def cwes(src: str, params_tainted: bool = True):
    engine = CrossModuleTaintEngine(assume_params_tainted=params_tainted)
    return {f.cwe for f in engine.analyze_source_code(src, file_path="t.py")}


# ------------------------------------------------------- precision (look-alikes)

def test_sqlmodel_session_exec_of_orm_expression_is_not_code_execution():
    src = (
        "from sqlmodel import Session, select\n"
        "def get(engine, model_class, name):\n"
        "    with Session(engine) as session:\n"
        "        return session.exec(select(model_class).where(model_class.n == name)).all()\n"
    )
    got = cwes(src)
    assert "CWE-94" not in got
    # An ORM expression is parameterized: not injection either.
    assert "CWE-89" not in got


def test_sqlmodel_session_exec_of_constant_text_is_clean():
    src = (
        "from sqlmodel import Session\n"
        "from sqlalchemy import text\n"
        "def go(engine):\n"
        "    with Session(engine) as session:\n"
        "        session.exec(text('PRAGMA foreign_keys=ON'))\n"
    )
    assert cwes(src) == set()


def test_sandbox_process_exec_is_not_builtin_exec():
    src = "def run(sandbox, command):\n    return sandbox.process.exec(command)\n"
    assert "CWE-94" not in cwes(src)


def test_cel_environment_compile_is_not_builtin_compile():
    src = "def compile_cel(environment, expression):\n    return environment.compile(expression)\n"
    assert "CWE-94" not in cwes(src)


def test_standalone_compile_is_not_execution():
    # autogen ``infer_lang``: a syntax probe whose code object is discarded.
    src = (
        "def infer_lang(code):\n"
        "    try:\n"
        "        compile(code, 'test', 'exec')\n"
        "        return 'python'\n"
        "    except SyntaxError:\n"
        "        return 'unknown'\n"
    )
    assert "CWE-94" not in cwes(src)


def test_repo_defined_exec_shadow_does_not_inherit_builtin_semantics():
    src = (
        "import sys\n"
        "def exec(statement):\n"
        "    return len(statement)\n"
        "def main():\n"
        "    return exec(sys.argv[1])\n"
    )
    assert "CWE-94" not in cwes(src)


# ------------------------------------------------------------- recall (must fire)

def test_builtin_exec_still_flags():
    assert "CWE-94" in cwes("import sys\ndef main():\n    exec(sys.argv[1])\n")


def test_imported_alias_of_builtin_exec_still_flags():
    src = (
        "import sys\n"
        "from builtins import exec as run_it\n"
        "def main():\n"
        "    run_it(sys.argv[1])\n"
    )
    assert "CWE-94" in cwes(src)


def test_compile_then_exec_still_flags():
    src = (
        "import sys\n"
        "def main():\n"
        "    obj = compile(sys.argv[1], 'dyn', 'exec')\n"
        "    exec(obj)\n"
    )
    assert "CWE-94" in cwes(src)


def test_compile_inline_in_exec_still_flags():
    src = (
        "def run(module, filename):\n"
        "    ns = {}\n"
        "    exec(compile(module, filename, 'exec'), ns)\n"
        "    return ns\n"
    )
    assert "CWE-94" in cwes(src)


def test_wrapper_function_is_analyzed_by_body_not_by_name():
    src = (
        "import sys\n"
        "def run_code(s):\n"
        "    exec(s)\n"
        "def main():\n"
        "    run_code(sys.argv[1])\n"
    )
    assert "CWE-94" in cwes(src)


def test_explicit_third_party_eval_model_is_not_suppressed():
    # ``pandas.eval`` is an explicitly modelled real evaluator: the look-alike
    # filter must not swallow it along with ``model.eval()``.
    src = "import pandas\ndef f(expr):\n    return pandas.eval(expr)\n"
    assert "CWE-94" in cwes(src)


def test_session_exec_of_raw_sql_string_is_injection():
    # The positive case needs untrusted input reaching SQL *syntax* -- a
    # non-constant argument alone is not injection.
    src = (
        "from sqlmodel import Session\n"
        "from sqlalchemy import text\n"
        "def get(engine, name):\n"
        "    with Session(engine) as session:\n"
        "        return session.exec(text(f\"SELECT * FROM t WHERE n = '{name}'\")).all()\n"
    )
    got = cwes(src)
    assert "CWE-89" in got
    assert "CWE-94" not in got
