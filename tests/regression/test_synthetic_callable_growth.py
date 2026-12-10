"""Memory: attribute chains must not be synthesized without bound.

Attribute access adds ``"<fqn>.<attr>"`` to a value's candidate call targets.
A function that walks an object graph recursively therefore manufactures names
one segment longer on every fixpoint round, and one segment longer times one
name per attribute:

    ast.BinOp.left.right.operand.left.right.value

text-generation-webui's ``user_data/tools/calculate.py`` walks ``node.left``,
``node.right`` and ``node.operand``, which tripled the set every round -- 88k,
265k, 797k, 2.4M, 7.2M names -- until the process was killed at 6.2 GB. Every
one of those names is garbage: a real fully-qualified symbol is
``package.module.Class.method``, four segments, and names that genuinely
resolve are added by canonicalize/lookup_class/resolve_method separately.

The repository scan of that project went from 6221 MB (killed) to 218 MB.
"""
import os
import sys

import pytest


from security_auditor.analysis import CrossModuleTaintEngine
from security_auditor.analysis.values import MAX_CALLABLES
from security_auditor.analysis.engine import MAX_SYNTHETIC_ATTR_DEPTH


RECURSIVE_WALK = (
    "import ast\n"
    "import operator\n"
    "OPERATORS = {ast.Add: operator.add, ast.Sub: operator.sub}\n"
    "def _eval(node):\n"
    "    if isinstance(node, ast.Constant):\n"
    "        return node.value\n"
    "    if isinstance(node, ast.BinOp):\n"
    "        return OPERATORS[type(node.op)](_eval(node.left), _eval(node.right))\n"
    "    if isinstance(node, ast.UnaryOp):\n"
    "        return OPERATORS[type(node.op)](_eval(node.operand))\n"
    "    raise ValueError('unsupported')\n"
)


def _engine_after(src: str):
    engine = CrossModuleTaintEngine(assume_params_tainted=True)
    engine.analyze_source_code(src, file_path="calculate.py")
    return engine


def _all_values(engine):
    values = list(engine.heap_out.values())
    values.extend(engine.persist_out.values())
    values.extend(engine.returns_out.values())
    for table in (engine.params_out, engine.globals_out, engine.closure_out):
        for entry in table.values():
            values.extend(entry.values())
    return values


def test_recursive_attribute_walk_does_not_explode():
    engine = _engine_after(RECURSIVE_WALK)
    widest = max((len(v.callables) for v in _all_values(engine)), default=0)
    assert widest <= MAX_CALLABLES


def test_no_synthesized_name_is_deeper_than_the_cap():
    engine = _engine_after(RECURSIVE_WALK)
    deepest = max((name.count(".")
                   for v in _all_values(engine) for name in v.callables), default=0)
    # Resolved names may be as deep as the project makes them; what must not
    # happen is a chain manufactured one segment at a time past the cap.
    assert deepest <= MAX_SYNTHETIC_ATTR_DEPTH + 1


# --------------------------------------------- the ceiling must not be silent

def test_reaching_the_ceiling_is_reported():
    # Dropping call targets is a loss of information, and this module's
    # contract is that a budget which truncates the analysis reaches the
    # caller rather than being reported as clean.
    engine = _engine_after(RECURSIVE_WALK)
    codes = {d.code for d in engine.diagnostics}
    assert "CALLABLE_TARGET_BUDGET_EXCEEDED" in codes


def test_ordinary_code_reports_no_budget_diagnostic():
    # Guards the diagnostic against being permanently on, which would make it
    # worthless: the warning has to distinguish truncated runs from whole ones.
    engine = _engine_after("import os\n"
                           "def f(cmd):\n"
                           "    os.system(cmd)\n")
    codes = {d.code for d in engine.diagnostics}
    assert "CALLABLE_TARGET_BUDGET_EXCEEDED" not in codes


# ------------------------------------------------------- recall (must survive)

def test_ordinary_attribute_chain_still_resolves_to_a_finding():
    # Four segments -- the shape of real code -- must still reach the sink.
    src = (
        "import subprocess\n"
        "class Inner:\n"
        "    def run(self, cmd):\n"
        "        subprocess.run(cmd, shell=True)\n"
        "class Middle:\n"
        "    def __init__(self):\n"
        "        self.inner = Inner()\n"
        "class Outer:\n"
        "    def __init__(self):\n"
        "        self.middle = Middle()\n"
        "def handler(request):\n"
        "    Outer().middle.inner.run(request.args['c'])\n"
    )
    engine = CrossModuleTaintEngine(assume_params_tainted=True)
    findings = engine.analyze_source_code(src, file_path="t.py")
    assert "CWE-78" in {f.cwe for f in findings}
