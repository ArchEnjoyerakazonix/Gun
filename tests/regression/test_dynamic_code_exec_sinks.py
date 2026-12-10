"""CWE-94 recall: eval/exec of a DYNAMICALLY BUILT code string.

``eval``/``exec`` whose argument is assembled by an f-string, concatenation,
``%`` or ``.format`` with a runtime component (``exec(f"result = {query}")``) is
arbitrary code execution regardless of whether a taint source has been pinned --
interpolating a value into code IS the RCE pattern. This catches library code
where the payload arrives as a plain public API parameter.

Precision boundary (must stay clean): a bare variable/param (``eval(src)``) is
NOT flagged source-agnostically -- it may be constant at its call sites, so it is
left to the taint path -- and ``eval("1+1")`` / ``model.eval()`` /
``ast.literal_eval`` / any ``.eval`` method must never fire.

Grounded in a real CVE: langchain jira utility, exec(f"result = {query}")
(GHSA-x32c-59v5-h7fg / CVE-2023-34540).
"""
import os
import sys

import pytest


from security_auditor.analysis import CrossModuleTaintEngine


def cwes(src: str):
    engine = CrossModuleTaintEngine()
    return {f.cwe for f in engine.analyze_source_code(src, file_path="t.py")}


# --------------------------------------------------------------- recall (flag)

def test_exec_fstring_flags():
    src = "def other(self, query):\n    exec(f'result = {query}', {})\n"
    assert "CWE-94" in cwes(src)


def test_eval_fstring_flags():
    assert "CWE-94" in cwes("def f(x):\n    return eval(f'{x} + 1')\n")


def test_exec_concat_flags():
    assert "CWE-94" in cwes("def f(x):\n    exec('a = ' + x)\n")


def test_eval_percent_format_flags():
    assert "CWE-94" in cwes("def f(x):\n    return eval('%s + 1' % x)\n")


def test_exec_str_format_flags():
    assert "CWE-94" in cwes("def f(x):\n    exec('a = {}'.format(x))\n")


# --------------------------------------------------------------- precision (clean)

def test_eval_constant_is_clean():
    assert "CWE-94" not in cwes("def evaluate():\n    return eval('1 + 1')\n")


def test_eval_bare_param_is_not_source_agnostic():
    # A bare param may be constant at every call site -> not flagged without a
    # taint source (matches the S021 polygon safe case).
    src = "def evaluate(src):\n    return eval(src)\nevaluate('1 + 1')\n"
    assert "CWE-94" not in cwes(src)


def test_exec_bare_attribute_is_clean():
    src = "class R:\n    def __init__(self, raw):\n        self.src = raw\n    def go(self):\n        exec(self.src)\nR('print(2)').go()\n"
    assert "CWE-94" not in cwes(src)


def test_exec_loop_over_constants_is_clean():
    assert "CWE-94" not in cwes("tasks = ['print(3)']\nfor t in tasks:\n    exec(t)\n")


def test_model_eval_method_is_clean():
    # A ``.eval()`` method (e.g. torch model mode switch) is not code exec.
    assert "CWE-94" not in cwes("def f(model, x):\n    model.eval()\n    return model(x)\n")


def test_literal_eval_fstring_is_clean():
    # ast.literal_eval is safe; even a dynamic string must not be CWE-94 here.
    src = "import ast\ndef f(x):\n    return ast.literal_eval(f'[{x}]')\n"
    assert "CWE-94" not in cwes(src)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
