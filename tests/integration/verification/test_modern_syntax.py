"""Modern Python (3.10-3.13) syntax coverage for the cross-module engine.

Every case here is a *robustness plus soundness* contract: the engine must
neither crash nor silently drop taint when it meets structural pattern
matching, positional-only parameters, exception groups, variadic generics,
PEP 695 generics, first-class lambdas or generated (dataclass / NamedTuple)
constructors.

The negative cases matter just as much: a wildcard-only ``match``, a
non-propagating positional-only function and a lambda that ignores its
argument must all stay silent, proving the new handling adds recall without
adding noise.

Run:  python -m unittest security_auditor.verification.test_modern_syntax -v
"""

from __future__ import annotations

import sys
import unittest

from security_auditor.analysis import CrossModuleTaintEngine

PY312 = sys.version_info >= (3, 12)


def cwes(code: str):
    """Analyze a snippet and return its sorted distinct CWE identifiers."""
    return sorted({f.cwe for f in
                   CrossModuleTaintEngine().analyze_source_code(code)})


class TestStructuralPatternMatching(unittest.TestCase):
    """PEP 634 ``match``/``case`` must destructure without losing taint."""

    def test_capture_pattern(self):
        code = ('import os\n'
                'def h(cmd):\n'
                '    match cmd:\n'
                '        case str() as s:\n'
                '            os.system(s)\n'
                'h(request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_class_pattern_positional_uses_annotated_field_order(self):
        code = ('import os\n'
                'class Cmd:\n'
                '    argv: str\n'
                'def h(obj):\n'
                '    match obj:\n'
                '        case Cmd(argv):\n'
                '            os.system(argv)\n'
                'h(Cmd(request.args["c"]))\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_class_pattern_keyword(self):
        code = ('import os\n'
                'class Cmd:\n'
                '    argv: str\n'
                'def h(obj):\n'
                '    match obj:\n'
                '        case Cmd(argv=a):\n'
                '            os.system(a)\n'
                'h(Cmd(argv=request.args["c"]))\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_class_pattern_honours_explicit_match_args(self):
        code = ('import os\n'
                'class Cmd:\n'
                '    __match_args__ = ("argv",)\n'
                '    argv: str\n'
                'def h(obj):\n'
                '    match obj:\n'
                '        case Cmd(a):\n'
                '            os.system(a)\n'
                'h(Cmd(request.args["c"]))\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_mapping_pattern(self):
        code = ('import os\n'
                'def h(d):\n'
                '    match d:\n'
                '        case {"cmd": c}:\n'
                '            os.system(c)\n'
                'h({"cmd": request.args["c"]})\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_sequence_pattern_with_star(self):
        code = ('import os\n'
                'def h(items):\n'
                '    match items:\n'
                '        case [first, *rest]:\n'
                '            os.system(first)\n'
                'h([request.args["c"]])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_or_pattern_with_guard(self):
        code = ('import os\n'
                'def h(x):\n'
                '    match x:\n'
                '        case str() | bytes() if len(x) > 0:\n'
                '            os.system(x)\n'
                'h(request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_wildcard_only_match_is_silent(self):
        code = ('import os\n'
                'def h(x):\n'
                '    match x:\n'
                '        case _:\n'
                '            os.system("static")\n'
                'h(request.args["c"])\n')
        self.assertEqual(cwes(code), [])


class TestParameterForms(unittest.TestCase):
    """Positional-only and keyword-only binding (PEP 570)."""

    def test_positional_only(self):
        code = ('import os\n'
                'def run(cmd, /, flag=1):\n'
                '    os.system(cmd)\n'
                'run(request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_positional_only_and_keyword_only_mix(self):
        code = ('import os\n'
                'def run(a, /, b, *, c):\n'
                '    os.system(c)\n'
                'run(1, 2, c=request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_positional_only_without_flow_is_silent(self):
        code = ('import os\n'
                'def run(cmd, /, flag=1):\n'
                '    os.system("static")\n'
                'run(request.args["c"])\n')
        self.assertEqual(cwes(code), [])

    def test_starred_and_double_starred_calls(self):
        starred = ('import os\n'
                   'args = [request.args["c"]]\n'
                   'def run(cmd):\n'
                   '    os.system(cmd)\n'
                   'run(*args)\n')
        kwargs = ('import os\n'
                  'kw = {"cmd": request.args["c"]}\n'
                  'def run(cmd):\n'
                  '    os.system(cmd)\n'
                  'run(**kw)\n')
        self.assertEqual(cwes(starred), ["CWE-78"])
        self.assertEqual(cwes(kwargs), ["CWE-78"])


@unittest.skipUnless(sys.version_info >= (3, 11), "except* syntax requires Python 3.11+")
class TestExceptionGroups(unittest.TestCase):
    """PEP 654 ``except*`` handlers must be traversed like normal handlers."""

    def test_except_star(self):
        code = ('import os\n'
                'def h(x):\n'
                '    try:\n'
                '        raise ExceptionGroup("g", [ValueError(x)])\n'
                '    except* ValueError as eg:\n'
                '        os.system(x)\n'
                'h(request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_nested_except_star(self):
        code = ('import os\n'
                'def h(x):\n'
                '    try:\n'
                '        pass\n'
                '    except* (ValueError, TypeError) as eg:\n'
                '        try:\n'
                '            os.system(x)\n'
                '        except* OSError:\n'
                '            pass\n'
                'h(request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])


class TestModernTyping(unittest.TestCase):
    """Variadic generics and PEP 695 syntax must not defeat resolution."""

    def test_variadic_generic_unpack(self):
        code = ('import os\n'
                'from typing import TypeVarTuple, Unpack\n'
                'Ts = TypeVarTuple("Ts")\n'
                'def run(*args: Unpack[Ts]):\n'
                '    os.system(args[0])\n'
                'run(request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_union_pipe_annotation(self):
        code = ('import os\n'
                'def run(cmd: str | bytes | None):\n'
                '    os.system(cmd)\n'
                'run(request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    @unittest.skipUnless(PY312, "PEP 695 syntax requires Python 3.12+")
    def test_pep695_generic_function(self):
        code = ('import os\n'
                'def run[T](cmd: T) -> None:\n'
                '    os.system(cmd)\n'
                'run(request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    @unittest.skipUnless(PY312, "PEP 695 syntax requires Python 3.12+")
    def test_pep695_type_alias_statement(self):
        code = ('import os\n'
                'type Cmd = str\n'
                'def run(cmd: Cmd):\n'
                '    os.system(cmd)\n'
                'run(request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    @unittest.skipUnless(PY312, "PEP 695 syntax requires Python 3.12+")
    def test_pep695_generic_class(self):
        code = ('import os\n'
                'class Box[T]:\n'
                '    value: T\n'
                'def run(b):\n'
                '    os.system(b.value)\n'
                'run(Box(request.args["c"]))\n')
        self.assertEqual(cwes(code), ["CWE-78"])


class TestFirstClassLambdas(unittest.TestCase):
    """Lambdas are call targets, not opaque values."""

    def test_lambda_as_sink_wrapper(self):
        code = ('import os\n'
                'run = lambda c: os.system(c)\n'
                'run(request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_lambda_passthrough_return_value(self):
        code = ('import os\n'
                'ident = lambda x: x\n'
                'os.system(ident(request.args["c"]))\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_lambda_with_default_argument(self):
        code = ('import os\n'
                'f = lambda a, b=1: os.system(a)\n'
                'f(request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_lambda_kwargs_collection(self):
        code = ('import os\n'
                'f = lambda **kw: os.system(kw["cmd"])\n'
                'f(cmd=request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_lambda_that_ignores_input_is_silent(self):
        code = ('import os\n'
                'run = lambda c: os.system("static")\n'
                'run(request.args["c"])\n')
        self.assertEqual(cwes(code), [])

    def test_self_recursive_lambda_terminates(self):
        """The ``_lambda_stack`` guard must stop unbounded re-entry."""
        code = ('import os\n'
                'f = lambda n: f(n)\n'
                'f(request.args["c"])\n')
        self.assertEqual(cwes(code), [])


class TestGeneratedConstructors(unittest.TestCase):
    """Classes with no explicit ``__init__`` still bind their fields."""

    def test_dataclass_with_slots(self):
        code = ('import os\n'
                'from dataclasses import dataclass\n'
                '@dataclass(slots=True)\n'
                'class Job:\n'
                '    cmd: str\n'
                '    retries: int = 0\n'
                'j = Job(request.args["c"])\n'
                'os.system(j.cmd)\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_dataclass_inheritance_field_order(self):
        code = ('import os\n'
                'from dataclasses import dataclass\n'
                '@dataclass\n'
                'class Base:\n'
                '    a: str\n'
                '@dataclass\n'
                'class Child(Base):\n'
                '    b: str\n'
                'c = Child(request.args["c"], "x")\n'
                'os.system(c.a)\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_named_tuple_class_form(self):
        code = ('import os\n'
                'from typing import NamedTuple\n'
                'class P(NamedTuple):\n'
                '    cmd: str\n'
                'p = P(request.args["c"])\n'
                'os.system(p.cmd)\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_classvar_is_not_a_constructor_field(self):
        """``ClassVar`` must not consume positional slot 0."""
        code = ('import os\n'
                'from dataclasses import dataclass\n'
                'from typing import ClassVar\n'
                '@dataclass\n'
                'class Job:\n'
                '    registry: ClassVar[dict] = {}\n'
                '    cmd: str\n'
                'j = Job(request.args["c"])\n'
                'os.system(j.cmd)\n')
        self.assertEqual(cwes(code), ["CWE-78"])


class TestAsyncAndComprehensions(unittest.TestCase):

    def test_async_comprehension(self):
        code = ('import os\n'
                'async def gen():\n'
                '    yield request.args["c"]\n'
                'async def h():\n'
                '    vals = [v async for v in gen()]\n'
                '    os.system(vals[0])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_walrus_in_async_function(self):
        code = ('import os\n'
                'async def h():\n'
                '    if (c := request.args["c"]):\n'
                '        os.system(c)\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_nested_comprehension(self):
        code = ('import os\n'
                'rows = [[request.args["c"]]]\n'
                'os.system([c for r in rows for c in r][0])\n')
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_decorator_with_call_expression(self):
        code = ('import os\n'
                'import functools\n'
                '@functools.lru_cache(maxsize=None)\n'
                'def run(cmd):\n'
                '    os.system(cmd)\n'
                'run(request.args["c"])\n')
        self.assertEqual(cwes(code), ["CWE-78"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
