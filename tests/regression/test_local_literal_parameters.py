import pytest

from security_auditor.analysis import CrossModuleTaintEngine


@pytest.mark.parametrize("usage,expected", [
    ("read('book')", []),
    ("read(filename='book')", []),
    ("read('book')\n    read('notes')", []),
    ("read('book')\n    return read", ["conditional"]),
    ("read('book')\n    read(*args)", ["conditional"]),
    ("read('book')\n    read(input())", ["strict"]),
])
def test_local_bindings(usage, expected):
    code = ("def outer(*args):\n"
            "    def read(filename): return open(filename)\n"
            f"    {usage}\n")
    engine = CrossModuleTaintEngine(assume_params_tainted=True)
    assert [f.tier for f in engine.analyze_source_code(code)] == expected


def test_public_function_can_have_external_callers():
    code = "def read(filename): return open(filename)\nread('book')"
    engine = CrossModuleTaintEngine(assume_params_tainted=True)
    assert [f.tier for f in engine.analyze_source_code(code)] == ["conditional"]
