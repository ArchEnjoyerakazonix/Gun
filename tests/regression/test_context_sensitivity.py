"""Interprocedural context-sensitivity guarantees.

These lock in the precision that makes bounded 1-CFA on params_out/returns_out
unnecessary: the engine is ALREADY call-site sensitive for the return channel
(a returned param-derived fact is re-checked against the *actual* argument taint
at each call site, via ``param_mark_to_idx``) and object-sensitive for the heap
channel (per-allocation fields do not leak between instances). A helper called
with tainted data at one site and constant/sanitized data at another must NOT
flag the clean site -- classic fan-out false positives.

If any of these regress, the return re-mapping or the object-sensitive heap has
broken, which is exactly the imprecision a bounty tool cannot ship.
"""
import os
import sys

import pytest


from security_auditor.analysis import CrossModuleTaintEngine


def sink_lines(src: str, cwe: str = "CWE-78"):
    engine = CrossModuleTaintEngine()
    return sorted(
        f.sink_node.line_no
        for f in engine.analyze_source_code(src, file_path="t.py")
        if f.cwe == cwe
    )


# ---------------------------------------------- return channel: fan-out sites

def test_identity_helper_fanout_flags_only_tainted_site():
    src = (
        "import os\n"
        "def wrap(a):\n"
        "    return a\n"
        "def h():\n"
        "    x = wrap(request.args['q'])\n"
        "    y = wrap('safe.txt')\n"
        "    os.system(y)\n"          # line 7: constant arg -> CLEAN
        "    os.system(x)\n"          # line 8: tainted arg  -> real
    )
    assert sink_lines(src) == [8]


def test_two_hop_helper_fanout_flags_only_tainted_site():
    src = (
        "import os\n"
        "def outer(a):\n"
        "    return inner(a)\n"
        "def inner(b):\n"
        "    return b + '!'\n"
        "def h():\n"
        "    t = outer(request.args['q'])\n"
        "    c = outer('const')\n"
        "    os.system(c)\n"          # line 9: CLEAN
        "    os.system(t)\n"          # line 10: real
    )
    assert sink_lines(src) == [10]


def test_fresh_mark_two_hop_fanout_flags_only_tainted_site():
    # The inner hop transforms the value (attribute call), which can mint a
    # fresh taint mark; the re-mapping must still bind it back to the param.
    src = (
        "import os\n"
        "def tail(s):\n"
        "    return s.decode('utf-8')\n"
        "def wrap(a):\n"
        "    return tail(a)\n"
        "def h():\n"
        "    x = wrap(request.args['q'])\n"
        "    y = wrap('const')\n"
        "    os.system(y)\n"          # line 9: CLEAN
        "    os.system(x)\n"          # line 10: real
    )
    assert sink_lines(src) == [10]


def test_returning_helper_discriminates_sanitized_site():
    src = (
        "import os, shlex\n"
        "def wrap(a):\n"
        "    return a\n"
        "def h():\n"
        "    x = wrap(request.args['q'])\n"
        "    y = wrap(shlex.quote(request.args['z']))\n"
        "    os.system(y)\n"          # line 7: sanitized -> CLEAN
        "    os.system(x)\n"          # line 8: raw -> real
    )
    assert sink_lines(src) == [8]


# ------------------------------------------ callee-internal sink: soundness

def test_callee_internal_sink_all_sanitized_is_clean():
    src = (
        "import os, shlex\n"
        "def run(cmd):\n"
        "    os.system(cmd)\n"
        "def a():\n"
        "    run(shlex.quote(request.args['q']))\n"
        "def b():\n"
        "    run(shlex.quote(request.args['x']))\n"
    )
    assert sink_lines(src) == []


def test_callee_internal_sink_fires_once_when_any_caller_raw():
    src = (
        "import os, shlex\n"
        "def run(cmd):\n"
        "    os.system(cmd)\n"        # line 3: reported once for the raw caller
        "def a():\n"
        "    run(shlex.quote(request.args['q']))\n"
        "def b():\n"
        "    run(request.args['x'])\n"
    )
    assert sink_lines(src) == [3]


# --------------------------------------------- heap channel: object-sensitive

def test_param_object_mutation_does_not_leak_between_instances():
    src = (
        "import os\n"
        "def load(target, v):\n"
        "    target.field = v\n"
        "def h():\n"
        "    a = {}\n"
        "    b = {}\n"
        "    load(a, request.args['q'])\n"
        "    load(b, 'safe')\n"
        "    os.system(b['field'])\n"   # line 9: distinct object -> CLEAN
        "    os.system(a['field'])\n"   # line 10: real
    )
    assert sink_lines(src) == [10]


def test_instance_field_taint_is_per_instance():
    src = (
        "import os\n"
        "class Box:\n"
        "    def put(self, v):\n"
        "        self.data = v\n"
        "    def emit(self):\n"
        "        os.system(self.data)\n"   # line 6: fires for tainted instance only
        "def h():\n"
        "    a = Box(); a.put(request.args['q']); a.emit()\n"
        "    b = Box(); b.put('safe'); b.emit()\n"
    )
    assert sink_lines(src) == [6]


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
