"""T03: parameter-join point fan-out — the real pruning acceptance case.

Empirically verified (see commit history): ``_heap_write`` fans a field
write out to *every* object in the points-to set (engine.py ``_heap_write``),
and function parameters accumulate across call sites (0-CFA).  So in

    set_data(up, tainted)     # obj.objs = {cls:UserProfile}
    set_data(ls, "clean")     # obj.objs += {cls:LoggingService}

the body of ``set_data`` writes taint into *both* heap objects, and
``sink(read_data(ls))`` fires although only "clean" was written through
``ls`` — a genuine false positive.  Unlike T02 (green by construction,
heap keyed per alloc site), T03 is RED until STEP 4 pruning lands.

The symmetric guard below is the soundness tripwire: when ``ls`` *does*
carry taint, the finding must survive.  A pruner that kills it is
unsound (it wipes a tainted side at the join) and must fail STEP 3's
diff harness.
"""
import pytest
from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.alias import NoPruneTBAA

SOURCE = """
class UserProfile: pass
class LoggingService: pass

def sink_point(n):
    import os
    os.system(n)

def set_data(obj, val):
    obj.data = val

def read_data(obj):
    return obj.data

def main(request):
    up = UserProfile()
    ls = LoggingService()
    set_data(up, request.GET['cmd'])
    set_data(ls, "clean")
    sink_point(read_data(ls))
"""


@pytest.mark.xfail(reason="STEP 4: type-aware pruning at param joins not "
                          "enabled; NoPruneTBAA keeps the fan-out FP",
                   strict=True)
def test_t03_param_join_fanout_fp_is_pruned():
    engine = CrossModuleTaintEngine(alias_pruner=NoPruneTBAA())
    findings = engine.analyze_source_code(SOURCE, "test_t03.py")
    assert findings == [], (
        "FP: taint written through UserProfile reached a LoggingService-only "
        "read at the parameter join point."
    )


def test_t03_guard_symmetric_tainted_flow_survives():
    """set_data(ls, tainted) must still fire — tripwire against an unsound
    pruner that drops the tainted side of a param join."""
    engine = CrossModuleTaintEngine(alias_pruner=NoPruneTBAA())
    findings = engine.analyze_source_code(SOURCE.replace(
        'set_data(ls, "clean")', "set_data(ls, request.GET['cmd'])"),
        "test_t03_guard.py")
    assert any(f.cwe == "CWE-78" for f in findings), (
        "Guard failed: the symmetric tainted flow through ls was lost — "
        "this is a false negative, not a pruned false positive."
    )
