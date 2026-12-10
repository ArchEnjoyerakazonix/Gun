"""T04: annotation-boundary filtering — the sound STEP 4 enablement.

Policy: a parameter's declared class annotation is a contract.  A call site
passing an object provably disjoint from that contract (via the STEP 3
TypeHierarchy) contributes nothing to the callee's summary params — this is
what kills the T03-class fan-out FP wherever annotations exist.  Two
soundness tripwires pin the implementation:

- guard: a contract-HONORING tainted call must still produce its finding;
- recall: a contract-VIOLATING call site must not become invisible — its
  result inherits its own argument taint (unknown-call fallback), so a
  violating call cannot smuggle a flow past the filter.
"""
from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.alias import NoPruneTBAA

# Same shape as T03, plus the annotation that makes the contract explicit.
SOURCE = """
class UserProfile: pass
class LoggingService: pass

def sink_point(n):
    import os
    os.system(n)

def set_data(obj: LoggingService, val):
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


def test_t04_annotated_contract_filters_violating_call():
    engine = CrossModuleTaintEngine(alias_pruner=NoPruneTBAA())
    findings = engine.analyze_source_code(SOURCE, "test_t04.py")
    assert findings == [], (
        "FP survived: the UserProfile call violated set_data's "
        "LoggingService annotation yet still poisoned the LS heap."
    )


def test_t04_guard_honoring_tainted_call_still_fires():
    engine = CrossModuleTaintEngine(alias_pruner=NoPruneTBAA())
    findings = engine.analyze_source_code(SOURCE.replace(
        'set_data(ls, "clean")', "set_data(ls, request.GET['cmd'])"),
        "test_t04_guard.py")
    assert any(f.cwe == "CWE-78" for f in findings), (
        "Guard failed: the contract-honoring tainted flow was lost."
    )


def test_t04_recall_violating_call_result_still_tainted():
    """A violating call site must fall back to inheriting its own argument
    taint — the annotation filter must never hide a flow end-to-end."""
    source = """
class UserProfile: pass
class LoggingService: pass

def sink_point(n):
    import os
    os.system(n)

def wrap(x: LoggingService, v):
    return v

def main(request):
    up = UserProfile()
    sink_point(wrap(up, request.GET['cmd']))
"""
    engine = CrossModuleTaintEngine(alias_pruner=NoPruneTBAA())
    findings = engine.analyze_source_code(source, "test_t04_recall.py")
    assert any(f.cwe == "CWE-78" for f in findings), (
        "Recall tripwire failed: the violating call's tainted argument "
        "vanished — the filter created a false negative."
    )


def test_t04_no_overreach_subclass_of_annotation_flows():
    """An argument compatible with the annotation (subclass of the declared
    base) must never be filtered — the contract is honored, taint flows."""
    source = """
class Base: pass
class Impl(Base): pass

def sink_point(n):
    import os
    os.system(n)

def handle(obj: Base, val):
    obj.data = val

def read_data(obj):
    return obj.data

def main(request):
    impl = Impl()
    handle(impl, request.GET['cmd'])
    sink_point(read_data(impl))
"""
    engine = CrossModuleTaintEngine(alias_pruner=NoPruneTBAA())
    findings = engine.analyze_source_code(source, "test_t04_overreach.py")
    assert any(f.cwe == "CWE-78" for f in findings), (
        "Over-pruning: a contract-honoring subclass flow was filtered out."
    )
