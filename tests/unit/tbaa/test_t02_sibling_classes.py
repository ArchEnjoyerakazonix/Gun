"""T02: sibling classes must not merge field taint across allocations.

Spec (per honest-audit amendment #2): two *independent direct allocations*
with NO path join, so both sides would keep ``origin_confidence=PROVEN``
once origins are wired (STEP 2).  A field written through a ``UserProfile``
allocation must never surface through a ``LoggingService`` allocation.

Empirical note (do not delete): this scenario is green *today* with
``NoPruneTBAA`` because the heap is field-sensitive and keyed by alloc
site (``(cls:UserProfile, name)``).  The test therefore locks a regression
invariant, not a to-be-implemented behaviour: the STEP 2-4 pruning work
(detectors, ``_types_provably_incompatible``, diff harness) must never
break it.  The vacuous-green guard is the paired T01-style assertion:
the same-class flow must still fire.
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

def main(request):
    x = UserProfile()
    x.name = request.GET['cmd']   # Source: taints heap[(cls:UserProfile, name)]
    y = LoggingService()
    sink_point(y.name)            # LoggingService field: must stay clean
"""


def test_t02_no_cross_class_field_taint():
    engine = CrossModuleTaintEngine(alias_pruner=NoPruneTBAA())
    findings = engine.analyze_source_code(SOURCE, "test_t02.py")
    assert findings == [], (
        "False positive: taint leaked from a UserProfile field into an "
        "unrelated LoggingService field. Heap must stay keyed by alloc site."
    )


def test_t02_guard_not_vacuous_same_class_still_fires():
    """The T02 source with the sink moved to the *tainted* class must fire."""
    engine = CrossModuleTaintEngine(alias_pruner=NoPruneTBAA())
    findings = engine.analyze_source_code(SOURCE.replace(
        "sink_point(y.name)", "sink_point(x.name)"), "test_t02_guard.py")
    assert any(f.cwe == "CWE-78" for f in findings), (
        "Guard failed: the same-class flow no longer fires, so "
        "test_t02_no_cross_class_field_taint proves nothing."
    )
