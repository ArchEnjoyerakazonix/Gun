"""Alias-gate wiring: every STEP 2 detector must actually reach the pruner.

``RecordingPruner`` is a spy ``AliasPruner``: it never prunes (like
``NoPruneTBAA``) but records every ``AliasContext`` the engine builds in
``_pruned_join``.  Each test drives a scenario and asserts the gate state
on the *object-carrying* contexts (both sides hold ``cls:`` allocations) —
those are the only contexts a real pruner would ever act on.
"""
from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.alias import AliasPruner, OriginConfidence

BASE = """
class UserProfile: pass
class LoggingService: pass

def sink_point(n):
    import os
    os.system(n)

def main(request, flag):
    x = UserProfile()
    x.name = request.GET['cmd']
    y = LoggingService()
    z = x
    if flag:
        z = y
    z.name = "w"
    sink_point(z.name)
"""


class RecordingPruner(AliasPruner):
    def __init__(self) -> None:
        self.contexts = []

    def can_prune_alias(self, left, right, context) -> bool:
        self.contexts.append(context)
        return False


def _run(source: str, filename: str):
    pruner = RecordingPruner()
    engine = CrossModuleTaintEngine(alias_pruner=pruner)
    findings = engine.analyze_source_code(source, filename)
    obj_contexts = [c for c in pruner.contexts
                    if c.left_alloc_sites and c.right_alloc_sites]
    assert obj_contexts, "pruner never saw an object-carrying join context"
    return engine, obj_contexts, findings


def test_gates_open_on_clean_code():
    engine, contexts, findings = _run(BASE, "test_gates_clean.py")
    assert all(c.analysis_epoch for c in contexts), "epoch lock stayed closed"
    assert all(c.closed_world for c in contexts), "closed_world lock stayed closed"
    assert all(c.left_origin_confidence is OriginConfidence.PROVEN
               and c.right_origin_confidence is OriginConfidence.PROVEN
               for c in contexts), "direct allocations must be PROVEN"
    assert all(not c.left_monkey_patched and not c.right_monkey_patched
               for c in contexts)
    assert all(not c.left_dynamic_access and not c.right_dynamic_access
               for c in contexts)
    assert all(not c.left_escaped and not c.right_escaped for c in contexts)


def test_dynamic_access_locks_gate():
    engine, contexts, _ = _run(
        BASE.replace('    z.name = "w"', '    z.name = "w"\n    getattr(x, "name")'),
        "test_gates_dynamic.py")
    assert engine._dynamic_modules, "scanner missed getattr()"
    assert all(c.left_dynamic_access and c.right_dynamic_access for c in contexts)


def test_monkey_patch_locks_gate():
    engine, contexts, _ = _run(
        BASE + "\n\nUserProfile.extra = 1\n", "test_gates_monkey.py")
    assert engine._patched_classes, "scanner missed class attribute assignment"
    assert any(c.left_monkey_patched or c.right_monkey_patched for c in contexts)


def test_escape_locks_gate():
    engine, contexts, _ = _run(
        BASE.replace("    sink_point(z.name)",
                     "    sink_point(z.name)\n    unknown_external(x)"),
        "test_gates_escape.py")
    assert engine._escaped_classes, "unmodeled callee did not mark escaping objs"
    assert any(c.left_escaped or c.right_escaped for c in contexts)
