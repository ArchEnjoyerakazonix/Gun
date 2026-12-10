from unittest.mock import MagicMock
from security_auditor.analysis.alias import AliasPruner, AliasContext
from security_auditor.analysis.values import Value, BOTTOM, TaintFact, TaintMark
from security_auditor.analysis.engine import CrossModuleTaintEngine

class PrefixTestPruner(AliasPruner):
    def can_prune_alias(self, left: str, right: str, context: AliasContext) -> bool:
        if ":" in left and ":" in right:
            return left.split(":", 1)[0] != right.split(":", 1)[0]
        return False

def test_primitives_skip_tbaa_and_preserve_facts():
    """
    Explicitly tests the early-return path:
    `if not left_val.objs or not right_val.objs: return left_val.join(right_val)`
    
    This simulates joining a primitive (which has taints but no objects, e.g., an int)
    with a reference type (which has objects).
    Because primitives don't participate in alias analysis, their facts should survive
    and join cleanly with the reference type's facts, without any TBAA filtering.
    """
    pruner = PrefixTestPruner()
    # Spy on can_prune_alias to explicitly guarantee the mechanism, not just the result
    pruner.can_prune_alias = MagicMock(side_effect=pruner.can_prune_alias)
    
    engine = CrossModuleTaintEngine(alias_pruner=pruner)
    
    # Primitive value (e.g. tainted integer), no alloc keys
    fact_p = TaintFact(mark=TaintMark(kind="PrimitiveTaint", file="", line=0, snippet=""))
    primitive_val = Value(objs=frozenset(), facts=frozenset([fact_p]))
    
    # Reference value
    fact_c = TaintFact(mark=TaintMark(kind="ClassTaint", file="", line=0, snippet=""))
    ref_val = Value(objs=frozenset(["cls:C"]), facts=frozenset([fact_c]))
    
    # Direct call to _pruned_join
    res = engine._pruned_join("x", primitive_val, ref_val)
    
    # ASSERT MECHANISM: can_prune_alias must NEVER be called if one side is a primitive
    pruner.can_prune_alias.assert_not_called()
    
    # The early return should have triggered, yielding a standard .join()
    assert res.objs == frozenset(["cls:C"])
    
    kinds = set(f.mark.kind for f in res.facts)
    assert kinds == {"PrimitiveTaint", "ClassTaint"}
