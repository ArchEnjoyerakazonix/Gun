from security_auditor.analysis.alias import AliasPruner, AliasContext
from security_auditor.analysis.values import Value, BOTTOM, TaintFact, TaintMark
from security_auditor.analysis.engine import CrossModuleTaintEngine

class PrefixTestPruner(AliasPruner):
    def can_prune_alias(self, left: str, right: str, context: AliasContext) -> bool:
        if ":" in left and ":" in right:
            return left.split(":", 1)[0] != right.split(":", 1)[0]
        return False

def test_dead_facts_reinfect_new_objects_full_prune():
    """Tests that a fully pruned path (all objs eliminated) drops its facts too."""
    engine = CrossModuleTaintEngine(alias_pruner=PrefixTestPruner())
    
    # Mutual destruction merge
    val_a = Value(objs=frozenset(["cls:A"]), facts=frozenset([TaintFact(mark=TaintMark(kind="A", file="", line=0, snippet=""))]))
    val_b = Value(objs=frozenset(["other:B"]), facts=frozenset([TaintFact(mark=TaintMark(kind="B", file="", line=0, snippet=""))]))
    
    env_a = {"x": val_a}
    env_b = {"x": val_b}
    
    merged_1 = engine._merge_env(env_a, env_b)
    res_1 = merged_1["x"]
    
    # Verify mutual destruction AND fact dropping!
    assert len(res_1.objs) == 0
    assert len(res_1.facts) == 0, "Facts from fully impossible paths should be dropped"
    
    # 2. Second merge (simulating next fixpoint iteration or a later join)
    val_c = Value(objs=frozenset(["cls:C"]), facts=frozenset([TaintFact(mark=TaintMark(kind="C", file="", line=0, snippet=""))]))
    
    merged_2 = engine._merge_env(merged_1, {"x": val_c})
    res_2 = merged_2["x"]
    
    assert "cls:C" in res_2.objs
    assert len(res_2.objs) == 1
    
    # The facts from A and B should NOT reinfect C
    kinds = set(f.mark.kind for f in res_2.facts)
    assert kinds == {"C"}, f"Dead facts resurrected! Got facts: {kinds}"

def test_partial_prune_leaks_facts_known_limitation():
    """
    Tests the KNOWN LIMITATION where partial pruning cannot drop specific facts.
    Because `Value` stores a single set of facts for all objects, if {A, X} drops X,
    we do not know which facts belonged to X. Thus, facts from X will survive and
    potentially 'leak' onto A or future joins.
    """
    engine = CrossModuleTaintEngine(alias_pruner=PrefixTestPruner())
    
    # val_a has A and X. It carries facts A and X.
    # We pretend fact A came from object A, and fact X came from object X.
    fact_a = TaintFact(mark=TaintMark(kind="A", file="", line=0, snippet=""))
    fact_x = TaintFact(mark=TaintMark(kind="X", file="", line=0, snippet=""))
    val_a = Value(objs=frozenset(["cls:A", "other:X"]), facts=frozenset([fact_a, fact_x]))
    
    # val_b only has cls:B (carries fact B).
    fact_b = TaintFact(mark=TaintMark(kind="B", file="", line=0, snippet=""))
    val_b = Value(objs=frozenset(["cls:B"]), facts=frozenset([fact_b]))
    
    # Merge env_a and env_b
    merged_1 = engine._merge_env({"v": val_a}, {"v": val_b})
    res_1 = merged_1["v"]
    
    # 'other:X' should be pruned because it clashes with ALL elements in right (cls:B).
    # 'cls:A' and 'cls:B' survive.
    assert "other:X" not in res_1.objs
    assert "cls:A" in res_1.objs
    assert "cls:B" in res_1.objs
    
    # KNOWN LIMITATION: Because `val_a` was only partially pruned (cls:A survived),
    # its ENTIRE fact set survived, including fact_x which semantically belonged to other:X!
    kinds = set(f.mark.kind for f in res_1.facts)
    
    # Assert that fact "X" leaked, even though object "X" was pruned!
    assert "X" in kinds, "Expected known limitation: partial pruning leaked facts from dropped object"
    assert kinds == {"A", "X", "B"}
