from security_auditor.analysis.alias import AliasPruner, AliasContext
from security_auditor.analysis.values import Value, BOTTOM, TaintFact, TaintMark
from security_auditor.analysis.engine import CrossModuleTaintEngine

class PrefixTestPruner(AliasPruner):
    def can_prune_alias(self, left: str, right: str, context: AliasContext) -> bool:
        if ":" in left and ":" in right:
            return left.split(":", 1)[0] != right.split(":", 1)[0]
        return False

def test_merge_env_directionality():
    engine = CrossModuleTaintEngine(alias_pruner=PrefixTestPruner())
    
    mark_a = TaintMark(kind="A", file="", line=0, snippet="")
    mark_b = TaintMark(kind="B", file="", line=0, snippet="")
    fact_a = TaintFact(mark=mark_a)
    fact_b = TaintFact(mark=mark_b)
    
    val_a = Value(objs=frozenset(["cls:A", "other:X"]), facts=frozenset([fact_a]))
    val_b = Value(objs=frozenset(["cls:B", "third:Z"]), facts=frozenset([fact_b]))
    
    env_a = {"x": val_a}
    env_b = {"x": val_b}
    
    merged = engine._merge_env(env_a, env_b)
    res = merged["x"]
    
    # Partial prune: facts should be preserved!
    assert fact_a in res.facts
    assert fact_b in res.facts
    
    assert "cls:A" in res.objs
    assert "cls:B" in res.objs
    assert "other:X" not in res.objs
    assert "third:Z" not in res.objs

def test_pruned_join_empty_objs():
    engine = CrossModuleTaintEngine(alias_pruner=PrefixTestPruner())
    
    mark_a = TaintMark(kind="A", file="", line=0, snippet="")
    mark_b = TaintMark(kind="B", file="", line=0, snippet="")
    fact_a = TaintFact(mark=mark_a)
    fact_b = TaintFact(mark=mark_b)
    
    val_a = Value(objs=frozenset(["cls:A"]), facts=frozenset([fact_a]))
    val_b = Value(objs=frozenset(["other:B"]), facts=frozenset([fact_b]))
    
    env_a = {"x": val_a}
    env_b = {"x": val_b}
    
    merged = engine._merge_env(env_a, env_b)
    res = merged["x"]
    
    # Full prune: objects should be 0 AND facts should be 0!
    assert len(res.objs) == 0
    assert len(res.facts) == 0
