from security_auditor.analysis.engine import CrossModuleTaintEngine


def test_closed_world_true_on_clean_source():
    code = """
class A:
    pass

class B:
    pass
"""
    engine = CrossModuleTaintEngine()
    engine.analyze_source_code(code)
    assert hasattr(engine, "closed_world")
    assert engine.closed_world is True


def test_closed_world_false_on_star_import():
    code = """
from math import *

class A:
    pass
"""
    engine = CrossModuleTaintEngine()
    engine.analyze_source_code(code)
    assert hasattr(engine, "closed_world")
    assert engine.closed_world is False


def test_closed_world_recomputed_across_runs():
    engine = CrossModuleTaintEngine()
    
    code_star = "from math import *"
    engine.analyze_source_code(code_star)
    assert hasattr(engine, "closed_world")
    assert engine.closed_world is False

    code_clean = "x = 1"
    engine.analyze_source_code(code_clean)
    assert engine.closed_world is True
