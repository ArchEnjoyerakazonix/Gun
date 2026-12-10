import pytest
from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.alias import NoPruneTBAA

def test_t01_exact_same_class():
    """
    T01: Exact same class.
    TBAA must NOT prune the edge when an object of class A is passed to a parameter typed A.
    """
    source = """
class User:
    pass

def sink(u: User):
    # If the edge isn't pruned, taint flows from u to os.system
    import os
    os.system(u.data)

def main(request):
    user = User()
    user.data = request.GET['cmd']  # Source
    sink(user)
"""
    engine = CrossModuleTaintEngine(alias_pruner=NoPruneTBAA())
    findings = engine.analyze_source_code(source, "test_t01.py")
    
    assert len(findings) > 0, "Finding was lost! Taint must flow when types are the same."
    assert findings[0].cwe == "CWE-78"
