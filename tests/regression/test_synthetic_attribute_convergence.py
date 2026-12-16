"""Recursive object traversal must not grow synthetic call targets forever."""
import pytest

from security_auditor.analysis import CrossModuleTaintEngine


@pytest.mark.parametrize('child', ['item.children', 'getattr(item, "children")'])
@pytest.mark.parametrize('solver', ['rounds', 'worklist'])
def test_recursive_attribute_traversal_converges(child, solver):
    source = f'''
def walk(tree):
    pending = [tree.root]
    while pending:
        item = pending.pop(0)
        pending[:0] = {child}
'''
    engine = CrossModuleTaintEngine(solver=solver)
    engine.analyze_source_code(source, file_path='tree.py')
    assert engine.analysis_complete, engine.completeness()


def test_recursive_traversal_does_not_hide_unrelated_sink():
    source = '''
import os
def walk(tree, request):
    pending = [tree.root]
    while pending:
        item = pending.pop(0)
        pending[:0] = item.children
    os.system(request.args["command"])
'''
    engine = CrossModuleTaintEngine()
    findings = engine.analyze_source_code(source, file_path='tree.py')
    assert engine.analysis_complete, engine.completeness()
    assert any(f.cwe == 'CWE-78' for f in findings)
