import pytest

from security_auditor.analysis import CrossModuleTaintEngine


@pytest.mark.parametrize('constructor', ['XPath', 'ETXPath'])
def test_compiled_xpath_detects_tainted_expression(constructor):
    source = f'''from lxml import etree\ndef search(request):\n    expression = "//user[@name='" + request.args['name'] + "']"\n    return etree.{constructor}(expression)\n'''
    engine = CrossModuleTaintEngine()
    findings = engine.analyze_source_code(source, file_path='app.py')
    assert engine.analysis_complete, engine.completeness()
    assert any(f.cwe == 'CWE-643' for f in findings)


def test_xpath_variable_is_data_not_an_expression():
    source = '''from lxml import etree\ndef search(request, document):\n    query = etree.XPath("//user[@name=$name]")\n    return query(document, name=request.args['name'])\n'''
    engine = CrossModuleTaintEngine()
    findings = engine.analyze_source_code(source, file_path='app.py')
    assert engine.analysis_complete, engine.completeness()
    assert not any(f.cwe == 'CWE-643' for f in findings)


def test_unrelated_xpath_constructor_is_not_lxml():
    source = '''class Custom:\n    def XPath(self, value): return value\ndef search(request):\n    return Custom().XPath(request.args['name'])\n'''
    engine = CrossModuleTaintEngine()
    findings = engine.analyze_source_code(source, file_path='app.py')
    assert not any(f.cwe == 'CWE-643' for f in findings)
