from security_auditor.analysis import CrossModuleTaintEngine


def test_configparser_tracks_tainted_value_across_set_get():
    source = '''import configparser, os\ndef f(request):\n    cfg = configparser.ConfigParser()\n    cfg.add_section("section")\n    cfg.set("section", "cmd", request.args["x"])\n    os.system(cfg.get("section", "cmd"))\n'''
    e = CrossModuleTaintEngine()
    findings = e.analyze_source_code(source, file_path='app.py')
    assert e.analysis_complete, e.completeness()
    assert any(f.cwe == 'CWE-78' for f in findings)


def test_configparser_values_do_not_leak_between_instances():
    source = '''import configparser, os\ndef f(request):\n    a = configparser.ConfigParser()\n    b = configparser.ConfigParser()\n    a.set("section", "cmd", request.args["x"])\n    b.set("section", "cmd", "safe")\n    os.system(b.get("section", "cmd"))\n'''
    e = CrossModuleTaintEngine()
    findings = e.analyze_source_code(source, file_path='app.py')
    assert e.analysis_complete, e.completeness()
    assert not any(f.cwe == 'CWE-78' for f in findings)


def test_user_defined_configparser_is_not_stdlib():
    source = '''import os\nclass ConfigParser:\n    def set(self, section, key, value): pass\n    def get(self, section, key): return "safe"\ndef f(request):\n    cfg = ConfigParser()\n    cfg.set("s", "k", request.args["x"])\n    os.system(cfg.get("s", "k"))\n'''
    e = CrossModuleTaintEngine()
    findings = e.analyze_source_code(source, file_path='app.py')
    assert not any(f.cwe == 'CWE-78' for f in findings)


def test_configparser_read_string_preserves_untrusted_content():
    source = '''import configparser, os\ndef f(request):\n    cfg = configparser.ConfigParser()\n    cfg.read_string(request.args["config"])\n    os.system(cfg.get("s", "cmd"))\n'''
    e = CrossModuleTaintEngine()
    findings = e.analyze_source_code(source, file_path='app.py')
    assert any(f.cwe == 'CWE-78' for f in findings)


def test_configparser_clean_option_does_not_inherit_unrelated_taint():
    source = '''import configparser, os\ndef f(request):\n    cfg = configparser.ConfigParser()\n    cfg.set("s", "safe", "harmless")\n    cfg.set("s", "user", request.args["x"])\n    os.system(cfg.get("s", "safe"))\n'''
    e = CrossModuleTaintEngine()
    assert not any(f.cwe == 'CWE-78' for f in e.analyze_source_code(source, file_path='app.py'))


def test_configparser_interpolation_may_read_tainted_option():
    source = '''import configparser, os\ndef f(request):\n    cfg = configparser.ConfigParser()\n    cfg.set("s", "templated", "%(user)s")\n    cfg.set("s", "user", request.args["x"])\n    os.system(cfg.get("s", "templated"))\n'''
    e = CrossModuleTaintEngine()
    assert any(f.cwe == 'CWE-78' for f in e.analyze_source_code(source, file_path='app.py'))


def test_extended_interpolation_may_read_tainted_option():
    source = '''import configparser, os\ndef f(request):\n    cfg = configparser.ConfigParser(interpolation=configparser.ExtendedInterpolation())\n    cfg.set("s", "templated", "${user}")\n    cfg.set("s", "user", request.args["x"])\n    os.system(cfg.get("s", "templated"))\n'''
    e = CrossModuleTaintEngine()
    assert any(f.cwe == 'CWE-78' for f in e.analyze_source_code(source, file_path='app.py'))
