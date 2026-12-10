import unittest
from security_auditor.taint.ir import TaintNode, TaintNodeType
from security_auditor.taint.semantics import SecuritySemanticsEngine

class TestPythonTaxonomyExpansion(unittest.TestCase):
    def setUp(self):
        self.semantics = SecuritySemanticsEngine()

    def test_flask_request_args_os_system(self):
        src = TaintNode("n1", TaintNodeType.TAINT_SOURCE, "request.args['cmd']", "app.py", 10, "cmd = request.args['cmd']")
        snk = TaintNode("n2", TaintNodeType.SINK, "os.system", "app.py", 11, "os.system(cmd)")
        path = [{"action": "assign"}, {"action": "os.system"}]
        
        is_vuln, finding = self.semantics.evaluate_path(src, snk, path, "CWE-78", "HIGH")
        self.assertTrue(is_vuln)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.cwe, "CWE-78")

    def test_sanitized_shlex_quote(self):
        src = TaintNode("n1", TaintNodeType.TAINT_SOURCE, "request.args['cmd']", "app.py", 10, "cmd = request.args['cmd']")
        snk = TaintNode("n2", TaintNodeType.SINK, "os.system", "app.py", 12, "os.system(safe_cmd)")
        path = [{"action": "shlex.quote"}, {"action": "os.system"}]
        
        is_vuln, finding = self.semantics.evaluate_path(src, snk, path, "CWE-78", "HIGH")
        self.assertFalse(is_vuln)
        self.assertIsNone(finding)

    def test_django_mark_safe_xss(self):
        src = TaintNode("n1", TaintNodeType.TAINT_SOURCE, "request.GET.get('name')", "views.py", 15, "raw_name = request.GET.get('name')")
        snk = TaintNode("n2", TaintNodeType.SINK, "django.utils.safestring.mark_safe", "views.py", 16, "html = mark_safe(raw_name)")
        path = [{"action": "assign"}, {"action": "mark_safe"}]
        
        is_vuln, finding = self.semantics.evaluate_path(src, snk, path, "CWE-79", "HIGH")
        self.assertTrue(is_vuln)
        self.assertIsNotNone(finding)

    def test_django_html_escaped_xss(self):
        src = TaintNode("n1", TaintNodeType.TAINT_SOURCE, "request.GET.get('name')", "views.py", 15, "raw_name = request.GET.get('name')")
        snk = TaintNode("n2", TaintNodeType.SINK, "django.utils.safestring.mark_safe", "views.py", 17, "html = mark_safe(clean_name)")
        path = [{"action": "html.escape"}, {"action": "mark_safe"}]
        
        is_vuln, finding = self.semantics.evaluate_path(src, snk, path, "CWE-79", "HIGH")
        self.assertFalse(is_vuln)

    def test_benign_logger_sink(self):
        src = TaintNode("n1", TaintNodeType.TAINT_SOURCE, "request.POST['user']", "views.py", 20, "user = request.POST['user']")
        snk = TaintNode("n2", TaintNodeType.SINK, "logging.info", "views.py", 21, "logging.info(user)")
        path = [{"action": "logging.info"}]
        
        is_vuln, finding = self.semantics.evaluate_path(src, snk, path, "CWE-79", "HIGH")
        self.assertFalse(is_vuln)

if __name__ == "__main__":
    unittest.main()
