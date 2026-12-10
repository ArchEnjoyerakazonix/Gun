"""Adversarial Antagonist QA Regression Suite.

Verifies the 3 edge-case fixes uncovered during the Red-Team Audit:
1. SSRF URI boundary delimiters (query ? and fragment # without trailing slash).
2. ORM field-precise isolation without cross-field contamination.
3. PEP-440 pre-release version comparison and compatible release (~=) precision.
"""

import unittest
try:
    from security_auditor.analysis.engine import CrossModuleTaintEngine
    from security_auditor.analysis.supplychain import _cmp, version_satisfies
except ModuleNotFoundError:
    from security_auditor.analysis.engine import CrossModuleTaintEngine
    from security_auditor.analysis.supplychain import _cmp, version_satisfies


class TestAntagonistAuditFixes(unittest.TestCase):
    def test_ssrf_query_param_without_trailing_slash_no_fp(self):
        """f'https://example.com?q={tainted}' must NOT trigger CWE-918."""
        code = """
import requests

def proxy(user_search):
    url = f"https://api.example.com?q={user_search}"
    return requests.get(url)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code)
        ssrf_findings = [f for f in findings if f.cwe == "CWE-918"]
        self.assertEqual(len(ssrf_findings), 0, "Query parameter injection without trailing slash must not trigger CWE-918")

    def test_ssrf_authority_injection_triggers_cwe918(self):
        """f'https://{tainted}/api' MUST trigger CWE-918."""
        code = """
import requests

def fetch(target_host):
    url = f"https://{target_host}/api"
    return requests.get(url)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code)
        ssrf_findings = [f for f in findings if f.cwe == "CWE-918"]
        self.assertEqual(len(ssrf_findings), 1, "Authority injection must trigger CWE-918")

    def test_orm_field_precise_isolation(self):
        """Setting User(name='clean', bio=tainted) should NOT taint u.name upon fetch, but MUST taint u.bio."""
        sources = {
            "models.py": """
class User:
    pass
""",
            "views.py": """
import os
from models import User

def register(bio_input):
    User.objects.create(name="safe_admin", bio=bio_input)

def get_profile_safe():
    u = User.objects.get(id=1)
    os.system(u.name)  # Clean field -> MUST NOT trigger CWE-78

def get_profile_vulnerable():
    u = User.objects.get(id=1)
    os.system(u.bio)   # Tainted field -> MUST trigger CWE-78
"""
        }
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_sources(sources)
        findings_by_line = {getattr(f, "line", getattr(getattr(f, "sink_node", None), "line_no", 0)): f.cwe for f in findings if f.cwe == "CWE-78"}
        
        self.assertNotIn(10, findings_by_line, "Clean ORM field u.name must not be contaminated by bio_input")
        self.assertIn(14, findings_by_line, "Tainted ORM field u.bio must trigger CWE-78 finding")

    def test_pep440_prerelease_and_compatible_release(self):
        """Pre-releases must be strictly less than final releases, and ~= must be scoped."""
        # 2.0.0a1 < 2.0.0
        self.assertLess(_cmp("2.0.0a1", "2.0.0"), 0)
        self.assertGreater(_cmp("2.0.0", "2.0.0a1"), 0)
        self.assertLess(_cmp("1.9.0b2", "1.9.0"), 0)
        
        # ~= 2.2.0 matches 2.2.* but rejects 2.3.0
        self.assertTrue(version_satisfies("2.2.5", "~=2.2.0"))
        self.assertTrue(version_satisfies("2.2.0", "~=2.2.0"))
        self.assertFalse(version_satisfies("2.3.0", "~=2.2.0"))
        self.assertFalse(version_satisfies("2.1.9", "~=2.2.0"))


if __name__ == "__main__":
    unittest.main()
