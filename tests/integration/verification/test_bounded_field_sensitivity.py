"""Test suite for Wave 1 Innovation #2: Bounded Field Sensitivity.

Verifies:
1. Dict literal field isolation: {"url": tainted, "safe": "clean"}.
2. Subscript assignment isolation: d["url"] = tainted; d["safe"] = "clean".
3. Field overwrite / strong update when unique object.
4. Dict method separation: d.get("safe") vs d.get("url") and d.pop().
5. Dynamic key lookup fallback (sound join of all fields).
6. Nested bounded access paths (depth k=2..3): d["user"]["profile"]["url"].
7. List/Tuple integer index field separation: arr[0] vs arr[1].
8. Container-consuming sinks: json.dumps(d) / serialization checks container fields.
"""

import unittest
from typing import List

from security_auditor.analysis.engine import CrossModuleTaintEngine


def run_analysis(code: str) -> List[str]:
    engine = CrossModuleTaintEngine(assume_params_tainted=False)
    findings = engine.analyze_source_code(code)
    return [f.cwe for f in findings]


class TestBoundedFieldSensitivity(unittest.TestCase):
    """Test field-sensitive taint tracking across dictionaries and objects."""

    def test_dict_literal_field_isolation(self):
        """Reading tainted field triggers sink, reading clean field does NOT."""
        code_vulnerable = """
import os

def handler(request):
    payload = {
        "url": request.GET["url"],
        "token": "secret_fixed_token"
    }
    os.system(payload["url"])
"""
        self.assertEqual(run_analysis(code_vulnerable), ["CWE-78"])

        code_safe = """
import os

def handler(request):
    payload = {
        "url": request.GET["url"],
        "token": "secret_fixed_token"
    }
    os.system(payload["token"])
"""
        self.assertEqual(run_analysis(code_safe), [])

    def test_subscript_assignment_isolation(self):
        """Assigning to d['url'] does not contaminate d['safe']."""
        code_safe = """
import os

def handler(request):
    d = {}
    d["url"] = request.GET["url"]
    d["safe"] = "clean_constant"
    os.system(d["safe"])
"""
        self.assertEqual(run_analysis(code_safe), [])

        code_vulnerable = """
import os

def handler(request):
    d = {}
    d["url"] = request.GET["url"]
    d["safe"] = "clean_constant"
    os.system(d["url"])
"""
        self.assertEqual(run_analysis(code_vulnerable), ["CWE-78"])

    def test_dict_get_method_field_isolation(self):
        """d.get('safe') is clean even when d['url'] is tainted."""
        code = """
import os

def handler(request):
    d = {
        "url": request.GET["url"],
        "safe_cmd": "echo hello"
    }
    safe = d.get("safe_cmd")
    os.system(safe)
"""
        self.assertEqual(run_analysis(code), [])

        code_vuln = """
import os

def handler(request):
    d = {
        "url": request.GET["url"],
        "safe_cmd": "echo hello"
    }
    cmd = d.get("url")
    os.system(cmd)
"""
        self.assertEqual(run_analysis(code_vuln), ["CWE-78"])

    def test_dynamic_key_lookup_conservative_fallback(self):
        """d[var] must soundly inherit taint from any tainted field in d."""
        code = """
import os

def handler(request):
    d = {
        "url": request.GET["url"],
        "safe": "echo 1"
    }
    key = request.GET["key"]
    val = d[key]
    os.system(val)
"""
        # Because key is dynamic/unknown, it must soundly detect CWE-78
        self.assertEqual(run_analysis(code), ["CWE-78"])

    def test_nested_bounded_access_paths(self):
        """Nested dictionary paths d['a']['b']['url'] vs d['a']['b']['safe']."""
        code_safe = """
import os

def handler(request):
    config = {
        "service": {
            "endpoint": request.GET["api"],
            "action": "status"
        }
    }
    action = config["service"]["action"]
    os.system(action)
"""
        self.assertEqual(run_analysis(code_safe), [])

        code_vuln = """
import os

def handler(request):
    config = {
        "service": {
            "endpoint": request.GET["api"],
            "action": "status"
        }
    }
    endpoint = config["service"]["endpoint"]
    os.system(endpoint)
"""
        self.assertEqual(run_analysis(code_vuln), ["CWE-78"])

    def test_field_reassignment_overwrite(self):
        """d['cmd'] = tainted followed by d['cmd'] = 'clean' overwrites taint."""
        code = """
import os

def handler(request):
    d = {}
    d["cmd"] = request.GET["c"]
    d["cmd"] = "safe_hardcoded"
    os.system(d["cmd"])
"""
        self.assertEqual(run_analysis(code), [])

    def test_container_consuming_sink(self):
        """When an entire container is passed to a sink, tainted fields trigger detection."""
        code = """
import pickle

def handler(request):
    data = {
        "safe": 123,
        "payload": request.GET["obj"]
    }
    pickle.loads(data)
"""
        # pickle.loads takes the container and must detect CWE-502
        self.assertIn("CWE-502", run_analysis(code))

    def test_integer_index_field_isolation(self):
        """arr[0] tainted vs arr[1] safe in structured list literals."""
        code_safe = """
import os

def handler(request):
    pair = [request.GET["cmd"], "echo safe"]
    os.system(pair[1])
"""
        # pair[1] is clean
        self.assertEqual(run_analysis(code_safe), [])

        code_vuln = """
import os

def handler(request):
    pair = [request.GET["cmd"], "echo safe"]
    os.system(pair[0])
"""
        # pair[0] is tainted
        self.assertEqual(run_analysis(code_vuln), ["CWE-78"])


if __name__ == "__main__":
    unittest.main()
