"""Antagonist verification script / test battery.

Deliberately challenges the security_auditor engine against adversarial bypasses,
edge-case dataflows, dynamic dispatch, alias chaining, schema fuzzing, and
algorithmic boundary limits for XXE, SSTI, Deserialization, IncrementalAnalyzer,
and E5 Sandbox.
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Dict, List, Set, Tuple, Any

from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.fingerprint import AnalysisFingerprint
from security_auditor.analysis.incremental import IncrementalAnalyzer
from security_auditor.analysis.models_loader import ModelRegistry, get_default_registry
from security_auditor.analysis.models_schema import SchemaValidationError
from security_auditor.remediation.pipeline import PatchVerificationPipeline, PASS, FAIL, E5


def run_antagonist_case(code: str) -> List[Tuple[str, str, int]]:
    """Run engine and return (cwe, sink_symbol, line_no)."""
    engine = CrossModuleTaintEngine(assume_params_tainted=False)
    findings = engine.analyze_source_code(code)
    return [(f.cwe, f.sink_node.symbol_name, f.sink_node.line_no) for f in findings]


class TestAntagonistXXE(unittest.TestCase):
    """Antagonist challenges for XXE (CWE-611)."""

    def test_alias_function_pointer(self):
        code = """
from flask import request
import lxml.etree

def parse_with_alias():
    parser_fn = lxml.etree.fromstring
    payload = request.args.get("xml")
    return parser_fn(payload)
"""
        findings = run_antagonist_case(code)
        cwes = [c for c, _, _ in findings]
        self.assertIn("CWE-611", cwes)

    def test_fstring_and_concat_xxe(self):
        code = """
from flask import request
import xml.etree.ElementTree as ET

def wrap_and_parse():
    user_tag = request.args.get("tag")
    xml_doc = f"<root><{user_tag}>value</{user_tag}></root>"
    return ET.fromstring(xml_doc)
"""
        findings = run_antagonist_case(code)
        cwes = [c for c, _, _ in findings]
        self.assertIn("CWE-611", cwes)

    def test_container_unpacking_xxe(self):
        code = """
from flask import request
import lxml.etree

def unpack_parse():
    xml_data = request.args.get("xml")
    bundle = [1, xml_data, 3]
    _, target, _ = bundle
    return lxml.etree.fromstring(target)
"""
        findings = run_antagonist_case(code)
        cwes = [c for c, _, _ in findings]
        self.assertIn("CWE-611", cwes)

    def test_xxe_chained_encoding_obfuscation(self):
        code = """
from flask import request
import lxml.etree

def process():
    blob = request.args.get("xml_data")
    s1 = blob.strip()
    s2 = s1.encode("utf-8")
    s3 = s2.decode("utf-8")
    return lxml.etree.fromstring(s3)
"""
        findings = run_antagonist_case(code)
        cwes = [c for c, _, _ in findings]
        self.assertIn("CWE-611", cwes)


class TestAntagonistSSTI(unittest.TestCase):
    """Antagonist challenges for SSTI (CWE-94)."""

    def test_ssti_via_dict_subscript(self):
        code = """
from flask import request
import jinja2

def dict_render():
    config = {"tpl": request.args.get("custom_template")}
    return jinja2.Template(config["tpl"]).render()
"""
        findings = run_antagonist_case(code)
        cwes = [c for c, _, _ in findings]
        self.assertIn("CWE-94", cwes)

    def test_ssti_via_tuple_splat(self):
        code = """
from flask import request
import jinja2

def splat_render():
    tpl_source = request.args.get("t")
    args = (tpl_source,)
    return jinja2.Template(*args).render()
"""
        findings = run_antagonist_case(code)
        cwes = [c for c, _, _ in findings]
        self.assertIn("CWE-94", cwes)

    def test_ssti_interprocedural_chain(self):
        code = """
from flask import request
import jinja2

class TemplateBuilder:
    def __init__(self, raw):
        self.raw = raw
    def build(self):
        return jinja2.Template(self.raw)

def view():
    raw_tpl = request.args.get("tpl")
    builder = TemplateBuilder(raw_tpl)
    return builder.build().render()
"""
        findings = run_antagonist_case(code)
        cwes = [c for c, _, _ in findings]
        self.assertIn("CWE-94", cwes)

    def test_ssti_nested_closure_scope(self):
        code = """
from flask import request
import jinja2

def outer():
    user_tpl = request.args.get("template")
    def inner():
        def deeply_nested():
            return jinja2.Template(user_tpl).render()
        return deeply_nested()
    return inner()
"""
        findings = run_antagonist_case(code)
        cwes = [c for c, _, _ in findings]
        self.assertIn("CWE-94", cwes)


class TestAntagonistDeserialization(unittest.TestCase):
    """Antagonist challenges for Deserialization (CWE-502)."""

    def test_pickle_in_try_except_flow(self):
        code = """
from flask import request
import pickle

def resilient_loader():
    payload = request.args.get("p")
    try:
        if not payload:
            raise ValueError("empty")
        obj = pickle.loads(payload)
    except Exception:
        obj = None
    return obj
"""
        findings = run_antagonist_case(code)
        cwes = [c for c, _, _ in findings]
        self.assertIn("CWE-502", cwes)

    def test_yaml_load_keyword_variations(self):
        code = """
from flask import request
import yaml

def parse_with_keywords():
    data = request.args.get("data")
    return yaml.unsafe_load(stream=data)
"""
        findings = run_antagonist_case(code)
        cwes = [c for c, _, _ in findings]
        self.assertIn("CWE-502", cwes)

    def test_torch_load_in_class_method(self):
        code = """
from flask import request
import torch

class ModelLoader:
    def __init__(self, path):
        self.path = path
    def load_model(self):
        return torch.load(self.path)

def endpoint():
    user_path = request.args.get("model_file")
    loader = ModelLoader(user_path)
    return loader.load_model()
"""
        findings = run_antagonist_case(code)
        cwes = [c for c, _, _ in findings]
        self.assertIn("CWE-502", cwes)

    def test_deserialization_dill_and_joblib_adversarial_flows(self):
        code = """
from flask import request
import dill
import joblib

def load_dynamic_1():
    b = request.args.get("payload")
    raw = b.lstrip()
    return dill.loads(raw)

def load_dynamic_2():
    path = request.args.get("model_file")
    p = path.strip()
    return joblib.load(p)
"""
        findings = run_antagonist_case(code)
        cwes = [c for c, _, _ in findings]
        self.assertEqual(cwes.count("CWE-502"), 2)


class TestAntagonistSchemaFuzzing(unittest.TestCase):
    """Adversarial schema fuzzing on declarative model registry."""

    def test_reject_corrupt_yaml(self):
        reg = ModelRegistry()
        with self.assertRaises(SchemaValidationError):
            reg.load_pack_dict({"name": "bad", "sinks": "not_a_list"})

    def test_reject_invalid_cwe_string(self):
        reg = ModelRegistry()
        with self.assertRaises(SchemaValidationError):
            reg.load_pack_dict({
                "name": "bad_cwe",
                "sinks": [{"cwe": "INVALID-CWE", "fqns": ["some.fn"]}]
            })

    def test_reject_negative_dangerous_arg(self):
        reg = ModelRegistry()
        with self.assertRaises(SchemaValidationError):
            reg.load_pack_dict({
                "name": "neg_arg",
                "sinks": [{"cwe": "CWE-78", "fqns": ["some.fn"], "dangerous_args": [-1]}]
            })


class TestAntagonistFingerprintCollisions(unittest.TestCase):
    """Challenge cache fingerprint collision resistance."""

    def test_distinct_model_packs_produce_distinct_fingerprints(self):
        with tempfile.TemporaryDirectory() as td:
            dir_a = Path(td) / "dir_a"
            dir_b = Path(td) / "dir_b"
            dir_a.mkdir()
            dir_b.mkdir()

            (dir_a / "pack.yaml").write_text("name: a\nversion: '1.0'\nsinks:\n  - cwe: CWE-78\n    fqns: [a.run]\n")
            (dir_b / "pack.yaml").write_text("name: b\nversion: '1.0'\nsinks:\n  - cwe: CWE-78\n    fqns: [b.run]\n")

            fp_a = AnalysisFingerprint.compute(schema_version=1, models_dir=str(dir_a))
            fp_b = AnalysisFingerprint.compute(schema_version=1, models_dir=str(dir_b))

            self.assertNotEqual(fp_a.cache_key(), fp_b.cache_key())
            self.assertNotEqual(fp_a.overlay_models_digest, fp_b.overlay_models_digest)


class TestAntagonistE5SafetyGate(unittest.TestCase):
    """Challenge E5 sandbox safety boundaries."""

    def test_e5_catches_deceptive_patch_with_dead_branch(self):
        orig = """
import os

def ping(host):
    os.system("ping -c 1 " + host)
"""
        # Patch that quotes in dead branch but leaves unquoted in executed branch
        deceptive = """
import os
import shlex

def ping(host):
    if False:
        os.system("ping -c 1 " + shlex.quote(host))
    else:
        os.system("ping -c 1 " + host)
"""
        pipeline = PatchVerificationPipeline(
            engine_factory=lambda: CrossModuleTaintEngine(assume_params_tainted=True)
        )
        report = pipeline.verify(orig, deceptive, cwe="CWE-78", line=5, file_path="ping.py")
        self.assertFalse(report.accepted, "Deceptive unquoted branch must be rejected")

    def test_e5_catches_deceptive_exception_swallowing_patch(self):
        orig = """
import os

def ping(host):
    os.system("ping -c 1 " + host)
"""
        # Patch that executes unsanitized command in error fallback path
        deceptive = """
import os
import shlex

def ping(host):
    try:
        raise ValueError("simulated error")
    except Exception:
        os.system("ping -c 1 " + host)
"""
        pipeline = PatchVerificationPipeline(
            engine_factory=lambda: CrossModuleTaintEngine(assume_params_tainted=True)
        )
        report = pipeline.verify(orig, deceptive, cwe="CWE-78", line=5, file_path="ping.py")
        self.assertFalse(report.accepted, "Deceptive fallback branch must be rejected")


class TestAntagonistDynamicDispatchAndContainers(unittest.TestCase):
    """Adversarial tests for dynamic dispatch, bound method aliases, and nested container mutations."""

    def test_dynamic_getattr_sinks_battery(self):
        code = """
from flask import request
import jinja2
import mako.template
import tornado.template
import lxml.etree
import xml.dom.minidom
import dill
import joblib
import jsonpickle

def attack_ssti_mako():
    t = request.args.get("t")
    fn = getattr(mako.template, "Template")
    return fn(t).render()

def attack_ssti_tornado():
    t = request.args.get("t")
    fn = getattr(tornado.template, "Template")
    return fn(t).generate()

def attack_xxe_lxml():
    x = request.args.get("x")
    fn = getattr(lxml.etree, "parse")
    return fn(x)

def attack_xxe_minidom():
    x = request.args.get("x")
    fn = getattr(xml.dom.minidom, "parseString")
    return fn(x)

def attack_deser_dill():
    p = request.args.get("p")
    fn = getattr(dill, "loads")
    return fn(p)

def attack_deser_joblib():
    p = request.args.get("p")
    fn = getattr(joblib, "load")
    return fn(p)

def attack_deser_jsonpickle():
    p = request.args.get("p")
    fn = getattr(jsonpickle, "decode")
    return fn(p)

def attack_bound_env_from_string():
    t = request.args.get("t")
    env = jinja2.Environment()
    fn = getattr(env, "from_string")
    return fn(t).render()

def attack_bound_env_compile_expr():
    e = request.args.get("e")
    env = jinja2.Environment()
    fn = getattr(env, "compile_expression")
    return fn(e)
"""
        findings = run_antagonist_case(code)
        self.assertEqual(len(findings), 9)
        cwes = [f[0] for f in findings]
        self.assertEqual(cwes.count("CWE-94"), 4)
        self.assertEqual(cwes.count("CWE-611"), 2)
        self.assertEqual(cwes.count("CWE-502"), 3)

    def test_nested_matrix_taint_mutation(self):
        code = """
from flask import request
import os

def matrix_attack():
    x = request.args.get("x")
    matrix = [["safe", "safe"], ["safe", "safe"]]
    matrix[0][1] = x
    os.system(matrix[0][1])
"""
        findings = run_antagonist_case(code)
        cwes = [f[0] for f in findings]
        self.assertEqual(cwes, ["CWE-78"])

    def test_incremental_deletion_purges_stale_findings(self):
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            f1 = repo / "file1.py"
            f2 = repo / "file2.py"
            f1.write_text("""
from flask import request
import pickle

def h1():
    return pickle.loads(request.args.get("p"))
""")
            f2.write_text("""
from flask import request
import os

def h2():
    os.system(request.args.get("c"))
""")
            ia = IncrementalAnalyzer()
            res1 = ia.analyze_repository(str(repo))
            self.assertEqual(res1.stats["mode"], "full")
            self.assertEqual({f.cwe for f in res1.findings}, {"CWE-502", "CWE-78"})

            # Delete file2.py
            f2.unlink()
            res2 = ia.analyze_repository(str(repo))
            self.assertEqual({f.cwe for f in res2.findings}, {"CWE-502"})


if __name__ == "__main__":
    unittest.main()

