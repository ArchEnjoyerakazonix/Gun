"""Targeted validation tests for new model packs (XXE, SSTI, Deserialization),
IncrementalAnalyzer fingerprinting, and E5 sandbox verification.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import List, Set

from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.fingerprint import AnalysisFingerprint
from security_auditor.analysis.incremental import IncrementalAnalyzer
from security_auditor.analysis.models_loader import get_default_registry, create_default_registry, ModelRegistry
from security_auditor.remediation.pipeline import (
    PatchVerificationPipeline,
    PASS,
    FAIL,
    SKIP,
    E1,
    E2,
    E3,
    E4,
    E5,
)
from security_auditor.remediation.transforms import AstSurgeryPatcher


def analyze(code: str, assume_params_tainted: bool = False, models_dir: str = None) -> List:
    engine = CrossModuleTaintEngine(
        assume_params_tainted=assume_params_tainted,
        models_dir=models_dir,
    )
    return engine.analyze_source_code(code)


class TestXXEModelPack(unittest.TestCase):
    """Validation tests for rules/models/xxe.yaml (CWE-611)."""

    def test_registry_loaded_xxe_pack(self):
        reg = get_default_registry()
        self.assertIn("xxe_lxml", reg.packs)
        pack = reg.packs["xxe_lxml"]
        self.assertEqual(pack.framework, "lxml")
        self.assertTrue(any(s.cwe == "CWE-611" for s in pack.sinks))
        self.assertIn("lxml.etree.parse", reg.sinks_by_fqn)
        self.assertIn("lxml.etree.fromstring", reg.sinks_by_fqn)
        self.assertIn("xml.etree.ElementTree.parse", reg.sinks_by_fqn)
        self.assertIn("xml.etree.ElementTree.fromstring", reg.sinks_by_fqn)

    def test_lxml_fromstring_tainted_arg(self):
        code = """
from flask import request
import lxml.etree

def handle_xml():
    raw_xml = request.args.get("data")
    root = lxml.etree.fromstring(raw_xml)
    return root.tag
"""
        findings = analyze(code)
        cwes = [f.cwe for f in findings]
        self.assertEqual(cwes, ["CWE-611"])
        finding = findings[0]
        self.assertEqual(finding.severity, "HIGH")
        self.assertEqual(finding.sink_node.symbol_name, "lxml.etree.fromstring")

    def test_lxml_parse_tainted_arg(self):
        code = """
from flask import request
from lxml import etree

def handle_file():
    filepath = request.args.get("path")
    doc = etree.parse(filepath)
    return doc.getroot().tag
"""
        findings = analyze(code)
        cwes = [f.cwe for f in findings]
        self.assertIn("CWE-611", cwes)

    def test_elementtree_fromstring_and_parse(self):
        code = """
from flask import request
import xml.etree.ElementTree as ET

def parse_data():
    xml_text = request.args.get("xml")
    root = ET.fromstring(xml_text)
    return root.attrib

def parse_file():
    xml_path = request.args.get("filepath")
    tree = ET.parse(xml_path)
    return tree.getroot()
"""
        findings = analyze(code)
        cwes = [f.cwe for f in findings]
        self.assertEqual(cwes.count("CWE-611"), 2)

    def test_xxe_dangerous_keywords(self):
        code = """
from flask import request
import lxml.etree

def parse_kwarg():
    payload = request.args.get("payload")
    return lxml.etree.fromstring(text=payload)

def parse_kwarg_source():
    payload = request.args.get("payload")
    return lxml.etree.parse(source=payload)
"""
        findings = analyze(code)
        cwes = [f.cwe for f in findings]
        self.assertEqual(cwes.count("CWE-611"), 2)

    def test_xxe_negative_controls_no_false_positives(self):
        code = """
import lxml.etree
import xml.etree.ElementTree as ET

def safe_parse():
    # Constant strings must not trigger XXE
    doc1 = lxml.etree.fromstring("<root><child>1</child></root>")
    doc2 = ET.fromstring("<safe>true</safe>")
    doc3 = ET.parse("fixed_config.xml")
    return (doc1, doc2, doc3)

def safe_serialize():
    root = ET.Element("root")
    # Serialization methods are not parse sinks
    serialized = ET.tostring(root)
    return serialized
"""
        findings = analyze(code)
        self.assertEqual(findings, [])

    def test_xxe_cross_function_propagation(self):
        code = """
from flask import request
import lxml.etree

def extract_input():
    return request.args.get("xml_doc")

def helper_wrap(x):
    return x

def process():
    data = extract_input()
    clean_or_not = helper_wrap(data)
    return lxml.etree.fromstring(clean_or_not)
"""
        findings = analyze(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-611"])

    def test_minidom_and_sax_and_celementtree_parsers(self):
        code = """
from flask import request
import xml.dom.minidom
import xml.sax

def parse_minidom():
    xml_str = request.args.get("xml")
    return xml.dom.minidom.parseString(xml_str)

def parse_sax():
    source = request.args.get("source")
    return xml.sax.parseString(source, None)
"""
        findings = analyze(code)
        cwes = [f.cwe for f in findings]
        self.assertEqual(cwes.count("CWE-611"), 2)

    def test_xxe_chained_string_methods(self):
        code = """
from flask import request
import lxml.etree

def parse_chained():
    raw = request.args.get("xml")
    clean = raw.strip().encode("utf-8")
    return lxml.etree.fromstring(clean)
"""
        findings = analyze(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-611"])


class TestSSTIModelPack(unittest.TestCase):
    """Validation tests for rules/models/ssti.yaml (CWE-94)."""

    def test_registry_loaded_ssti_pack(self):
        reg = get_default_registry()
        self.assertIn("ssti_jinja2", reg.packs)
        pack = reg.packs["ssti_jinja2"]
        self.assertEqual(pack.framework, "jinja2")
        self.assertTrue(any(s.cwe == "CWE-94" for s in pack.sinks))
        self.assertIn("jinja2.Template", reg.sinks_by_fqn)
        self.assertIn("jinja2.Environment.from_string", reg.sinks_by_fqn)

    def test_jinja2_template_constructor_taint(self):
        code = """
from flask import request
import jinja2

def render_custom():
    user_tpl = request.args.get("tpl")
    template = jinja2.Template(user_tpl)
    return template.render()
"""
        findings = analyze(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-94"])
        self.assertEqual(findings[0].severity, "CRITICAL")
        self.assertEqual(findings[0].sink_node.symbol_name, "jinja2.Template")

    def test_jinja2_environment_from_string(self):
        code = """
from flask import request
import jinja2

def render_env():
    env = jinja2.Environment()
    tpl_source = request.args.get("source_tpl")
    t = env.from_string(tpl_source)
    return t.render(username="Alice")
"""
        findings = analyze(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-94"])

    def test_jinja2_dangerous_keywords(self):
        code = """
from flask import request
import jinja2

def render_kwarg():
    tpl_source = request.args.get("source_tpl")
    return jinja2.Template(source=tpl_source).render()
"""
        findings = analyze(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-94"])

    def test_ssti_negative_controls_constant_template_with_tainted_context(self):
        code = """
from flask import request
import jinja2

def safe_render():
    user_name = request.args.get("username")
    # Constant template with tainted context data is standard usage, NOT SSTI
    tpl = jinja2.Template("Hello {{ name }}!")
    return tpl.render(name=user_name)

def safe_env_render():
    env = jinja2.Environment()
    tpl = env.from_string("Profile: {{ profile }}")
    data = request.args.get("profile")
    return tpl.render(profile=data)
"""
        findings = analyze(code)
        self.assertEqual(findings, [])


    def test_mako_tornado_and_jinja2_compile_expression(self):
        code = """
from flask import request
import jinja2
import mako.template
import tornado.template

def render_mako():
    tpl = request.args.get("tpl")
    return mako.template.Template(tpl).render()

def render_tornado():
    tpl = request.args.get("tpl")
    return tornado.template.Template(tpl).generate()

def compile_expr():
    env = jinja2.Environment()
    expr = request.args.get("expr")
    return env.compile_expression(expr)
"""
        findings = analyze(code)
        cwes = [f.cwe for f in findings]
        self.assertEqual(cwes.count("CWE-94"), 3)

    def test_ssti_chained_string_transformations(self):
        code = """
from flask import request
import jinja2

def render_chain():
    raw_tpl = request.args.get("tpl")
    norm_tpl = raw_tpl.strip().replace("\\r\\n", "\\n")
    return jinja2.Template(norm_tpl).render()
"""
        findings = analyze(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-94"])


class TestDeserializationModelPack(unittest.TestCase):
    """Validation tests for rules/models/deserialization.yaml (CWE-502)."""

    def test_registry_loaded_deserialization_pack(self):
        reg = get_default_registry()
        self.assertIn("deserialization_unsafe", reg.packs)
        pack = reg.packs["deserialization_unsafe"]
        self.assertEqual(pack.framework, "serialization")
        self.assertTrue(any(s.cwe == "CWE-502" for s in pack.sinks))
        self.assertIn("pickle.loads", reg.sinks_by_fqn)
        self.assertIn("pickle.load", reg.sinks_by_fqn)
        self.assertIn("yaml.unsafe_load", reg.sinks_by_fqn)
        self.assertIn("yaml.load", reg.sinks_by_fqn)
        self.assertIn("torch.load", reg.sinks_by_fqn)
        self.assertIn("dill.loads", reg.sinks_by_fqn)
        self.assertIn("joblib.load", reg.sinks_by_fqn)
        self.assertIn("jsonpickle.decode", reg.sinks_by_fqn)
        self.assertIn("pandas.read_pickle", reg.sinks_by_fqn)
        self.assertIn("shelve.open", reg.sinks_by_fqn)

    def test_pickle_loads_and_load(self):
        code = """
from flask import request
import pickle
import io

def parse_pickle_string():
    blob = request.args.get("blob")
    return pickle.loads(blob)

def parse_pickle_stream():
    stream_data = request.args.get("stream")
    buf = io.BytesIO(stream_data)
    return pickle.load(buf)
"""
        findings = analyze(code)
        cwes = [f.cwe for f in findings]
        self.assertEqual(cwes.count("CWE-502"), 2)

    def test_underscore_pickle_loads_and_load(self):
        code = """
from flask import request
import _pickle

def handle_pickle():
    payload = request.args.get("p")
    return _pickle.loads(payload)
"""
        findings = analyze(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-502"])

    def test_yaml_unsafe_load_and_load(self):
        code = """
from flask import request
import yaml

def parse_yaml_unsafe():
    config_raw = request.args.get("yaml_text")
    return yaml.unsafe_load(config_raw)

def parse_yaml_raw_load():
    config_raw = request.args.get("yaml_text")
    return yaml.load(config_raw)
"""
        findings = analyze(code)
        cwes = [f.cwe for f in findings]
        self.assertEqual(cwes.count("CWE-502"), 2)

    def test_torch_load(self):
        code = """
from flask import request
import torch

def load_weights():
    weights_path = request.args.get("weights")
    return torch.load(weights_path)
"""
        findings = analyze(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-502"])

    def test_third_party_deserializers_dill_joblib_jsonpickle_pandas_shelve(self):
        code = """
from flask import request
import dill
import joblib
import jsonpickle
import pandas
import shelve

def test_dill():
    data = request.args.get("data")
    return dill.loads(data)

def test_joblib():
    f = request.args.get("path")
    return joblib.load(f)

def test_jsonpickle():
    j = request.args.get("json_str")
    return jsonpickle.decode(j)

def test_pandas():
    p = request.args.get("df_path")
    return pandas.read_pickle(p)

def test_shelve():
    s = request.args.get("db")
    return shelve.open(s)
"""
        findings = analyze(code)
        cwes = [f.cwe for f in findings]
        self.assertEqual(cwes.count("CWE-502"), 5)

    def test_deserialization_chained_transformations(self):
        code = """
from flask import request
import pickle

def parse_chain():
    raw_payload = request.args.get("p")
    transformed = raw_payload.strip().encode("utf-8").decode("utf-8").encode("ascii")
    return pickle.loads(transformed)
"""
        findings = analyze(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-502"])

    def test_deserialization_keywords(self):
        code = """
from flask import request
import pickle
import yaml
import torch

def kw_pickle():
    p = request.args.get("p")
    return pickle.loads(data=p)

def kw_yaml():
    y = request.args.get("y")
    return yaml.unsafe_load(stream=y)

def kw_torch():
    t = request.args.get("t")
    return torch.load(f=t)
"""
        findings = analyze(code)
        cwes = [f.cwe for f in findings]
        self.assertEqual(cwes.count("CWE-502"), 3)

    def test_deserialization_negative_controls(self):
        code = """
from flask import request
import yaml
import json
import pickle

def safe_yaml():
    raw = request.args.get("data")
    # yaml.safe_load is safe against code execution
    return yaml.safe_load(raw)

def safe_json():
    raw = request.args.get("data")
    # json.loads is safe
    return json.loads(raw)

def safe_pickle_dumps():
    obj = {"user": request.args.get("name")}
    # pickle.dumps is serialization, not deserialization
    return pickle.dumps(obj)

def constant_pickle():
    # Constant byte literals must not trigger
    return pickle.loads(b"I42\\n.")
"""
        findings = analyze(code)
        self.assertEqual(findings, [])


class TestReceiverTaintPropagation(unittest.TestCase):
    """Verify taint propagation across string, bytes, and primitive receiver method calls."""

    def test_string_primitive_methods_preserve_taint(self):
        methods = [
            "s.strip()", "s.lstrip()", "s.rstrip()", "s.lower()", "s.upper()",
            "s.title()", "s.capitalize()", "s.encode('utf-8')", "s.replace('a', 'b')",
        ]
        for expr in methods:
            code = f"""
from flask import request
import os

def handler():
    s = request.args.get("cmd")
    transformed = {expr}
    os.system(transformed)
"""
            findings = analyze(code)
            self.assertEqual(
                [f.cwe for f in findings], ["CWE-78"],
                f"Failed to propagate taint through {expr}"
            )


class TestIncrementalAnalyzerAndFingerprinting(unittest.TestCase):
    """Verify incremental cache invalidation and analysis fingerprint integrity."""

    def test_fingerprint_includes_builtin_and_overlay_models(self):
        fp1 = AnalysisFingerprint.compute(schema_version=1)
        self.assertTrue(len(fp1.builtin_models_digest) > 0)
        self.assertEqual(fp1.overlay_models_digest, "unset")

        with tempfile.TemporaryDirectory() as td:
            models_dir = Path(td) / "custom_models"
            models_dir.mkdir()
            (models_dir / "test.yaml").write_text("name: custom\nversion: '1.0'\n")

            fp2 = AnalysisFingerprint.compute(schema_version=1, models_dir=str(models_dir))
            self.assertNotEqual(fp2.overlay_models_digest, "unset")
            self.assertNotEqual(fp1.cache_key(), fp2.cache_key())

    def test_fingerprint_invalidates_on_model_content_change(self):
        with tempfile.TemporaryDirectory() as td:
            models_dir = Path(td) / "custom_models"
            models_dir.mkdir()
            pack_file = models_dir / "custom.yaml"
            pack_file.write_text("name: custom\nversion: '1.0'\n")

            fp1 = AnalysisFingerprint.compute(schema_version=1, models_dir=str(models_dir))
            key1 = fp1.cache_key()

            # Mutate pack file
            pack_file.write_text("name: custom\nversion: '1.1'\n")
            fp2 = AnalysisFingerprint.compute(schema_version=1, models_dir=str(models_dir))
            key2 = fp2.cache_key()

            self.assertNotEqual(key1, key2)

    def test_fingerprint_invalidates_on_model_rename(self):
        with tempfile.TemporaryDirectory() as td:
            models_dir = Path(td) / "custom_models"
            models_dir.mkdir()
            file1 = models_dir / "pack_a.yaml"
            file1.write_text("name: custom\nversion: '1.0'\n")

            fp1 = AnalysisFingerprint.compute(schema_version=1, models_dir=str(models_dir))
            key1 = fp1.cache_key()

            # Rename file with same content
            file1.rename(models_dir / "pack_b.yaml")
            fp2 = AnalysisFingerprint.compute(schema_version=1, models_dir=str(models_dir))
            key2 = fp2.cache_key()

            self.assertNotEqual(key1, key2)

    def test_incremental_analyzer_repository_cache_hit_and_miss(self):
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "repo"
            repo_dir.mkdir()
            app_file = repo_dir / "app.py"
            app_file.write_text("""
from flask import request
import pickle

def handler():
    data = request.args.get("data")
    return pickle.loads(data)
""")
            analyzer = IncrementalAnalyzer()
            res1 = analyzer.analyze_repository(str(repo_dir))
            self.assertEqual(res1.stats["mode"], "full")
            self.assertIn("CWE-502", {f.cwe for f in res1.findings})

            # Second run with no changes must hit cache
            res2 = analyzer.analyze_repository(str(repo_dir))
            self.assertEqual(res2.stats["mode"], "cache-hit")
            self.assertIn("CWE-502", {f.cwe for f in res2.findings})

            # Modify source file -> incremental / re-analysis
            app_file.write_text("""
from flask import request
import json

def handler():
    data = request.args.get("data")
    return json.loads(data)
""")
            res3 = analyzer.analyze_repository(str(repo_dir))
            self.assertIn(res3.stats["mode"], ("incremental", "full"))
            self.assertEqual([f.cwe for f in res3.findings], [])


class TestE5SandboxHardening(unittest.TestCase):
    """Validation tests for E5 sandbox behavior and fail-closed safety."""

    ORIG_CODE = """
import os

def ping(host):
    os.system("ping -c 1 " + host)
"""

    GOOD_PATCH = """
import os
import shlex

def ping(host):
    os.system("ping -c 1 " + shlex.quote(host))
"""

    BROKEN_PATCH = """
import os

def ping(host):
    return None
"""

    def test_e5_accepts_neutralized_patch(self):
        pipeline = PatchVerificationPipeline(
            engine_factory=lambda: CrossModuleTaintEngine(assume_params_tainted=True)
        )
        report = pipeline.verify(
            self.ORIG_CODE, self.GOOD_PATCH,
            cwe="CWE-78", line=5, file_path="ping.py"
        )
        self.assertTrue(report.accepted, report.to_dict())
        self.assertEqual(report.layer(E5).status, PASS)

    def test_e5_rejects_broken_patch(self):
        pipeline = PatchVerificationPipeline(
            engine_factory=lambda: CrossModuleTaintEngine(assume_params_tainted=True)
        )
        report = pipeline.verify(
            self.ORIG_CODE, self.BROKEN_PATCH,
            cwe="CWE-78", line=5, file_path="ping.py"
        )
        self.assertFalse(report.accepted, report.to_dict())
        self.assertEqual(report.layer(E5).status, FAIL)

    def test_e5_sandbox_profile_structure(self):
        pipeline = PatchVerificationPipeline()
        profile = pipeline.sandbox_profile()
        self.assertIn("container", profile)
        self.assertIn("rlimits", profile)
        self.assertGreater(profile["rlimits"]["cpu_seconds"], 0)
        self.assertGreater(profile["rlimits"]["address_space_bytes"], 0)
        self.assertTrue(profile["env_scrubbed"])

    def test_e5_rejects_timeout_infinite_loop_patch(self):
        hang_patch = """
import os
import shlex

def ping(host):
    while True:
        pass
    os.system("ping -c 1 " + shlex.quote(host))
"""
        pipeline = PatchVerificationPipeline(
            engine_factory=lambda: CrossModuleTaintEngine(assume_params_tainted=True),
            timeout=2,
        )
        report = pipeline.verify(
            self.ORIG_CODE, hang_patch,
            cwe="CWE-78", line=5, file_path="ping.py"
        )
        self.assertFalse(report.accepted)
        self.assertEqual(report.stopped_at, E5)
        self.assertEqual(report.layer(E5).status, FAIL)


class TestDefusedXmlAndSafeLibraries(unittest.TestCase):
    """Negative control tests for standard safe XML / template / serializer libraries."""

    def test_defusedxml_parsers_are_not_flagged(self):
        code = """
from flask import request
import defusedxml.lxml as dlxml
import defusedxml.minidom as dminidom
import defusedxml.ElementTree as dET

def parse_safely():
    data = request.args.get("xml")
    r1 = dlxml.fromstring(data)
    r2 = dminidom.parseString(data)
    r3 = dET.fromstring(data)
    return (r1, r2, r3)
"""
        findings = analyze(code)
        self.assertEqual(findings, [])

    def test_safe_serializers_and_loaders(self):
        code = """
from flask import request
import pandas
import jsonpickle
import torch

def safe_data_ops():
    p = request.args.get("p")
    df = pandas.read_csv(p)
    enc = jsonpickle.encode({"data": p})
    torch.save(enc, "output.pt")
    return df
"""
        findings = analyze(code)
        self.assertEqual(findings, [])


class TestBoundMethodAndDynamicDispatch(unittest.TestCase):
    """Validation of bound method aliases and dynamic getattr sink dispatch."""

    def test_bound_method_alias_ssti(self):
        code = """
from flask import request
import jinja2

def render_bound():
    t = request.args.get("tpl")
    env = jinja2.Environment()
    fn = env.from_string
    return fn(t).render()
"""
        findings = analyze(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-94"])
        self.assertEqual(findings[0].sink_node.symbol_name, "jinja2.Environment.from_string")

    def test_getattr_method_alias_ssti(self):
        code = """
from flask import request
import jinja2

def render_getattr():
    t = request.args.get("tpl")
    env = jinja2.Environment()
    fn = getattr(env, "from_string")
    return fn(t).render()
"""
        findings = analyze(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-94"])

    def test_user_class_method_alias_propagation(self):
        code = """
from flask import request
import os

class Executor:
    def run_cmd(self, cmd):
        os.system(cmd)

def handle():
    c = request.args.get("c")
    ex = Executor()
    fn = ex.run_cmd
    return fn(c)
"""
        findings = analyze(code)
        self.assertEqual([f.cwe for f in findings], ["CWE-78"])


if __name__ == "__main__":
    unittest.main()

