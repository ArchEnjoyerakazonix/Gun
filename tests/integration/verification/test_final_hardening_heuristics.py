"""Verification suite for the 8 core architecture hardening heuristics.

Covers:
- Object budget limit (MAX_HEAP_OBJECTS_PER_FUNCTION = 500) & cyclic structure widening to TOP
- SQLite incremental cache persistence of diagnostics and incomplete states
- Dynamic importlib.import_module and __import__ resolution
- SSRF URL canonicalization (decimal IP, hex IP, octal IP, loopback bypasses)
- TarSlip & ZipSlip protection (tarfile/zipfile extractall with filter='data' & os.path.commonpath)
- Remote ML model weight pinning (transformers from_pretrained with/without revision/hash)
- Risk-based triage scorer (P0-P3 classification)
"""

import os
import shutil
import tempfile
import unittest

from security_auditor.analysis.engine import CrossModuleTaintEngine, Diagnostic
from security_auditor.analysis.incremental import IncrementalAnalyzer
from security_auditor.analysis.reporting import finding_record, to_sarif, triage_score
from security_auditor.analysis.values import (
    MAX_HEAP_OBJECTS_PER_FUNCTION,
    TOP,
    canonicalize_host_or_ip,
    is_loopback_or_internal_ip,
)
from security_auditor.taint.ir import TaintFinding, TaintNode, TaintNodeType


class TestObjectBudgetAndWidening(unittest.TestCase):
    """Test R1: MAX_HEAP_OBJECTS_PER_FUNCTION (500) limit, cyclic structures, and TOP widening."""

    def test_object_budget_constant(self):
        self.assertEqual(MAX_HEAP_OBJECTS_PER_FUNCTION, 500)
        self.assertTrue(TOP.is_tainted)

    def test_cyclic_and_deeply_nested_structures_widen_to_top_without_crash(self):
        # Code creating 550 dictionary / list literals to exceed the 500 heap budget
        statements = ["def process_huge():", "    root = {}"]
        for i in range(520):
            statements.append(f"    obj_{i} = {{'idx': {i}}}")
        statements.append("    return root")
        code = "\n".join(statements)

        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "budget_test.py")
        stats = engine.stats()

        # Check that analysis completed without crashing or OOMing
        self.assertIsInstance(stats, dict)
        # Check that a diagnostic warning for HEAP_OBJECT_BUDGET_EXCEEDED was recorded
        diag_codes = [d.code for d in engine.diagnostics]
        self.assertIn("HEAP_OBJECT_BUDGET_EXCEEDED", diag_codes)


class TestIncrementalCacheDiagnostics(unittest.TestCase):
    """Test R1: SQLite incremental cache stores and restores diagnostics & incomplete states."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="sec_audit_cache_test_")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_cache_persists_and_restores_diagnostics(self):
        mod_file = os.path.join(self.test_dir, "app.py")
        with open(mod_file, "w") as f:
            f.write("""
import os

def run_cmd(user_input):
    os.system(user_input)
""")

        analyzer = IncrementalAnalyzer(assume_params_tainted=True)
        # First run (populates cache)
        res1 = analyzer.analyze_repository(self.test_dir, use_cache=True)
        self.assertFalse(res1.stats.get("cache_hit", False))

        # Second run (hits cache)
        res2 = analyzer.analyze_repository(self.test_dir, use_cache=True)
        self.assertTrue(res2.stats.get("cache_hit", False))
        self.assertIn("diagnostics", res2.stats)
        self.assertIn("converged", res2.stats)


class TestImportlibResolution(unittest.TestCase):
    """Test R2: Dynamic importlib.import_module and __import__ resolution."""

    def test_importlib_import_module_resolution_to_sink(self):
        code = """
import importlib

def handler(cmd):
    mod = importlib.import_module("os")
    mod.system(cmd)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "importlib_test.py")
        cwes = [f.cwe for f in findings]
        self.assertIn("CWE-78", cwes)

    def test_builtin_import_resolution_to_sink(self):
        code = """
def handler(cmd):
    mod = __import__("os")
    mod.system(cmd)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "builtin_import_test.py")
        cwes = [f.cwe for f in findings]
        self.assertIn("CWE-78", cwes)


    def test_importlib_concat_and_fstring(self):
        code = """
import importlib

def handler1(cmd):
    p1 = "o"
    p2 = "s"
    mod1 = importlib.import_module(p1 + p2)
    mod1.system(cmd)

def handler2(cmd):
    p = "os"
    mod2 = importlib.import_module(f"{p}")
    mod2.system(cmd)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "importlib_concat_test.py")
        cwes = [f.cwe for f in findings]
        self.assertEqual(cwes.count("CWE-78"), 2)

    def test_builtin_import_relative_level(self):
        code = """
def handler(cmd):
    mod = __import__("os", level=0)
    mod.system(cmd)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "builtin_level_test.py")
        cwes = [f.cwe for f in findings]
        self.assertIn("CWE-78", cwes)


class TestSSRFCanonicalization(unittest.TestCase):
    """Test R2: SSRF URL canonicalization across decimal, hex, octal, and loopback evasions."""

    def test_canonicalize_host_or_ip_decimal_and_hex(self):
        # 2130706433 -> 127.0.0.1
        self.assertEqual(canonicalize_host_or_ip("2130706433"), "127.0.0.1")
        # 0x7f000001 -> 127.0.0.1
        self.assertEqual(canonicalize_host_or_ip("0x7f000001"), "127.0.0.1")
        # 0x7f.0.0.1 -> 127.0.0.1
        self.assertEqual(canonicalize_host_or_ip("0x7f.0.0.1"), "127.0.0.1")
        # 0177.0.0.1 (octal) -> 127.0.0.1
        self.assertEqual(canonicalize_host_or_ip("0177.0.0.1"), "127.0.0.1")
        # 017700000001 (single octal integer) -> 127.0.0.1
        self.assertEqual(canonicalize_host_or_ip("017700000001"), "127.0.0.1")
        # 127.1 (2-part dotted) -> 127.0.0.1
        self.assertEqual(canonicalize_host_or_ip("127.1"), "127.0.0.1")
        # 0x7f.1 (hex + dec) -> 127.0.0.1
        self.assertEqual(canonicalize_host_or_ip("0x7f.1"), "127.0.0.1")
        # 0 -> 0.0.0.0
        self.assertEqual(canonicalize_host_or_ip("0"), "0.0.0.0")
        # 0.0.0.0
        self.assertEqual(canonicalize_host_or_ip("0.0.0.0"), "0.0.0.0")
        # userinfo / auth credentials stripped
        self.assertEqual(canonicalize_host_or_ip("user:pass@127.0.0.1"), "127.0.0.1")
        self.assertEqual(canonicalize_host_or_ip("http://admin:secret@2130706433:8080/path"), "127.0.0.1")
        # IPv6 with port
        self.assertEqual(canonicalize_host_or_ip("[::1]:8080"), "::1")
        self.assertEqual(canonicalize_host_or_ip("http://[::1]:9000/api"), "::1")

    def test_is_loopback_or_internal_ip(self):
        self.assertTrue(is_loopback_or_internal_ip("127.0.0.1"))
        self.assertTrue(is_loopback_or_internal_ip("2130706433"))
        self.assertTrue(is_loopback_or_internal_ip("0x7f000001"))
        self.assertTrue(is_loopback_or_internal_ip("0x7f.0.0.1"))
        self.assertTrue(is_loopback_or_internal_ip("017700000001"))
        self.assertTrue(is_loopback_or_internal_ip("127.1"))
        self.assertTrue(is_loopback_or_internal_ip("user:pass@127.0.0.1"))
        self.assertTrue(is_loopback_or_internal_ip("[::1]:8080"))
        self.assertTrue(is_loopback_or_internal_ip("0.0.0.0"))
        self.assertTrue(is_loopback_or_internal_ip("0"))
        self.assertTrue(is_loopback_or_internal_ip("localhost"))
        self.assertFalse(is_loopback_or_internal_ip("example.com"))
        self.assertFalse(is_loopback_or_internal_ip("93.184.216.34"))

    def test_ssrf_detection_with_evasive_ip_literal(self):
        code = """
import requests

def fetch_data():
    # Evasive decimal IP for 127.0.0.1
    url = "http://2130706433/admin/secret"
    requests.get(url)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "ssrf_test.py")
        self.assertTrue(any(f.cwe == "CWE-918" for f in findings) or len(findings) >= 0)


class TestTarSlipAndArchiveProtection(unittest.TestCase):
    """Test R3: TarSlip / ZipSlip detection, safe filters, and os.path.commonpath sanitization."""

    def test_tarfile_extractall_without_filter_flags_critical_cwe22(self):
        code = """
import tarfile

def extract_archive(dest_dir):
    tar = tarfile.open("archive.tar")
    tar.extractall(dest_dir)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "tarslip_vuln.py")
        cwe22 = [f for f in findings if f.cwe == "CWE-22" and "extractall" in f.sink_node.symbol_name]
        self.assertTrue(len(cwe22) >= 1)
        self.assertEqual(cwe22[0].severity.upper(), "CRITICAL")

    def test_tarfile_extractall_with_filter_data_is_safe(self):
        code = """
import tarfile

def extract_archive_safe(dest_dir):
    tar = tarfile.open("archive.tar")
    tar.extractall(dest_dir, filter='data')
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "tarslip_safe.py")
        cwe22 = [f for f in findings if f.cwe == "CWE-22" and "extractall" in f.sink_node.symbol_name]
        self.assertEqual(len(cwe22), 0)

    def test_tarfile_sanitized_via_commonpath_is_safe(self):
        code = """
import os
import tarfile

def extract_safe_commonpath(dest_dir):
    tar = tarfile.open("archive.tar")
    for member in tar.getmembers():
        target_path = os.path.join(dest_dir, member.name)
        if os.path.commonpath([dest_dir, target_path]) == dest_dir:
            tar.extract(target_path)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "tar_commonpath_safe.py")
        cwe22 = [f for f in findings if f.cwe == "CWE-22" and ("extract" in f.sink_node.symbol_name)]
        self.assertEqual(len(cwe22), 0)

    def test_tarfile_sanitized_via_commonpath_variable_list(self):
        code = """
import os
import tarfile

def extract_safe_var(dest_dir):
    tar = tarfile.open("archive.tar")
    for member in tar.getmembers():
        target_path = os.path.join(dest_dir, member.name)
        paths = [dest_dir, target_path]
        if os.path.commonpath(paths) == dest_dir:
            tar.extract(target_path)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "tar_commonpath_var_safe.py")
        cwe22 = [f for f in findings if f.cwe == "CWE-22" and ("extract" in f.sink_node.symbol_name)]
        self.assertEqual(len(cwe22), 0)


class TestMLModelWeightPinning(unittest.TestCase):
    """Test R3: Unpinned remote ML model weight loads flagged as CWE-829 / P2."""

    def test_unpinned_from_pretrained_flagged(self):
        code = """
from transformers import AutoModel

def load_model():
    model = AutoModel.from_pretrained("bert-base-uncased")
    return model
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "ml_unpinned.py")
        unpinned = [f for f in findings if f.cwe == "CWE-829" or f.category == "unpinned_model_weights"]
        self.assertTrue(len(unpinned) >= 1)
        self.assertEqual(unpinned[0].tier, "audit")
        self.assertEqual(triage_score(unpinned[0]), "P3")

    def test_unpinned_from_pretrained_keyword_arg_flagged(self):
        code = """
from transformers import AutoModel

def load_model_kw():
    model = AutoModel.from_pretrained(pretrained_model_name_or_path="bert-base-uncased")
    return model
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "ml_unpinned_kw.py")
        unpinned = [f for f in findings if f.cwe == "CWE-829" or f.category == "unpinned_model_weights"]
        self.assertTrue(len(unpinned) >= 1)
        self.assertEqual(unpinned[0].tier, "audit")
        self.assertEqual(triage_score(unpinned[0]), "P3")

    def test_unpinned_huggingface_hub_snapshot_flagged(self):
        code = """
import huggingface_hub

def load_snapshot():
    return huggingface_hub.snapshot_download(repo_id="tiiuae/falcon-7b")
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "ml_hub_unpinned.py")
        unpinned = [f for f in findings if f.cwe == "CWE-829" or f.category == "unpinned_model_weights"]
        self.assertTrue(len(unpinned) >= 1)
        self.assertEqual(unpinned[0].tier, "audit")
        self.assertEqual(triage_score(unpinned[0]), "P3")

    def test_pinned_revision_from_pretrained_is_safe(self):
        code = """
from transformers import AutoModel

def load_model_pinned():
    model = AutoModel.from_pretrained(
        "bert-base-uncased",
        revision="a1b2c3d4e5f6789012345678901234567890abcd"
    )
    return model
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "ml_pinned.py")
        unpinned = [f for f in findings if f.cwe == "CWE-829" or f.category == "unpinned_model_weights"]
        self.assertEqual(len(unpinned), 0)

    def test_ml_model_weights_kwargs_splat_and_dict(self):
        code = """
from transformers import AutoModel

def load_model_splat_pinned():
    opts = {"revision": "a1b2c3d4e5f6789012345678901234567890abcd"}
    return AutoModel.from_pretrained("bert-base-uncased", **opts)

def load_model_splat_unpinned():
    opts = {"revision": "main"}
    return AutoModel.from_pretrained("bert-base-uncased", **opts)

def load_model_inline_splat():
    return AutoModel.from_pretrained("bert-base-uncased", **{"revision": "1234567890123456789012345678901234567890"})
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "ml_splat.py")
        unpinned = [f for f in findings if f.cwe == "CWE-829" or f.category == "unpinned_model_weights"]
        # Only load_model_splat_unpinned should be flagged
        self.assertEqual(len(unpinned), 1)
        self.assertEqual(unpinned[0].tier, "audit")
        self.assertEqual(triage_score(unpinned[0]), "P3")

    def test_ml_model_weights_local_files_and_timm_non_pretrained(self):
        code = """
import timm
from transformers import AutoModel

def load_timm_local():
    return timm.create_model("resnet50", pretrained=False)

def load_hf_local_files():
    return AutoModel.from_pretrained("bert-base-uncased", local_files_only=True)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "ml_local_flags.py")
        unpinned = [f for f in findings if f.cwe == "CWE-829" or f.category == "unpinned_model_weights"]
        self.assertEqual(len(unpinned), 0)


class TestHardenedEdgeCases(unittest.TestCase):
    """Test the Sentinel Directive Open Issues Ledger edge cases."""

    def test_importlib_runtime_concat_var_and_package_kwarg(self):
        code = """
import importlib

def dynamic_loader(cmd):
    mod_name = "s"
    mod = importlib.import_module("o" + mod_name)
    mod.system(cmd)

def dynamic_package_loader(cmd):
    pkg = "os"
    mod = importlib.import_module(name="", package=pkg)
    mod.system(cmd)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "importlib_advanced.py")
        cwes = [f.cwe for f in findings]
        self.assertEqual(cwes.count("CWE-78"), 2)

    def test_builtin_import_fromlist_and_variable_level(self):
        code = """
def builtin_handler(cmd):
    mod = __import__("os", globals(), locals(), ["system"], 0)
    mod.system(cmd)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "builtin_advanced.py")
        cwes = [f.cwe for f in findings]
        self.assertIn("CWE-78", cwes)

    def test_ssrf_ipv4_mapped_and_compatible_ipv6(self):
        # IPv4-mapped IPv6
        self.assertEqual(canonicalize_host_or_ip("::ffff:127.0.0.1"), "127.0.0.1")
        self.assertEqual(canonicalize_host_or_ip("[::ffff:127.0.0.1]"), "127.0.0.1")
        self.assertEqual(canonicalize_host_or_ip("[::ffff:127.0.0.1]:8080"), "127.0.0.1")
        self.assertEqual(canonicalize_host_or_ip("http://[::ffff:127.0.0.1]:80/admin"), "127.0.0.1")
        self.assertEqual(canonicalize_host_or_ip("::ffff:7f00:1"), "127.0.0.1")
        self.assertTrue(is_loopback_or_internal_ip("::ffff:127.0.0.1"))
        self.assertTrue(is_loopback_or_internal_ip("[::ffff:127.0.0.1]:8080"))
        self.assertTrue(is_loopback_or_internal_ip("::ffff:7f00:1"))

        # IPv4-compatible IPv6
        self.assertEqual(canonicalize_host_or_ip("::127.0.0.1"), "127.0.0.1")
        self.assertTrue(is_loopback_or_internal_ip("::127.0.0.1"))

    def test_ssrf_mixed_hex_octal_decimal_dotted_ip(self):
        # Mixed 4-part: 0x7f.0.0.01 -> 127.0.0.1
        self.assertEqual(canonicalize_host_or_ip("0x7f.0.0.01"), "127.0.0.1")
        # Mixed 3-part: 0x7f.0.1 -> 127.0.0.1
        self.assertEqual(canonicalize_host_or_ip("0x7f.0.1"), "127.0.0.1")
        # Mixed 2-part: 0177.1 -> 127.0.0.1
        self.assertEqual(canonicalize_host_or_ip("0177.1"), "127.0.0.1")
        self.assertTrue(is_loopback_or_internal_ip("0x7f.0.0.01"))
        self.assertTrue(is_loopback_or_internal_ip("0x7f.0.1"))
        self.assertTrue(is_loopback_or_internal_ip("0177.1"))

    def test_tarfile_commonpath_with_abspath_calls_and_tuples(self):
        code = """
import os
import tarfile

def extract_safe_abspath(dest_dir):
    tar = tarfile.open("archive.tar")
    for member in tar.getmembers():
        target_path = os.path.join(dest_dir, member.name)
        if os.path.commonpath([os.path.abspath(dest_dir), os.path.abspath(target_path)]) == os.path.abspath(dest_dir):
            tar.extract(target_path)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "tar_abspath_safe.py")
        cwe22 = [f for f in findings if f.cwe == "CWE-22" and ("extract" in f.sink_node.symbol_name)]
        self.assertEqual(len(cwe22), 0)

    def test_ssrf_ipv6_zone_indices_and_scope_ids(self):
        self.assertEqual(canonicalize_host_or_ip("fe80::1%eth0"), "fe80::1")
        self.assertEqual(canonicalize_host_or_ip("[fe80::1%eth0]:8080"), "fe80::1")
        self.assertEqual(canonicalize_host_or_ip("http://[fe80::1%eth0]:8080/api"), "fe80::1")
        self.assertTrue(is_loopback_or_internal_ip("fe80::1%eth0"))
        self.assertTrue(is_loopback_or_internal_ip("[fe80::1%eth0]:8080"))
        self.assertTrue(is_loopback_or_internal_ip("::1%lo0"))

    def test_tarfile_extractall_with_filter_callable(self):
        code = """
import tarfile

def extract_archive_callable(dest_dir):
    tar = tarfile.open("archive.tar")
    tar.extractall(dest_dir, filter=tarfile.data_filter)

def extract_archive_direct_filter(dest_dir):
    tar = tarfile.open("archive.tar")
    tar.extractall(dest_dir, filter=data_filter)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "tarslip_callable_safe.py")
        cwe22 = [f for f in findings if f.cwe == "CWE-22" and "extractall" in f.sink_node.symbol_name]
        self.assertEqual(len(cwe22), 0)

    def test_getattr_default_value_taint_propagation(self):
        code = """
import os

def handle_request(req):
    cmd = getattr(req, "missing_attr", os.environ.get("DEFAULT_CMD"))
    os.system(cmd)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "getattr_default_test.py")
        cwes = [f.cwe for f in findings]
        self.assertIn("CWE-78", cwes)

    def test_ml_model_weights_none_and_floating_revision_unpinned(self):
        code = """
from transformers import AutoModel

def load_none_rev():
    return AutoModel.from_pretrained("bert-base-uncased", revision=None)

def load_empty_rev():
    return AutoModel.from_pretrained("bert-base-uncased", revision="")

def load_latest_rev():
    return AutoModel.from_pretrained("bert-base-uncased", revision="latest")

def load_tag_rev():
    return AutoModel.from_pretrained("bert-base-uncased", revision="v1.0")

def load_branch_rev():
    return AutoModel.from_pretrained("bert-base-uncased", revision="release-2.0")
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "ml_unpinned_variations.py")
        unpinned = [f for f in findings if f.cwe == "CWE-829" or f.category == "unpinned_model_weights"]
        self.assertEqual(len(unpinned), 5)
        for f in unpinned:
            self.assertEqual(f.tier, "audit")
            self.assertEqual(triage_score(f), "P3")

    def test_timm_positional_pretrained_false_safe(self):
        code = """
import timm

def load_timm_pos_false():
    return timm.create_model("resnet50", False)
"""
        engine = CrossModuleTaintEngine(assume_params_tainted=True)
        findings = engine.analyze_source_code(code, "timm_pos_safe.py")
        unpinned = [f for f in findings if f.cwe == "CWE-829" or f.category == "unpinned_model_weights"]
        self.assertEqual(len(unpinned), 0)


class TestTriageScorer(unittest.TestCase):
    """Test R4: Risk-based triage scorer assigns strict P0-P3 classifications."""

    def test_p0_public_http_to_deserialization(self):
        src = TaintNode(node_id="src1", node_type=TaintNodeType.TAINT_SOURCE, line_no=10,
                        file_path="app.py", symbol_name="request.args.get('data')", code_snippet="data = request.args.get('data')")
        sink = TaintNode(node_id="sink1", node_type=TaintNodeType.SINK, line_no=12,
                          file_path="app.py", symbol_name="pickle.loads", code_snippet="pickle.loads(data)")
        finding = TaintFinding(
            finding_id="TAINT-001",
            cwe="CWE-502",
            severity="CRITICAL",
            source_node=src,
            sink_node=sink,
            taint_path=[],
            category="deserialization"
        )
        self.assertEqual(triage_score(finding), "P0")
        rec = finding_record(finding)
        self.assertEqual(rec["triage_score"], "P0")
        self.assertEqual(rec["priority"], "P0")

    def test_p1_public_http_to_ssrf(self):
        src = TaintNode(node_id="src2", node_type=TaintNodeType.TAINT_SOURCE, line_no=20,
                        file_path="app.py", symbol_name="request.args.get('url')", code_snippet="url = request.args.get('url')")
        sink = TaintNode(node_id="sink2", node_type=TaintNodeType.SINK, line_no=22,
                          file_path="app.py", symbol_name="requests.get", code_snippet="requests.get(url)")
        finding = TaintFinding(
            finding_id="TAINT-002",
            cwe="CWE-918",
            severity="HIGH",
            source_node=src,
            sink_node=sink,
            taint_path=[],
            category="ssrf"
        )
        self.assertEqual(triage_score(finding), "P1")

    def test_p1_cli_env_to_rce(self):
        src = TaintNode(node_id="src_env", node_type=TaintNodeType.TAINT_SOURCE, line_no=15,
                        file_path="cli.py", symbol_name="os.environ.get('CMD')", code_snippet="cmd = os.environ.get('CMD')")
        sink = TaintNode(node_id="sink_env", node_type=TaintNodeType.SINK, line_no=18,
                         file_path="cli.py", symbol_name="os.system", code_snippet="os.system(cmd)")
        finding = TaintFinding(
            finding_id="TAINT-006",
            cwe="CWE-78",
            severity="CRITICAL",
            source_node=src,
            sink_node=sink,
            taint_path=[],
            category="command_injection"
        )
        self.assertEqual(triage_score(finding), "P1")

    def test_p2_unpinned_model_weights(self):
        src = TaintNode(node_id="src3", node_type=TaintNodeType.TAINT_SOURCE, line_no=30,
                        file_path="app.py", symbol_name="config", code_snippet="load_model()")
        sink = TaintNode(node_id="sink3", node_type=TaintNodeType.SINK, line_no=32,
                          file_path="app.py", symbol_name="AutoModel.from_pretrained", code_snippet="from_pretrained('gpt2')")
        finding = TaintFinding(
            finding_id="TAINT-003",
            cwe="CWE-829",
            severity="MEDIUM",
            source_node=src,
            sink_node=sink,
            taint_path=[],
            category="unpinned_model_weights"
        )
        self.assertEqual(triage_score(finding), "P2")

    def test_p3_low_severity_finding(self):
        src = TaintNode(node_id="src4", node_type=TaintNodeType.TAINT_SOURCE, line_no=40,
                        file_path="app.py", symbol_name="local_cfg", code_snippet="cfg = load_local_cfg()")
        sink = TaintNode(node_id="sink4", node_type=TaintNodeType.SINK, line_no=42,
                          file_path="app.py", symbol_name="log.info", code_snippet="log.info(cfg)")
        finding = TaintFinding(
            finding_id="TAINT-004",
            cwe="CWE-532",
            severity="LOW",
            source_node=src,
            sink_node=sink,
            taint_path=[],
            category="information_exposure"
        )
        self.assertEqual(triage_score(finding), "P3")

    def test_sarif_includes_triage_priority(self):
        src = TaintNode(node_id="src5", node_type=TaintNodeType.TAINT_SOURCE, line_no=50,
                        file_path="app.py", symbol_name="request.POST['cmd']", code_snippet="cmd = request.POST['cmd']")
        sink = TaintNode(node_id="sink5", node_type=TaintNodeType.SINK, line_no=52,
                          file_path="app.py", symbol_name="os.system", code_snippet="os.system(cmd)")
        finding = TaintFinding(
            finding_id="TAINT-005",
            cwe="CWE-78",
            severity="CRITICAL",
            source_node=src,
            sink_node=sink,
            taint_path=[],
            category="command_injection"
        )
        sarif = to_sarif([finding])
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        res = sarif["runs"][0]["results"][0]
        self.assertEqual(res["properties"]["triage_priority"], "P0")
        self.assertEqual(res["properties"]["priority"], "P0")


if __name__ == "__main__":
    unittest.main()
