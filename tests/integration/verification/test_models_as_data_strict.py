"""P0.1 Strict Hardening Test Suite for Models-as-Data Architecture (#16).

Verifies strict schema validation, capability suppression, keyword guards,
propagator argument selection, CLI --models-dir, and multi-engine instance isolation.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import yaml
from typing import List

from security_auditor.analysis.models_schema import SchemaValidationError
from security_auditor.analysis.models_loader import ModelRegistry, create_default_registry
from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.frameworks import FrameworkSummaryRegistry


REPO_ROOT = str(__import__("pathlib").Path(__file__).resolve().parents[3])


def run_analysis(code: str, custom_registry: ModelRegistry = None, disable_legacy_tables: bool = False) -> List[str]:
    frameworks = FrameworkSummaryRegistry(registry=custom_registry, disable_legacy_tables=disable_legacy_tables) if custom_registry or disable_legacy_tables else None
    engine = CrossModuleTaintEngine(assume_params_tainted=False, frameworks=frameworks, disable_legacy_tables=disable_legacy_tables)
    findings = engine.analyze_source_code(code)
    return [f.cwe for f in findings]


class TestStrictSchemaValidation(unittest.TestCase):
    """Verify that invalid model packs are rejected with SchemaValidationError."""

    def setUp(self):
        self.reg = ModelRegistry()

    def test_missing_required_name(self):
        with self.assertRaises(SchemaValidationError):
            self.reg.load_pack_dict({"version": "1.0", "framework": "F1"})

    def test_unknown_top_level_key(self):
        with self.assertRaises(SchemaValidationError):
            self.reg.load_pack_dict({
                "name": "bad_pack",
                "version": "1.0",
                "framework": "F1",
                "unsupported_extra_key": 123
            })

    def test_invalid_cwe_format(self):
        with self.assertRaises(SchemaValidationError):
            self.reg.load_pack_dict({
                "name": "bad_cwe_pack",
                "version": "1.0",
                "framework": "F1",
                "sinks": [{"cwe": "NOT-A-CWE", "fqns": ["corp.sink"]}]
            })

    def test_invalid_severity(self):
        with self.assertRaises(SchemaValidationError):
            self.reg.load_pack_dict({
                "name": "bad_sev_pack",
                "version": "1.0",
                "framework": "F1",
                "sinks": [{"cwe": "CWE-78", "severity": "BANANA", "fqns": ["corp.sink"]}]
            })

    def test_negative_argument_index(self):
        with self.assertRaises(SchemaValidationError):
            self.reg.load_pack_dict({
                "name": "neg_arg_pack",
                "version": "1.0",
                "framework": "F1",
                "sinks": [{"cwe": "CWE-78", "fqns": ["corp.sink"], "dangerous_args": [-1]}]
            })


class TestEngineIntegrationP01(unittest.TestCase):
    """Verify deep engine integration for P0.1 models-as-data features."""

    def test_custom_capability_suppression(self):
        """Verify custom sink with suppress_if_capabilities: [FILE_LIKE] suppresses stream objects."""
        custom_yaml = """
name: custom_storage
version: "1.0.0"
framework: Storage
types:
  corp.io.MemoryBuffer:
    proven_capabilities: [FILE_LIKE]

sinks:
  - cwe: CWE-22
    category: path_traversal
    severity: HIGH
    fqns:
      - corp.storage.write_path
    dangerous_args: [0]
    suppress_if_capabilities: [FILE_LIKE]
"""
        with tempfile.NamedTemporaryFile(suffix=".yaml", mode="w", delete=False) as tf:
            tf.write(custom_yaml)
            tf.flush()
            temp_path = tf.name

        try:
            reg = ModelRegistry()
            reg.load_file(temp_path)

            # Vulnerable case: path string -> CWE-22
            code_vuln = (
                "from corp.storage import write_path\n"
                "def handler(request):\n"
                "    p = request.GET['filepath']\n"
                "    write_path(p)\n"
            )
            self.assertEqual(run_analysis(code_vuln, custom_registry=reg), ["CWE-22"])

            # Safe case: MemoryBuffer (proven FILE_LIKE capability) -> Suppressed
            code_safe = (
                "from corp.storage import write_path\n"
                "from corp.io import MemoryBuffer\n"
                "def handler(request):\n"
                "    buf = MemoryBuffer()\n"
                "    write_path(buf)\n"
            )
            self.assertEqual(run_analysis(code_safe, custom_registry=reg), [])
        finally:
            os.remove(temp_path)

    def test_custom_guard_keyword_arguments(self):
        """Verify custom predicate guard with keyword target and keyword allowlist."""
        custom_yaml = """
name: custom_guard
version: "1.0.0"
framework: GuardLib
predicate_guards:
  - fqn: corp.security.validate_redirect
    constraint: REDIRECT_TARGET_HOST_ALLOWED
    target_arg_pos: 0
    target_kwarg: destination
    allowlist_kwarg: allowlist
"""
        with tempfile.NamedTemporaryFile(suffix=".yaml", mode="w", delete=False) as tf:
            tf.write(custom_yaml)
            tf.flush()
            temp_path = tf.name

        try:
            reg = ModelRegistry()
            reg.load_file(temp_path)

            # Guarded via keyword call -> Safe
            code_safe = (
                "from corp.security import validate_redirect\n"
                "from django.shortcuts import redirect\n"
                "def view(request):\n"
                "    target_url = request.GET['next']\n"
                "    if validate_redirect(destination=target_url, allowlist=['example.com']):\n"
                "        return redirect(target_url)\n"
            )
            self.assertEqual(run_analysis(code_safe, custom_registry=reg), [])

            # Unguarded -> Vulnerable
            code_vuln = (
                "from django.shortcuts import redirect\n"
                "def view(request):\n"
                "    target_url = request.GET['next']\n"
                "    return redirect(target_url)\n"
            )
            self.assertEqual(run_analysis(code_vuln, custom_registry=reg), ["CWE-601"])
        finally:
            os.remove(temp_path)

    def test_propagator_argument_selection(self):
        """Verify propagator propagates taint from specified from_arg only."""
        custom_yaml = """
name: custom_prop
version: "1.0.0"
framework: PropLib
propagators:
  - fqn: corp.utils.wrap_prefix
    from_arg: 0
    to_result: true
"""
        with tempfile.NamedTemporaryFile(suffix=".yaml", mode="w", delete=False) as tf:
            tf.write(custom_yaml)
            tf.flush()
            temp_path = tf.name

        try:
            reg = ModelRegistry()
            reg.load_file(temp_path)

            # Arg 0 is tainted -> Return is tainted -> CWE-78
            code_tainted = (
                "import os\n"
                "from corp.utils import wrap_prefix\n"
                "def handler(request):\n"
                "    cmd = request.GET['cmd']\n"
                "    res = wrap_prefix(cmd, 'clean_second_arg')\n"
                "    os.system(res)\n"
            )
            self.assertEqual(run_analysis(code_tainted, custom_registry=reg), ["CWE-78"])

            # Arg 0 is clean, Arg 1 is tainted -> Return is clean -> No CWE-78
            code_clean = (
                "import os\n"
                "from corp.utils import wrap_prefix\n"
                "def handler(request):\n"
                "    tainted_arg = request.GET['arg']\n"
                "    res = wrap_prefix('safe_constant', tainted_arg)\n"
                "    os.system(res)\n"
            )
            self.assertEqual(run_analysis(code_clean, custom_registry=reg), [])
        finally:
            os.remove(temp_path)

    def test_source_model_entrypoint_annotations(self):
        """Verify SourceModel with entrypoint_annotations and entrypoint_names."""
        custom_yaml = """
name: custom_endpoint
version: "1.0.0"
framework: CustomAPI
types:
  custom.api.Request:
    attributes:
      payload:
        type: str
        source: custom.payload

sources:
  - entrypoint_names: [ctx, api_req]
    entrypoint_annotations: [custom.api.Request]
    mark_kind: custom.api.source
"""
        with tempfile.NamedTemporaryFile(suffix=".yaml", mode="w", delete=False) as tf:
            tf.write(custom_yaml)
            tf.flush()
            temp_path = tf.name

        try:
            reg = ModelRegistry()
            reg.load_file(temp_path)

            code = (
                "import os\n"
                "def api_handler(ctx):\n"
                "    data = ctx.payload\n"
                "    os.system(data)\n"
            )
            self.assertEqual(run_analysis(code, custom_registry=reg), ["CWE-78"])
        finally:
            os.remove(temp_path)

    def test_engine_instance_isolation(self):
        """Verify two independent engine instances with different registries do not contaminate each other."""
        reg1 = ModelRegistry()
        reg1.load_pack_dict({
            "name": "pack1",
            "version": "1.0",
            "framework": "F1",
            "sinks": [{"cwe": "CWE-78", "fqns": ["f1.sink"]}]
        })

        reg2 = ModelRegistry()
        reg2.load_pack_dict({
            "name": "pack2",
            "version": "1.0",
            "framework": "F2",
            "sinks": [{"cwe": "CWE-89", "fqns": ["f2.sink"]}]
        })

        engine1 = CrossModuleTaintEngine(frameworks=FrameworkSummaryRegistry(registry=reg1))
        engine2 = CrossModuleTaintEngine(frameworks=FrameworkSummaryRegistry(registry=reg2))

        # Check engine 1 matches f1.sink only
        sinks1 = [s.cwe for s in engine1.policy.match_sinks("f1.sink")]
        sinks1_f2 = [s.cwe for s in engine1.policy.match_sinks("f2.sink")]
        self.assertEqual(sinks1, ["CWE-78"])
        self.assertEqual(sinks1_f2, [])

        # Check engine 2 matches f2.sink only
        sinks2 = [s.cwe for s in engine2.policy.match_sinks("f2.sink")]
        sinks2_f1 = [s.cwe for s in engine2.policy.match_sinks("f1.sink")]
        self.assertEqual(sinks2, ["CWE-89"])
        self.assertEqual(sinks2_f1, [])

    def test_requires_capabilities_path_like_positive_and_negative(self):
        """Verify requires_capabilities with PATH_LIKE does not crash and enforces capability."""
        custom_yaml = """
name: test_path_req
version: "1.0.0"
framework: PathTest
sinks:
  - cwe: CWE-22
    fqns: [corp.io.read_target]
    dangerous_args: [0]
    requires_capabilities:
      - PATH_LIKE
"""
        with tempfile.NamedTemporaryFile(suffix=".yaml", mode="w", delete=False) as tf:
            tf.write(custom_yaml)
            tf.flush()
            temp_path = tf.name

        try:
            reg = ModelRegistry()
            reg.load_file(temp_path)

            # Positive: argument is a string (proven PATH_LIKE) -> triggers CWE-22
            code_pos = (
                "from corp.io import read_target\n"
                "def handler(request):\n"
                "    p: str = request.GET['p']\n"
                "    read_target(p)\n"
            )
            self.assertEqual(run_analysis(code_pos, custom_registry=reg), ["CWE-22"])

            # Negative: argument is an in-memory stream buffer (not PATH_LIKE) -> suppressed
            code_neg = (
                "from io import BytesIO\n"
                "from corp.io import read_target\n"
                "def handler(request):\n"
                "    stream = BytesIO(request.body)\n"
                "    read_target(stream)\n"
            )
            self.assertEqual(run_analysis(code_neg, custom_registry=reg), [])
        finally:
            os.remove(temp_path)

    def test_suppress_if_capabilities_path_like(self):
        """Verify suppress_if_capabilities with PATH_LIKE does not crash and suppresses correctly."""
        custom_yaml = """
name: test_path_suppress
version: "1.0.0"
framework: PathTest
sinks:
  - cwe: CWE-78
    fqns: [corp.safe_runner.safe_runner_exec]
    dangerous_args: [0]
    suppress_if_capabilities:
      - PATH_LIKE
"""
        with tempfile.NamedTemporaryFile(suffix=".yaml", mode="w", delete=False) as tf:
            tf.write(custom_yaml)
            tf.flush()
            temp_path = tf.name

        try:
            reg = ModelRegistry()
            reg.load_file(temp_path)

            # String input has PATH_LIKE -> suppressed -> no finding
            code_suppressed = (
                "from corp.safe_runner import safe_runner_exec\n"
                "def handler(request):\n"
                "    p: str = request.GET['p']\n"
                "    safe_runner_exec(p)\n"
            )
            self.assertEqual(run_analysis(code_suppressed, custom_registry=reg), [])
        finally:
            os.remove(temp_path)

    def test_pack_replacement_full_deindexing(self):
        """Verify that replacing a pack cleanly removes old types, guards, sources, sanitizers, and propagators."""
        reg = ModelRegistry()

        # Version 1 pack with full surface
        v1_yaml = """
name: dynamic_pkg
version: "1.0.0"
framework: DynPkg
types:
  dyn.SpecialType:
    methods:
      get_data:
        result_type: str
sources:
  - entrypoint_names: [dyn_ctx]
    entrypoint_annotations: [dyn.SpecialType]
    mark_kind: dyn.source
sanitizers:
  - fqn: dyn.sanitize
    clears_cwes: [CWE-78]
propagators:
  - fqn: dyn.wrap
    from_arg: 0
    wrapper_type: dyn.SpecialType
predicate_guards:
  - fqn: dyn.guard_url
    constraint: REDIRECT_TARGET_HOST_ALLOWED
sinks:
  - cwe: CWE-78
    fqns: [dyn.sink1]
    dangerous_args: [0]
"""
        reg.load_pack_dict(yaml.safe_load(v1_yaml))
        self.assertIn("dyn.SpecialType", reg.types)
        self.assertIn("dyn.guard_url", reg.predicate_guards)
        self.assertIn("dyn.sanitize", reg.sanitizers)
        self.assertIn("dyn.wrap", reg.propagators)
        self.assertIn("dyn_ctx", reg.sources_by_entrypoint)
        self.assertEqual(len(reg.sinks), 1)

        # Version 2 pack with different elements (all v1 elements removed)
        v2_yaml = """
name: dynamic_pkg
version: "2.0.0"
framework: DynPkg
sinks:
  - cwe: CWE-89
    fqns: [dyn.sink2]
    dangerous_args: [0]
"""
        reg.load_pack_dict(yaml.safe_load(v2_yaml))

        # Check v1 elements are deindexed
        self.assertNotIn("dyn.SpecialType", reg.types)
        self.assertNotIn("dyn.guard_url", reg.predicate_guards)
        self.assertNotIn("dyn.sanitize", reg.sanitizers)
        self.assertNotIn("dyn.wrap", reg.propagators)
        self.assertNotIn("dyn_ctx", reg.sources_by_entrypoint)
        self.assertEqual(len(reg.sinks), 1)
        self.assertEqual(reg.sinks[0].cwe, "CWE-89")

    def test_registry_only_mode_disables_legacy_tables(self):
        """Verify that disable_legacy_tables=True does not consult hardcoded tables."""
        empty_reg = ModelRegistry()

        code = (
            "import os\n"
            "def handler(request):\n"
            "    os.system(request.GET['c'])\n"
        )
        # In hybrid mode (default), builtins/legacy tables find CWE-78
        findings_hybrid = run_analysis(code, custom_registry=empty_reg, disable_legacy_tables=False)
        self.assertEqual(findings_hybrid, ["CWE-78"])

        # In registry-only mode with empty registry, legacy tables are disabled -> 0 findings
        findings_reg_only = run_analysis(code, custom_registry=empty_reg, disable_legacy_tables=True)
        self.assertEqual(findings_reg_only, [])

    def test_custom_sanitizer_clears_single_cwe_e2e(self):
        """Verify custom sanitizer clears only its declared CWE, leaving others live."""
        custom_yaml = """
name: test_custom_san
version: "1.0.0"
framework: SecFramework
sanitizers:
  - fqn: corp.security.clean_cmd
    clears_cwes: [CWE-78]
"""
        with tempfile.NamedTemporaryFile(suffix=".yaml", mode="w", delete=False) as tf:
            tf.write(custom_yaml)
            tf.flush()
            temp_path = tf.name

        try:
            reg = ModelRegistry()
            reg.load_file(temp_path)

            # Sanitized for CWE-78 -> os.system is safe
            code_cwe78 = (
                "import os\n"
                "from corp.security import clean_cmd\n"
                "def handler(request):\n"
                "    cmd = clean_cmd(request.GET['c'])\n"
                "    os.system(cmd)\n"
            )
            self.assertEqual(run_analysis(code_cwe78, custom_registry=reg), [])

            # Not sanitized for CWE-94 -> eval is still reported
            code_cwe94 = (
                "from corp.security import clean_cmd\n"
                "def handler(request):\n"
                "    cmd = clean_cmd(request.GET['c'])\n"
                "    eval(cmd)\n"
            )
            self.assertEqual(run_analysis(code_cwe94, custom_registry=reg), ["CWE-94"])
        finally:
            os.remove(temp_path)

    def test_cli_models_dir_flag(self):
        """Verify CLI scan.py with --models-dir flag using absolute scan.py path."""
        temp_dir = tempfile.mkdtemp()
        temp_target = tempfile.NamedTemporaryFile(suffix=".py", mode="w", delete=False)
        try:
            custom_yaml = """
name: cli_custom_pack
version: "1.0.0"
framework: CliCustom
sinks:
  - cwe: CWE-78
    fqns: [corp.custom.exec]
    dangerous_args: [0]
"""
            with open(os.path.join(temp_dir, "custom.yaml"), "w") as f:
                f.write(custom_yaml)

            target_code = (
                "from corp.custom import exec\n"
                "def handler(request):\n"
                "    exec(request.GET['c'])\n"
            )
            temp_target.write(target_code)
            temp_target.flush()

            # Run scan.py using absolute path
            scan_py = os.path.join(REPO_ROOT, "scan.py")
            cmd = [
                sys.executable,
                "-m", "security_auditor.scan",
                temp_target.name,
                "--models-dir", temp_dir,
                "--json"
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            self.assertIn("CWE-78", res.stdout)
        finally:
            shutil.rmtree(temp_dir)
            if os.path.exists(temp_target.name):
                os.remove(temp_target.name)


if __name__ == "__main__":
    unittest.main()
