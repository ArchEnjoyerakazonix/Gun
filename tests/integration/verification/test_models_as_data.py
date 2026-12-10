"""Test Suite for Models-as-Data Architecture (#16).

Verifies declarative YAML model packs, custom model registry compilation,
schema validation, and end-to-end taint flow analysis with custom rules.
"""

import os
import shutil
import tempfile
import unittest
from typing import List

from security_auditor.analysis.models_schema import (
    ModelPack, TypeModel, AttributeSpec, MethodSpec, SinkModel,
    SourceModel, PropagatorModel, PredicateGuardModel
)
from security_auditor.analysis.models_loader import ModelRegistry, get_default_registry
from security_auditor.analysis.engine import CrossModuleTaintEngine


def run_analysis(code: str, custom_registry: ModelRegistry = None) -> List[str]:
    engine = CrossModuleTaintEngine(assume_params_tainted=False)
    if custom_registry:
        engine.frameworks.registry = custom_registry
        engine.policy.frameworks = engine.frameworks
    findings = engine.analyze_source_code(code)
    return [f.cwe for f in findings]


class TestModelsAsDataSchema(unittest.TestCase):
    """Verify built-in declarative model pack parsing and indexing."""

    def test_default_registry_loads_builtin_packs(self):
        reg = get_default_registry()
        self.assertIn("django", reg.packs)
        self.assertIn("flask_werkzeug", reg.packs)
        self.assertIn("fastapi_starlette", reg.packs)
        self.assertIn("aiohttp", reg.packs)
        self.assertIn("http_clients", reg.packs)
        self.assertIn("stdlib_file_io", reg.packs)
        self.assertIn("imaging", reg.packs)

    def test_django_types_and_capabilities(self):
        reg = get_default_registry()
        http_req = reg.get_type("django.http.HttpRequest")
        self.assertIsNotNone(http_req)
        self.assertIn("GET", http_req.attributes)
        self.assertIn("FILES", http_req.attributes)
        self.assertEqual(http_req.attributes["FILES"].element_type, "django.core.files.uploadedfile.UploadedFile")

        uploaded_file = reg.get_type("django.core.files.uploadedfile.UploadedFile")
        self.assertIsNotNone(uploaded_file)
        self.assertIn("FILE_LIKE", uploaded_file.proven_capabilities)

    def test_http_clients_argument_roles(self):
        reg = get_default_registry()
        request_sinks = reg.sinks_by_fqn.get("requests.request", [])
        self.assertTrue(any(s.dangerous_args == (1,) for s in request_sinks))

        get_sinks = reg.sinks_by_fqn.get("requests.get", [])
        self.assertTrue(any(s.dangerous_args == (0,) for s in get_sinks))


class TestCustomModelPackLoading(unittest.TestCase):
    """Verify user-defined custom YAML model packs."""

    def test_custom_rpc_client_sink_model(self):
        custom_yaml = """
name: corporate_rpc
version: "1.0.0"
framework: InternalRPC
types:
  corp.client.RPCClient:
    methods:
      execute_remote:
        is_sink: true
        cwe: CWE-78
        dangerous_args: [1]
        dangerous_keywords: [command]

sinks:
  - cwe: CWE-78
    category: command_injection
    severity: HIGH
    fqns:
      - corp.client.execute_raw
    dangerous_args: [0]
"""
        with tempfile.NamedTemporaryFile(suffix=".yaml", mode="w", delete=False) as tf:
            tf.write(custom_yaml)
            tf.flush()
            temp_path = tf.name

        try:
            reg = ModelRegistry()
            pack = reg.load_file(temp_path)
            self.assertIsNotNone(pack)
            self.assertEqual(pack.name, "corporate_rpc")
            self.assertIn("corp.client.RPCClient", reg.types)

            # Test analysis with custom RPC sink
            code = (
                "from corp.client import RPCClient\n"
                "def handler(request):\n"
                "    client = RPCClient()\n"
                "    cmd = request.GET['cmd']\n"
                "    client.execute_remote('auth_token', cmd)\n"
            )
            findings = run_analysis(code, custom_registry=reg)
            self.assertEqual(findings, ["CWE-78"])
        finally:
            os.remove(temp_path)

    def test_custom_source_model(self):
        custom_yaml = """
name: custom_gateway
version: "1.0.0"
framework: Gateway
types:
  gateway.RequestContext:
    attributes:
      untrusted_input:
        type: str
        source: gateway.input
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
                "def process(ctx: 'gateway.RequestContext'):\n"
                "    payload = ctx.untrusted_input\n"
                "    os.system(payload)\n"
            )
            findings = run_analysis(code, custom_registry=reg)
            self.assertIn("CWE-78", findings)
        finally:
            os.remove(temp_path)

    def test_custom_predicate_guard_model(self):
        custom_yaml = """
name: custom_guard
version: "1.0.0"
framework: GuardLib
predicate_guards:
  - fqn: corp.security.is_safe_redirect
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

            # Guarded branch -> safe
            code_safe = (
                "from corp.security import is_safe_redirect\n"
                "from django.shortcuts import redirect\n"
                "def view(request):\n"
                "    url = request.GET['next']\n"
                "    if is_safe_redirect(url):\n"
                "        return redirect(url)\n"
            )
            self.assertEqual(run_analysis(code_safe, custom_registry=reg), [])

            # Unguarded branch -> vulnerable CWE-601
            code_vuln = (
                "from django.shortcuts import redirect\n"
                "def view(request):\n"
                "    url = request.GET['next']\n"
                "    return redirect(url)\n"
            )
            self.assertEqual(run_analysis(code_vuln, custom_registry=reg), ["CWE-601"])
        finally:
            os.remove(temp_path)

    def test_load_directory_multiple_packs(self):
        temp_dir = tempfile.mkdtemp()
        try:
            pack1 = """
name: pack1
version: "1.0"
framework: F1
sinks:
  - cwe: CWE-89
    category: sql
    severity: HIGH
    fqns: [f1.db.exec]
"""
            pack2 = """
name: pack2
version: "1.0"
framework: F2
sinks:
  - cwe: CWE-78
    category: cmd
    severity: HIGH
    fqns: [f2.os.spawn]
"""
            with open(os.path.join(temp_dir, "p1.yaml"), "w") as f:
                f.write(pack1)
            with open(os.path.join(temp_dir, "p2.yaml"), "w") as f:
                f.write(pack2)

            reg = ModelRegistry()
            loaded = reg.load_directory(temp_dir)
            self.assertEqual(len(loaded), 2)
            self.assertIn("pack1", reg.packs)
            self.assertIn("pack2", reg.packs)
            self.assertIn("f1.db.exec", reg.sinks_by_fqn)
            self.assertIn("f2.os.spawn", reg.sinks_by_fqn)
        finally:
            shutil.rmtree(temp_dir)

    def test_schema_error_on_invalid_yaml(self):
        with tempfile.NamedTemporaryFile(suffix=".yaml", mode="w", delete=False) as tf:
            tf.write("not_a_dictionary_content: [1, 2, 3")
            tf.flush()
            temp_path = tf.name

        try:
            reg = ModelRegistry()
            with self.assertRaises(ValueError):
                reg.load_file(temp_path)
        finally:
            os.remove(temp_path)


if __name__ == "__main__":
    unittest.main()
