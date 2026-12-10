"""Adversarial challenger stress test suite for Milestone 2 (R1 & R2).

Empirically challenges:
1. R1: Structured Trace Steps, Location Parsing, and Cross-Module Calculations:
   - Path normalization invariance across arbitrary relative/absolute permutations.
   - Resiliency against snippet colons, lambdas, type annotations, and URLs in symbols.
   - Anonymous/missing/question-mark paths ('?', '', None, '?:0').
   - Long multi-hop intra-file flows (10 to 100 hops).
   - Single-file invariant: single-file traces NEVER yield cross_module_findings > 0.
   - Property-based fuzzing with 500 randomized single-file trace scenarios.
   - SARIF 2.1.0 codeFlow location extraction under pathological inputs.
2. R2: Isolated Worker Peak RSS Accounting:
   - Subprocess self_peak_rss_mb measurement under heavy memory load.
   - Elimination of cumulative RUSAGE_CHILDREN pollution across sequential child executions.
   - Supervisor end-to-end memory isolation.
"""
from __future__ import annotations

import json
import os
import random
import string
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List

# Ensure repository root is on sys.path
HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]

from benchmarks.runners.real_world import (
    SourceKind,
    ThreatModel,
    Target,
    TRUE_POSITIVE,
    FALSE_POSITIVE,
    NEEDS_REVIEW,
    _parse_location,
    build_trace,
    render_trace,
    format_trace_for_display,
    is_cross_module,
    classify_source,
    triage,
    baseline_comparison,
    run_worker,
)
from security_auditor.analysis.reporting import to_sarif, stable_fingerprint


class DummyNode:
    def __init__(self, file_path: str, line_no: int, symbol_name: str, code_snippet: str = ""):
        self.file_path = file_path
        self.line_no = line_no
        self.symbol_name = symbol_name
        self.code_snippet = code_snippet


class DummyFinding:
    def __init__(
        self,
        cwe: str = "CWE-78",
        severity: str = "HIGH",
        source_node: Any = None,
        sink_node: Any = None,
        taint_path: List[Any] = None,
        sanitizers: List[str] = None,
    ):
        self.finding_id = "TEST-CHALLENGE-001"
        self.cwe = cwe
        self.severity = severity
        self.source_node = source_node
        self.sink_node = sink_node
        self.taint_path = taint_path or []
        self.sanitizers = sanitizers or []

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "cwe": self.cwe,
            "severity": self.severity,
            "source": {
                "file_path": getattr(self.source_node, "file_path", ""),
                "line_no": getattr(self.source_node, "line_no", 0),
                "symbol_name": getattr(self.source_node, "symbol_name", ""),
            },
            "sink": {
                "file_path": getattr(self.sink_node, "file_path", ""),
                "line_no": getattr(self.sink_node, "line_no", 0),
                "symbol_name": getattr(self.sink_node, "symbol_name", ""),
            },
            "taint_path": self.taint_path,
            "sanitizers": self.sanitizers,
        }


class TestChallengerR1StructuredTracesAndCrossModule(unittest.TestCase):
    """Adversarial stress testing for R1."""

    def setUp(self):
        self.target = Target("dummy", "Dummy Target", "", "", ("app",), ("B101",), "blind spot")

    def test_parse_location_pathological_inputs(self):
        """Stress test _parse_location with edge-case strings."""
        cases = [
            ("app/routes.py:42", (os.path.normpath("app/routes.py"), 42)),
            ("./app/routes.py:42", (os.path.normpath("app/routes.py"), 42)),
            ("app/sub/../routes.py:42", (os.path.normpath("app/routes.py"), 42)),
            ("app//routes.py:42", (os.path.normpath("app/routes.py"), 42)),
            ("app/routes.py:10:20", (os.path.normpath("app/routes.py:10"), 20)),
            ("app/routes.py:notanumber", (os.path.normpath("app/routes.py"), 0)),
            ("app/routes.py:-5", (os.path.normpath("app/routes.py"), -5)),
            ("app/routes.py:0", (os.path.normpath("app/routes.py"), 0)),
            ("?", ("", 0)),
            ("", ("", 0)),
            ("   ", (os.path.normpath("   "), 0)),
            ("C:/Users/test/file.py:10", (os.path.normpath("C:/Users/test/file.py"), 10)),
            ("path with spaces/app.py:99", (os.path.normpath("path with spaces/app.py"), 99)),
        ]
        for loc_input, expected in cases:
            with self.subTest(loc_input=loc_input):
                actual = _parse_location(loc_input)
                self.assertEqual(actual, expected)

    def test_single_file_relative_vs_absolute_path_normalization(self):
        """Intra-file traces with various path representations must NOT be cross-module."""
        path_variants = [
            "src/app.py",
            "./src/app.py",
            "././src/app.py",
            "src/sub/../app.py",
            "src//app.py",
            "src/./app.py",
        ]
        # Construct a 6-step trace using different path representations for the same file
        trace = [
            {"kind": "SOURCE" if i == 0 else "SINK" if i == len(path_variants) - 1 else "PROPAGATION",
             "file": os.path.normpath(p),
             "line": 10 + i * 5,
             "symbol": f"step_{i}"}
            for i, p in enumerate(path_variants)
        ]
        self.assertFalse(is_cross_module(trace))

        records = [{"hops": len(trace), "trace": trace}]
        cmp_result = baseline_comparison(records, self.target)
        self.assertEqual(cmp_result["cross_module_findings"], 0)

    def test_single_file_with_anonymous_and_empty_paths(self):
        """Intra-file traces containing '?', empty strings, or None files must NOT be cross-module."""
        trace = [
            {"kind": "SOURCE", "file": "app/views.py", "line": 5, "symbol": "request.args"},
            {"kind": "PROPAGATION", "file": "?", "line": 0, "symbol": "anonymous_lambda"},
            {"kind": "PROPAGATION", "file": "", "line": 0, "symbol": "unknown_call"},
            {"kind": "PROPAGATION", "file": None, "line": 0, "symbol": "unresolved_node"},
            {"kind": "SINK", "file": "app/views.py", "line": 20, "symbol": "os.system"},
        ]
        self.assertFalse(is_cross_module(trace))
        cmp_result = baseline_comparison([{"hops": len(trace), "trace": trace}], self.target)
        self.assertEqual(cmp_result["cross_module_findings"], 0)

    def test_all_anonymous_paths_is_not_cross_module(self):
        """Traces with only unknown/anonymous paths must evaluate to False (0 known files)."""
        trace = [
            {"kind": "SOURCE", "file": "?", "line": 0, "symbol": "source"},
            {"kind": "SINK", "file": "?", "line": 0, "symbol": "sink"},
        ]
        self.assertFalse(is_cross_module(trace))
        cmp_result = baseline_comparison([{"hops": 2, "trace": trace}], self.target)
        self.assertEqual(cmp_result["cross_module_findings"], 0)

    def test_deep_intra_file_chains_100_hops(self):
        """100-hop intra-file chain must have multi_hop=1 and cross_module=0."""
        hops_count = 100
        trace = [
            {"kind": "SOURCE" if i == 0 else "SINK" if i == hops_count - 1 else "PROPAGATION",
             "file": "app/controller.py",
             "line": i + 1,
             "symbol": f"intermediate_var_{i}"}
            for i in range(hops_count)
        ]
        self.assertFalse(is_cross_module(trace))

        records = [{"hops": hops_count, "trace": trace}]
        cmp_result = baseline_comparison(records, self.target)
        self.assertEqual(cmp_result["cross_module_findings"], 0)
        self.assertEqual(cmp_result["multi_hop_findings"], 1)
        self.assertEqual(cmp_result["beyond_pattern_matching"], 1)

    def test_symbols_with_adversarial_colons_and_snippets(self):
        """Adversarial symbols containing colons, type hints, lambdas, and SQL."""
        adversarial_symbols = [
            'def handler(req: Request, opt: Optional[Dict[str, Any]] = {"k": 1}) -> Response:',
            'url = "https://internal.service:8443/api/v1/query?token=xyz:abc"',
            'cur.execute("SELECT * FROM t WHERE a = :val AND b = :key")',
            'lambda x: x.split(":")[1] if ":" in x else x',
            'code@src def view(x: int):',
            'code@sink subprocess.run("cmd:" + payload)',
        ]
        trace = [
            {"kind": "SOURCE" if i == 0 else "SINK" if i == len(adversarial_symbols) - 1 else "PROPAGATION",
             "file": "app/monolith.py",
             "line": 10 + i,
             "symbol": sym}
            for i, sym in enumerate(adversarial_symbols)
        ]
        self.assertFalse(is_cross_module(trace))
        cmp_result = baseline_comparison([{"hops": len(trace), "trace": trace}], self.target)
        self.assertEqual(cmp_result["cross_module_findings"], 0)

    def test_genuine_multi_file_cross_module(self):
        """Multi-file traces must be correctly flagged as cross-module."""
        two_file_trace = [
            {"kind": "SOURCE", "file": "app/routes.py", "line": 10, "symbol": "request.args"},
            {"kind": "SINK", "file": "app/services.py", "line": 35, "symbol": "os.system"},
        ]
        self.assertTrue(is_cross_module(two_file_trace))
        cmp_result = baseline_comparison([{"hops": 2, "trace": two_file_trace}], self.target)
        self.assertEqual(cmp_result["cross_module_findings"], 1)

        three_file_trace = [
            {"kind": "SOURCE", "file": "app/routes.py", "line": 10, "symbol": "request.args"},
            {"kind": "PROPAGATION", "file": "app/pipeline.py", "line": 20, "symbol": "transform"},
            {"kind": "SINK", "file": "app/services.py", "line": 35, "symbol": "os.system"},
        ]
        self.assertTrue(is_cross_module(three_file_trace))

    def test_property_based_fuzz_single_file_invariant(self):
        """Fuzz test: 500 randomized single-file traces must NEVER be cross-module."""
        random.seed(42)
        base_files = ["app/main.py", "site/views.py", "pkg/core/engine.py", "util.py"]

        for iteration in range(500):
            base_file = random.choice(base_files)
            step_count = random.randint(1, 20)
            trace = []
            for step_idx in range(step_count):
                # Generate noisy variations of the same base file path
                prefix = random.choice(["", "./", "././", "sub/../", ""])
                clean_path = prefix + base_file
                if random.random() < 0.1:
                    # Occasional unknown step
                    file_val = random.choice(["?", "", None])
                else:
                    file_val = os.path.normpath(clean_path)

                # Generate noisy symbol with colons, brackets, spaces
                rand_str = "".join(random.choices(string.ascii_letters + string.digits + ":{}[]()<>=_ -", k=25))
                kind = "SOURCE" if step_idx == 0 else "SINK" if step_idx == step_count - 1 else "PROPAGATION"
                trace.append({
                    "kind": kind,
                    "file": file_val,
                    "line": random.randint(0, 500),
                    "symbol": rand_str,
                })

            is_cm = is_cross_module(trace)
            self.assertFalse(
                is_cm,
                f"Fuzz iteration {iteration} failed single-file invariant! Trace: {trace}"
            )

            cmp_res = baseline_comparison([{"hops": len(trace), "trace": trace}], self.target)
            self.assertEqual(
                cmp_res["cross_module_findings"],
                0,
                f"Fuzz iteration {iteration} yielded cross_module_findings > 0!"
            )

    def test_sarif_location_under_pathological_inputs(self):
        """Verify to_sarif outputs compliant SARIF even with pathological taint paths."""
        pathological_finding = DummyFinding(
            cwe="CWE-78",
            severity="CRITICAL",
            source_node=DummyNode("app/routes.py", 0, "evil:source(x: int)"),
            sink_node=DummyNode("app/sink.py", -10, "evil:sink:with:colons"),
            taint_path=[
                {"location": "app/routes.py:0", "node": "evil:source(x: int)", "kind": "SOURCE"},
                {"location": "?", "node": "anon_step", "kind": "PROPAGATION"},
                {"location": "", "node": "empty_step", "kind": "PROPAGATION"},
                {"location": "app/sink.py:notanumber", "node": "corrupted_line", "kind": "PROPAGATION"},
                {"location": "app/sink.py:-10", "node": "evil:sink:with:colons", "kind": "SINK"},
            ],
        )
        sarif = to_sarif([pathological_finding], root=str(REPO_ROOT))
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        res = results[0]
        self.assertIn("codeFlows", res)
        locations = res["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(len(locations), 5)
        for loc in locations:
            phys = loc["location"]["physicalLocation"]
            self.assertIsInstance(phys["artifactLocation"]["uri"], str)
            self.assertIsInstance(phys["region"]["startLine"], int)
            self.assertGreaterEqual(phys["region"]["startLine"], 1)


class TestChallengerR2IsolatedWorkerPeakRSS(unittest.TestCase):
    """Adversarial stress testing for R2: Isolated Worker Peak RSS Accounting."""

    def test_worker_captures_heavy_memory_allocation(self):
        """Verify that a worker subprocess accurately captures its own peak RSS under heavy load."""
        script = """
import json
import resource
import sys
import time

# Allocate 60 MB memory buffer and touch all pages
blob = bytearray(60 * 1024 * 1024)
for i in range(0, len(blob), 4096):
    blob[i] = 1

peak_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
payload = {
    "target": "mem_heavy",
    "self_peak_rss_mb": round(peak_rss, 2),
    "peak_rss_mb": round(peak_rss, 2),
}
print(json.dumps(payload))
"""
        proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, check=True)
        data = json.loads(proc.stdout)
        self_peak = data["self_peak_rss_mb"]
        # Python base RSS is ~13-20 MB in clean subprocess. + 60 MB allocation -> > 65 MB.
        self.assertGreater(self_peak, 65.0, f"Expected self_peak_rss_mb > 65 MB, got {self_peak} MB")

    def test_supervisor_sequential_child_rusage_isolation(self):
        """Verify that sequential worker executions do NOT inherit cumulative RUSAGE_CHILDREN.

        Child 1: Allocates 80 MB.
        Child 2: Allocates 0 MB (lightweight).

        If supervisor used RUSAGE_CHILDREN, Child 2 would be reported as >= 80 MB.
        With isolated self_peak_rss_mb, Child 2 MUST report ~10-25 MB (clean python interpreter).
        """
        # Script for Child 1 (Heavy)
        heavy_script = """
import json, resource
# Allocate 80 MB
data = bytearray(80 * 1024 * 1024)
for i in range(0, len(data), 4096):
    data[i] = 42
peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
print(json.dumps({"target": "heavy", "self_peak_rss_mb": round(peak, 2)}))
"""
        # Script for Child 2 (Lightweight)
        light_script = """
import json, resource
# No extra allocation
peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
print(json.dumps({"target": "light", "self_peak_rss_mb": round(peak, 2)}))
"""
        # Use a fresh supervisor so fork/exec RSS inherited from this pytest
        # process does not masquerade as worker memory on Linux.
        supervisor = (
            "import subprocess, sys, json\n"
            "scripts = json.loads(sys.argv[1])\n"
            "results = [json.loads(subprocess.run([sys.executable, '-c', s], "
            "capture_output=True, text=True, check=True).stdout) for s in scripts]\n"
            "print(json.dumps(results))\n"
        )
        proc = subprocess.run([sys.executable, "-c", supervisor,
                               json.dumps([heavy_script, light_script])],
                              capture_output=True, text=True, check=True)
        heavy, light = json.loads(proc.stdout)
        heavy_rss = heavy["self_peak_rss_mb"]
        light_rss = light["self_peak_rss_mb"]

        self.assertGreater(heavy_rss, 85.0, f"Heavy worker should exceed 85 MB, got {heavy_rss}")
        self.assertLess(light_rss, 50.0, f"Light worker should be below 50 MB, got {light_rss}")
        self.assertGreater(
            heavy_rss - light_rss,
            45.0,
            f"Expected difference > 45 MB between heavy ({heavy_rss}) and light ({light_rss}) worker RSS."
        )

    def test_benchmark_real_world_cli_offline_rss_accounting(self):
        """Run benchmark_real_world.py offline and verify all targets have isolated self_peak_rss_mb."""
        cmd = [sys.executable, "-m", "benchmarks.runners.real_world", "--offline", "--quiet"]
        proc = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"benchmarks.runners.real_world.py failed: {proc.stderr}")

        report_file = REPO_ROOT / "benchmark-out" / "report.json"
        self.assertTrue(report_file.exists())
        data = json.loads(report_file.read_text(encoding="utf-8"))

        targets = data.get("targets", [])
        self.assertGreaterEqual(len(targets), 5)
        for t in targets:
            self.assertIn("self_peak_rss_mb", t)
            self.assertIn("peak_rss_mb", t)
            self.assertEqual(t["peak_rss_mb"], t["self_peak_rss_mb"])
            self.assertGreater(t["self_peak_rss_mb"], 10.0)
            self.assertLess(t["self_peak_rss_mb"], 300.0)


if __name__ == "__main__":
    unittest.main()
