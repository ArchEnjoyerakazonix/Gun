"""Final GUN hardening contracts for bounded scans and next-gen boundaries."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.incremental import IncrementalAnalyzer
from security_auditor.analysis.models_loader import get_default_registry


def cwes(source: str):
    return sorted({f.cwe for f in CrossModuleTaintEngine().analyze_source_code(source)})


class TestConcurrencyAndRuntimeModels(unittest.TestCase):
    def test_executor_submit_preserves_taint(self):
        source = """
import asyncio
import os
from concurrent.futures import ThreadPoolExecutor

def worker(command):
    os.system(command)

async def run():
    value = await asyncio.gather(asyncio.create_task(get_input()))
    os.system(value)

def submit(executor):
    future = executor.submit(worker, request.args['cmd'])
    return future
"""
        self.assertIn("CWE-78", cwes(source))

    def test_runtime_model_registry(self):
        registry = get_default_registry()
        self.assertIn("concurrency", registry.packs)
        self.assertIn("ml_runtime", registry.packs)
        self.assertIn("vllm.LLM", registry.sinks_by_fqn)

    def test_ollama_remote_model_input(self):
        source = """
from flask import request
import ollama

def run():
    model = request.args.get('model')
    ollama.generate(model=model, prompt='fixed')
"""
        self.assertIn("CWE-502", cwes(source))


class TestBoundedIncrementalDiscovery(unittest.TestCase):
    def test_discovery_budget_is_enforced_and_reported(self):
        with tempfile.TemporaryDirectory() as root:
            for index in range(5):
                Path(root, f"module_{index}.py").write_text("x = 1\n", encoding="utf-8")
            analyzer = IncrementalAnalyzer(
                cache_path=str(Path(root, "cache.sqlite")),
                max_files=2,
                max_file_bytes=100,
            )
            result = analyzer.analyze_repository(root, use_cache=False)
            self.assertLessEqual(result.stats["total_modules"], 2)
            self.assertTrue(result.stats["discovery_skips"])

    def test_limits_participate_in_fingerprint(self):
        with tempfile.TemporaryDirectory() as root:
            first = IncrementalAnalyzer(max_files=10, max_file_bytes=100)
            second = IncrementalAnalyzer(max_files=20, max_file_bytes=100)
            self.assertNotEqual(first.analysis_fingerprint().cache_key(),
                                second.analysis_fingerprint().cache_key())


class TestWorklistSolver(unittest.TestCase):
    def test_worklist_matches_round_solver_on_deep_chain(self):
        source = """
import os

def leaf(value):
    return value

def a(value):
    return leaf(value)

def b(value):
    return a(value)

def c(value):
    return b(value)

def run():
    os.system(c(request.args['cmd']))
"""
        rounds = CrossModuleTaintEngine(max_rounds=12)
        worklist = CrossModuleTaintEngine(solver="worklist", max_rounds=12)
        round_cwes = sorted(f.cwe for f in rounds.analyze_source_code(source))
        worklist_cwes = sorted(f.cwe for f in worklist.analyze_source_code(source))
        self.assertEqual(worklist_cwes, round_cwes)
        self.assertIn("CWE-78", worklist_cwes)
        self.assertTrue(worklist.analysis_complete)

    def test_worklist_handles_recursive_scc(self):
        source = """
import os

def left(value, flag):
    if flag:
        return right(value, False)
    return value

def right(value, flag):
    if flag:
        return left(value, False)
    return value

def run():
    os.system(left(request.args['cmd'], True))
"""
        engine = CrossModuleTaintEngine(solver="worklist", max_rounds=12)
        self.assertIn("CWE-78", [f.cwe for f in engine.analyze_source_code(source)])
        self.assertTrue(engine.analysis_complete or any(
            d.code == "WORKLIST_BUDGET_EXCEEDED" for d in engine.diagnostics))

    def test_callback_edge_and_summary_invalidation(self):
        source = """
import os
from concurrent.futures import ThreadPoolExecutor

def worker(value):
    os.system(value)

def run(executor):
    executor.submit(worker, request.args['cmd'])
"""
        engine = CrossModuleTaintEngine(solver="worklist", max_rounds=12)
        self.assertIn("CWE-78", [f.cwe for f in engine.analyze_source_code(source)])
        self.assertGreater(engine.worklist_steps, len(engine.index.functions))
        worker = next(fqn for fqn in engine.index.functions if fqn.endswith(".worker"))
        self.assertTrue(any(fqn.endswith(".run")
                            for fqn in engine.callgraph.reverse.get(worker, set())))

    def test_worklist_budget_is_diagnostic(self):
        source = """
def a(value):
    return b(value)
def b(value):
    return a(value)
"""
        engine = CrossModuleTaintEngine(solver="worklist", max_rounds=1)
        engine.analyze_source_code(source)
        self.assertFalse(engine.analysis_complete)
        self.assertIn("WORKLIST_BUDGET_EXCEEDED",
                      [d.code for d in engine.diagnostics])


if __name__ == "__main__":
    unittest.main()
