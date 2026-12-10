import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
MANIFEST = ROOT / "scripts" / "build_pinned_manifest.py"
RUNNER = ROOT / "tools" / "benchmarks" / "benchmark_runner_v2.py"


class TestBenchmarkRunnerV2(unittest.TestCase):
    def test_dry_run_never_enables_llm_without_explicit_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "manifest.jsonl"
            database = root / "results.sqlite"
            manifest.write_text(json.dumps({
                "url": "https://example.invalid/repo.git",
                "slug": "owner__repo", "commit_sha": "a" * 40,
                "status": "ok"}) + "\n", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(RUNNER), "--manifest", str(manifest),
                 "--database", str(database), "--dry-run"],
                capture_output=True, text=True, check=True)
            data = json.loads(result.stdout)
            self.assertFalse(data["llm_calls_enabled"])
            self.assertEqual(data["repositories"], 1)
            self.assertEqual(data["workers"], 1)

    def test_dry_run_exposes_configured_workers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "manifest.jsonl"
            manifest.write_text("", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(RUNNER), "--manifest", str(manifest),
                 "--database", str(root / "results.sqlite"),
                 "--workers", "8", "--dry-run"],
                capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(result.stdout)["workers"], 8)

    def test_workers_must_be_positive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "manifest.jsonl"
            manifest.write_text("", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(RUNNER), "--manifest", str(manifest),
                 "--database", str(root / "results.sqlite"),
                 "--workers", "0", "--dry-run"],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--workers must be at least 1", result.stderr)

    def test_llm_shadow_requires_explicit_spend_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "manifest.jsonl"
            manifest.write_text("", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(RUNNER), "--manifest", str(manifest),
                 "--database", str(root / "results.sqlite"),
                 "--mode", "llm-shadow"], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--allow-llm-spend", result.stderr)

    def test_database_schema_is_created_by_dry_run_free_core_start(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "manifest.jsonl"
            manifest.write_text("", encoding="utf-8")
            database = root / "results.sqlite"
            subprocess.run(
                [sys.executable, str(RUNNER), "--manifest", str(manifest),
                 "--database", str(database)], check=True)
            connection = sqlite3.connect(database)
            tables = {row[0] for row in connection.execute(
                "select name from sqlite_master where type='table'")}
            connection.close()
            self.assertEqual(tables, {"repositories", "triage"})

    def test_llm_shadow_requires_sample_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "manifest.jsonl"
            manifest.write_text("", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(RUNNER), "--manifest", str(manifest),
                 "--database", str(root / "results.sqlite"),
                 "--mode", "llm-shadow", "--allow-llm-spend"],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("--sample-file", result.stderr)


if __name__ == "__main__":
    unittest.main()
