"""Run unchanged against both editable installs and isolated wheels."""
import json
import os
from pathlib import Path
import subprocess
import sys

from importlib.resources import files
import pytest


@pytest.mark.packaging
def test_installed_resources_are_loaded():
    from security_auditor.analysis.models_loader import create_default_registry
    from security_auditor.analysis.policy import Policy
    from security_auditor.analysis.fingerprint import builtin_models_dir, default_policy_path, recipes_dir
    root = files("security_auditor").joinpath("resources")
    assert root.joinpath("policies/rules.yaml").is_file()
    assert Path(builtin_models_dir()).is_dir()
    assert Path(default_policy_path()).is_file()
    assert Path(recipes_dir()).is_dir()
    reg = create_default_registry()
    assert {"aiohttp", "os_exec", "deserialization_unsafe"} <= set(reg.packs)
    assert reg.sinks
    assert Policy().is_source_prefix("request.args")


@pytest.mark.packaging
@pytest.mark.parametrize("module", ["security_auditor", "security_auditor.scan", "security_auditor.cli", "security_auditor.tui"])
def test_module_help_outside_checkout(module, tmp_path):
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    proc = subprocess.run([sys.executable, "-m", module, "--help"], cwd=tmp_path,
                          env=env, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    assert "usage:" in proc.stdout


@pytest.mark.packaging
def test_scan_outside_checkout_finds_taint_and_exports_sarif(tmp_path):
    target = tmp_path / "example.py"
    target.write_text("import os\ndef handler(request):\n    os.system(request.args['command'])\n")
    output = tmp_path / "findings.sarif"
    proc = subprocess.run([sys.executable, "-m", "security_auditor", str(target),
                           "--no-cache", "--no-sca", "--sarif", "-o", str(output)],
                          cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 1, proc.stderr
    report = json.loads(output.read_text())
    assert report["version"] == "2.1.0"
    assert report["runs"][0]["results"]
    assert "CWE-78" in json.dumps(report)


@pytest.mark.packaging
def test_missing_corpus_does_not_report_empty_success(tmp_path):
    env = dict(os.environ, GUN_CORPORA_DIR=str(tmp_path / "missing"))
    proc = subprocess.run([sys.executable, "-m", "security_auditor.cli", "evaluate", "--corpus", "v1"],
                          cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    assert proc.returncode != 0
    assert "Benchmark corpus not found" in proc.stderr


@pytest.mark.packaging
def test_terminal_direct_scan_reports_findings_without_prompt(tmp_path):
    target = tmp_path / "example.py"
    target.write_text("import os\ndef handler(request):\n    os.system(request.args['command'])\n")
    proc = subprocess.run([sys.executable, "-m", "security_auditor.tui", str(target), "--scan"],
                          cwd=tmp_path, input="", capture_output=True, text=True, timeout=30)
    assert proc.returncode == 1, proc.stderr
    assert "CWE-78" in proc.stdout
    assert "No findings reported" not in proc.stdout
    assert "Press Enter" not in proc.stdout
