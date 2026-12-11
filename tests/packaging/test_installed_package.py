"""Run unchanged against both editable installs and isolated wheels."""
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.request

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
def test_installed_dashboard_serves_assets_and_scans(tmp_path):
    from security_auditor.dashboard import server
    assert (server.ROOT / "index.html").is_file()
    assert (server.ROOT / "app.js").is_file()
    assert (server.ROOT / "style.css").is_file()
    target = tmp_path / "example.py"
    target.write_text("import os\ndef handler(request):\n    os.system(request.args['command'])\n", encoding="utf-8")
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    env.pop("PYTHONPATH", None)
    proc = subprocess.Popen([sys.executable, "-m", "security_auditor.dashboard.server", "--port", "0"],
                            cwd=tmp_path, env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, encoding="utf-8")
    try:
        import time
        base = proc.stdout.readline().strip().removeprefix("GUN dashboard: ").rstrip("/")
        assert base.startswith("http://127.0.0.1:"), base
        with urllib.request.urlopen(base + "/") as response:
            assert b"New scan" in response.read()
        request = urllib.request.Request(base + "/api/scan", data=json.dumps({"path": str(target)}).encode(),
                                         headers={"Origin": base, "Content-Type": "application/json"})
        with urllib.request.urlopen(request) as response:
            job_id = json.load(response)["id"]
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            with urllib.request.urlopen(base + "/api/jobs/" + job_id) as response:
                job = json.load(response)
            if job["state"] in ("completed", "failed", "incomplete", "cancelled"):
                break
            time.sleep(0.1)
        assert job["state"] == "completed", job
        assert any(f["cwe"] == "CWE-78" for f in job["report"]["findings"])
    finally:
        proc.terminate()
        proc.wait(timeout=10)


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
