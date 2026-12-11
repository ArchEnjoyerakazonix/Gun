"""Static scans must not depend on the optional execution sandbox."""
import json
import subprocess
import sys
from unittest.mock import patch


def test_scan_without_posix_resource_module(tmp_path):
    source = tmp_path / "sample.py"
    source.write_text("import os\nos.system(input())\n", encoding="utf-8")
    report = tmp_path / "report.json"
    runner = '''
import builtins, runpy, sys
original = builtins.__import__
def blocked(name, *args, **kwargs):
    if name == "resource":
        raise ModuleNotFoundError("resource unavailable")
    return original(name, *args, **kwargs)
builtins.__import__ = blocked
sys.argv = ["security_auditor", *sys.argv[1:]]
runpy.run_module("security_auditor", run_name="__main__")
'''
    proc = subprocess.run([sys.executable, "-c", runner, str(source),
                           "--json-report", "--no-sca", "--no-cache", "-o", str(report)],
                          capture_output=True, text=True, encoding="utf-8")
    assert proc.returncode == 1 and report.is_file(), proc.stderr
    assert any(f["cwe"] == "CWE-78" for f in json.loads(report.read_text(encoding="utf-8"))["findings"])


def test_dynamic_verification_refuses_without_sandbox(tmp_path):
    from security_auditor.remediation import pipeline
    with patch.object(pipeline, "resource", None), patch.object(pipeline.subprocess, "run") as run:
        try:
            pipeline.PatchVerificationPipeline()._run_sandboxed([sys.executable], str(tmp_path))
        except RuntimeError as exc:
            assert "sandbox" in str(exc)
        else:
            raise AssertionError("dynamic code execution must fail closed")
        run.assert_not_called()
        assert pipeline.PatchVerificationPipeline().sandbox_profile()["available"] is False
