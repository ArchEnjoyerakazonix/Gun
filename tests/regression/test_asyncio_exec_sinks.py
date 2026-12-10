"""CWE-78 coverage for asyncio subprocess creation and AWS Lambda entry points.

Cases mirror semgrep-rules ground truth (dangerous-asyncio-create-exec,
dangerous-asyncio-exec, dangerous-asyncio-shell, dangerous-subprocess-use).
"""
import pytest

from security_auditor.analysis import CrossModuleTaintEngine


def test_asyncio_create_subprocess_shell_vulnerable():
    code = """
import asyncio
import sys

async def main():
    cmd = sys.argv[1]
    await asyncio.create_subprocess_shell(cmd)
"""
    findings = CrossModuleTaintEngine().analyze_source_code(code, file_path="t.py")
    cwes = [f.cwe for f in findings]
    assert "CWE-78" in cwes


def test_asyncio_create_subprocess_shell_safe():
    code = """
import asyncio

async def main():
    await asyncio.create_subprocess_shell("echo 'hello'")
"""
    findings = CrossModuleTaintEngine().analyze_source_code(code, file_path="t.py")
    cwes = [f.cwe for f in findings]
    assert "CWE-78" not in cwes


def test_asyncio_create_subprocess_exec_vulnerable_prog():
    code = """
import asyncio
import sys

async def main():
    prog = sys.argv[1]
    await asyncio.create_subprocess_exec(prog, "arg1")
"""
    findings = CrossModuleTaintEngine().analyze_source_code(code, file_path="t.py")
    cwes = [f.cwe for f in findings]
    assert "CWE-78" in cwes


def test_asyncio_create_subprocess_exec_safe_argv():
    code = """
import asyncio
import sys

async def main():
    tainted = sys.argv[1]
    # tainted argument to non-shell binary is argument injection, not command injection
    await asyncio.create_subprocess_exec("/bin/ls", tainted)
"""
    findings = CrossModuleTaintEngine().analyze_source_code(code, file_path="t.py")
    cwes = [f.cwe for f in findings]
    assert "CWE-78" not in cwes


def test_asyncio_create_subprocess_exec_interpreter_flag_vulnerable():
    code = """
import asyncio
import sys

async def main():
    cmd = sys.argv[1]
    await asyncio.create_subprocess_exec("/bin/bash", "-c", cmd)
"""
    findings = CrossModuleTaintEngine().analyze_source_code(code, file_path="t.py")
    cwes = [f.cwe for f in findings]
    assert "CWE-78" in cwes


def test_loop_subprocess_shell_vulnerable():
    code = """
import asyncio
import sys

def run(loop):
    cmd = sys.argv[1]
    loop.subprocess_shell(None, cmd)
"""
    findings = CrossModuleTaintEngine().analyze_source_code(code, file_path="t.py")
    cwes = [f.cwe for f in findings]
    assert "CWE-78" in cwes


def test_aws_lambda_handler_tainted_subprocess():
    code = """
import subprocess

def lambda_handler(event, context):
    cmd = event['command']
    subprocess.call(cmd, shell=True)
"""
    findings = CrossModuleTaintEngine().analyze_source_code(code, file_path="t.py")
    cwes = [f.cwe for f in findings]
    assert "CWE-78" in cwes
