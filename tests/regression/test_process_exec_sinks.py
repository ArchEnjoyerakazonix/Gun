"""CWE-78 coverage for the ``os.exec*`` / ``os.spawn*`` process family.

Cases are grounded in the semgrep-rules ground-truth corpus
(``python/lang/security/dangerous-spawn-process.py``, ``dangerous-os-exec.py``,
``lang/security/audit/dangerous-os-exec-tainted-env-args.py``).

Injection model (same philosophy as the subprocess argv-list rule):

* tainted **program path** -> attacker picks the binary -> CWE-78;
* tainted **argv element** after a constant, non-shell program -> argument
  injection only -> NOT reported;
* constant program that IS a shell/interpreter (``/bin/bash -c <x>``) -> argv
  is a command again -> reported.
"""
import pytest

from security_auditor.analysis import CrossModuleTaintEngine

PRELUDE = "import os\nimport sys\ncmd = sys.argv[2]\n"


def _cwes(body: str):
    engine = CrossModuleTaintEngine()
    findings = engine.analyze_source_code(PRELUDE + body, file_path="t.py")
    return [f.cwe for f in findings]


VULNERABLE = [
    # tainted program path -- every family member, note the spawn* mode shift
    'os.spawnlp(os.P_WAIT, cmd)',
    'os.spawnlpe(os.P_WAIT, cmd)',
    'os.spawnv(os.P_WAIT, cmd)',
    'os.spawnve(os.P_WAIT, cmd, ["-a"], os.environ)',
    'os.execv(cmd, [cmd, "-a"])',
    'os.execl(cmd, cmd, "--do-smth")',
    'os.posix_spawn(cmd, [cmd], os.environ)',
    'os.spawnv(os.P_WAIT, f"foo-{cmd}")',
    # constant program, but it is a shell/interpreter -> argv is a command
    'os.spawnve(os.P_WAIT, "/bin/bash", ["-c", cmd], os.environ)',
    'os.spawnl(os.P_WAIT, "/bin/bash", "-c", cmd)',
    'os.execl("/bin/bash", "/bin/bash", "-c", cmd)',
    'os.execve("/bin/bash", ["/bin/bash", "-c", cmd], os.environ)',
    'os.execlp("python3", "python3", cmd)',
]

SAFE = [
    # constant program, no taint at all
    'os.spawnlp(os.P_WAIT, "ls")',
    'os.spawnlpe(os.P_WAIT, "ls")',
    'os.spawnv(os.P_WAIT, "/bin/ls")',
    'os.spawnve(os.P_WAIT, "/bin/ls", ["-a"], os.environ)',
    'os.execl("/foo/bar", "/foo/bar")',
    'os.execv("/foo/bar", ["/foo/bar", "-a", "-b"])',
    # tainted argv element after a fixed, non-shell binary: argument injection,
    # not command injection -- the precision half of the rule.
    'os.execv("/bin/ls", ["/bin/ls", cmd])',
    'os.spawnve(os.P_WAIT, "/bin/ls", ["-a", cmd], os.environ)',
    'os.spawnl(os.P_WAIT, "/usr/bin/git", "git", "log", cmd)',
    'os.posix_spawn("/bin/ls", ["/bin/ls", cmd], os.environ)',
    # a constant program held in a variable is resolved through its assignment
    'prog = "/bin/ls"\nos.spawnv(os.P_WAIT, prog, ["-a", cmd])',
]


@pytest.mark.parametrize("body", VULNERABLE)
def test_process_exec_vulnerable(body):
    assert "CWE-78" in _cwes(body), body


@pytest.mark.parametrize("body", SAFE)
def test_process_exec_safe(body):
    assert "CWE-78" not in _cwes(body), body


def test_shell_program_in_variable_still_flags():
    """A shell path resolved through a single assignment keeps argv dangerous."""
    body = 'prog = "/bin/bash"\nos.execl(prog, prog, "-c", cmd)'
    assert "CWE-78" in _cwes(body)


def test_untainted_shell_argv_is_clean():
    """``/bin/bash -c <const>`` carries no taint and must stay silent."""
    body = 'os.execl("/bin/bash", "/bin/bash", "-c", "ls -la")'
    assert "CWE-78" not in _cwes(body)
