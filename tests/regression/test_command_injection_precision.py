"""CWE-78 precision: the subprocess argv-list form is not command injection.

``subprocess.run(["ping", ip])`` passes each list element as a separate
argument, so a tainted element is never shell-interpreted. Only the string
form, or a tainted ``argv[0]`` under ``shell=True``, is a live command sink.
Grounded in the semgrep-rules corpus (``django/.../subprocess-injection.py``
marks the argv-list-without-shell case ``# ok``); GUN used to flag it.
"""
import os
import sys

import pytest


from security_auditor.analysis import CrossModuleTaintEngine


def cwes(src: str):
    engine = CrossModuleTaintEngine()
    return {f.cwe for f in engine.analyze_source_code(src, file_path="t.py")}


def test_argv_list_without_shell_is_clean():
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    ip = request.POST.get('ip')\n"
        "    subprocess.run(['ping', ip])\n"
    )
    assert "CWE-78" not in cwes(src)


def test_argv_tuple_without_shell_is_clean():
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    ip = request.POST.get('ip')\n"
        "    subprocess.check_output(('ls', ip))\n"
    )
    assert "CWE-78" not in cwes(src)


def test_argv_list_with_tainted_program_name_still_flags():
    # A tainted argv[0] lets the attacker pick which program runs -- command
    # execution even without a shell -- so the list form must stay flagged.
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    cmd = request.POST.get('cmd')\n"
        "    ip = request.POST.get('ip')\n"
        "    subprocess.call([cmd, ip])\n"
    )
    assert "CWE-78" in cwes(src)


def test_argv_list_held_in_variable_is_clean():
    # The argv list is built in a variable then passed -- the constness of a
    # safe argv[0] must propagate through the single assignment.  Modelled on
    # GoogleCloudPlatform/python-docs-samples alm/ui-examples/app.py.
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    service_account = request.form.get('service_account')\n"
        "    token_cmd = [\n"
        "        'gcloud', 'auth', 'print-access-token',\n"
        "        f'--impersonate-service-account={service_account}',\n"
        "    ]\n"
        "    subprocess.check_output(token_cmd, text=True)\n"
    )
    assert "CWE-78" not in cwes(src)


def test_argv_variable_with_tainted_program_still_flags():
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    prog = request.form.get('prog')\n"
        "    cmd = [prog, 'arg']\n"
        "    subprocess.check_output(cmd)\n"
    )
    assert "CWE-78" in cwes(src)


def test_argv_variable_shell_interpreter_still_flags():
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    x = request.form.get('x')\n"
        "    cmd = ['bash', '-c', x]\n"
        "    subprocess.call(cmd)\n"
    )
    assert "CWE-78" in cwes(src)


def test_argv_variable_reassigned_stays_conservative():
    # Two different list bindings -> unknown shape -> keep flowing (recall-safe).
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    x = request.form.get('x')\n"
        "    cmd = ['ls']\n"
        "    cmd = ['ping', x]\n"
        "    subprocess.run(cmd)\n"
    )
    assert "CWE-78" in cwes(src)


def test_string_form_with_shell_true_still_flags():
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    ip = request.POST.get('ip')\n"
        "    subprocess.run('ping ' + ip, shell=True)\n"
    )
    assert "CWE-78" in cwes(src)


def test_argv_list_with_shell_true_still_flags():
    # With shell=True the first list element is the command the shell runs,
    # so a tainted argv[0] is genuine injection -- must stay flagged.
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    ip = request.POST.get('ip')\n"
        "    subprocess.run([ip, 'x'], shell=True)\n"
    )
    assert "CWE-78" in cwes(src)


@pytest.mark.parametrize("argv", [
    "['bash', '-c', x]",     # shell interpreter runs argv[2] as a command
    "['/bin/sh', x]",        # path-qualified shell
    "['python2', x]",        # interpreter runs the file/expr in argv[1]
    "['node', x]",
    "['git', '-c', x]",      # -c makes a benign program execute config/code
])
def test_shell_or_interpreter_argv0_still_flags(argv):
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    x = request.POST.get('x')\n"
        f"    subprocess.call({argv})\n"
    )
    assert "CWE-78" in cwes(src)


@pytest.mark.parametrize("argv", [
    "['ping', ip]",
    "['ls', ip]",
    "['git', 'clone', ip]",
])
def test_benign_program_argv_list_is_clean(argv):
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    ip = request.POST.get('ip')\n"
        f"    subprocess.run({argv})\n"
    )
    assert "CWE-78" not in cwes(src)


def test_os_system_string_still_flags():
    # os.system always shells; unaffected by the subprocess argv rule.
    src = (
        "import os\n"
        "def v(request):\n"
        "    ip = request.POST.get('ip')\n"
        "    os.system('ping ' + ip)\n"
    )
    assert "CWE-78" in cwes(src)


def test_variable_argv_still_flags():
    # A non-literal argv (variable holding a list) has unknown shape, so GUN
    # keeps flowing it -- recall is preserved for the case it cannot prove safe.
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    ip = request.POST.get('ip')\n"
        "    argv = build(ip)\n"
        "    subprocess.run(argv, shell=True)\n"
    )
    assert "CWE-78" in cwes(src)


# --------------------------------------------- ``-e`` is not a code flag alone

def test_git_dash_e_argument_is_not_command_injection():
    # ``git cat-file -e <ref>`` asks whether an object exists; ``-e`` here is an
    # ordinary git flag, not ``perl -e``. Found on crewai
    # scripts/docs/freeze_historical_versions.py:86.
    src = (
        "import subprocess\n"
        "def v(tag, path):\n"
        "    subprocess.run(['git', 'cat-file', '-e', f'{tag}:{path}'], capture_output=True)\n"
    )
    assert "CWE-78" not in cwes(src)


def test_interpreter_dash_e_still_flags():
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    code = request.POST.get('code')\n"
        "    subprocess.run(['perl', '-e', code])\n"
    )
    assert "CWE-78" in cwes(src)


def test_dash_c_stays_dangerous_without_an_interpreter_word():
    # ``git -c core.pager=<command>`` executes, so ``-c`` is not gated on an
    # interpreter appearing in the argv.
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    opt = request.POST.get('opt')\n"
        "    subprocess.run(['git', '-c', opt, 'status'])\n"
    )
    assert "CWE-78" in cwes(src)


def test_wrapper_invoking_python_dash_c_still_flags():
    # ``uv run python -c <script> <arg>``: an interpreter really is in the argv.
    src = (
        "import subprocess\n"
        "def v(request):\n"
        "    arg = request.POST.get('a')\n"
        "    subprocess.run(['uv', 'run', 'python', '-c', 'import sys', arg])\n"
    )
    assert "CWE-78" in cwes(src)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
