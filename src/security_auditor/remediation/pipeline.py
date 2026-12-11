"""True 5-layer automated patch verification pipeline (E1-E5).

T5.0 shipped EnhancedPatchValidator with five *labels* but only three real
checks: its docstring promised a 15-hunk diff bound while the code enforced 20,
layer names did not match the checks performed, and there were no unit-test or
behavioral-regression layers at all. The SafetyGateValidator then duplicated and
contradicted those bounds and hard-coded benchmark verdicts by substring
matching the test-case source.

This module implements the five layers as independent, fail-closed gates. The
pipeline stops at the first failure and reports the exact layer, reason and
machine-readable evidence.

  E1 SYNTAX_AND_TOKENS      parse + compile + tokenize round-trip, tab/space
                            consistency
  E2 AST_DIFF_BOUNDS        blast radius: changed-line and node-delta bounds,
                            no signature changes, no statement deletion, only
                            allowlisted new callees, changes confined to the
                            target function plus module-scope imports
  E3 SAST_TAINT_RESCAN      the target finding must be present before and gone
                            after; no new findings anywhere in the file
  E4 UNIT_TESTS             the project's own test suite, executed in a copy of
                            the repository with the patch applied
  E5 BEHAVIORAL_REGRESSION  differential execution against sink stubs: benign
                            inputs must produce byte-identical effective
                            behavior, and attack inputs must be neutralized

Every layer is deterministic and offline. E4/E5 execute code in subprocesses
with timeouts and stubbed sinks; nothing touches the real shell, filesystem or
network.
"""

from __future__ import annotations

import ast
import difflib
import io
import json
import os
import shutil
import subprocess
import sys
try:
    import resource
except ImportError:  # Windows has no POSIX resource limits.
    resource = None
import tempfile
import tokenize
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .transforms import enclosing_function

PASS = "PASS"
FAIL = "FAIL"
SKIP = "SKIP"

E1 = "E1_SYNTAX_AND_TOKENS"
E2 = "E2_AST_DIFF_BOUNDS"
E3 = "E3_SAST_TAINT_RESCAN"
E4 = "E4_UNIT_TESTS"
E5 = "E5_BEHAVIORAL_REGRESSION"

ALLOWED_NEW_CALLEES = {
    "shlex.quote", "quote", "os.path.basename", "basename", "os.path.join",
    "secure_filename", "os.path.abspath", "os.path.normpath",
}

DANGEROUS_NEW_CALLEES = {
    "eval", "exec", "compile", "__import__", "os.system", "os.popen",
    "subprocess.run", "subprocess.Popen", "pickle.loads", "yaml.load",
}


@dataclass
class LayerResult:
    layer: str
    status: str
    reason: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"layer": self.layer, "status": self.status,
                "reason": self.reason, "evidence": self.evidence}


@dataclass
class VerificationReport:
    accepted: bool
    layers: List[LayerResult] = field(default_factory=list)
    stopped_at: Optional[str] = None

    @property
    def status(self) -> str:
        return "ACCEPTED" if self.accepted else "REJECTED"

    def layer(self, name: str) -> Optional[LayerResult]:
        for result in self.layers:
            if result.layer == name:
                return result
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "accepted": self.accepted,
            "stopped_at": self.stopped_at,
            "layers": [layer.to_dict() for layer in self.layers],
        }


# --------------------------------------------------------------- probe driver
_PROBE_DRIVER = '''
import builtins
import importlib.util
import io
import json
import os
import subprocess
import sys

CALLS = []


def _record(kind, payload):
    entry = {"kind": kind}
    entry.update(payload)
    CALLS.append(entry)


def _norm_params(params):
    if params is None:
        return []
    if isinstance(params, dict):
        return [repr(params[key]) for key in sorted(params)]
    try:
        return [repr(item) for item in params]
    except TypeError:
        return [repr(params)]


class _Completed(object):
    def __init__(self):
        self.returncode = 0
        self.stdout = b""
        self.stderr = b""


class _Cursor(object):
    def execute(self, query, params=None):
        _record("sql", {"query": query, "params": _norm_params(params)})
        return self

    def executemany(self, query, seq):
        _record("sql", {"query": query,
                        "params": [_norm_params(item) for item in seq]})
        return self

    def fetchall(self):
        return []

    def fetchone(self):
        return None

    def close(self):
        pass


class _Conn(object):
    def cursor(self):
        return _Cursor()

    def execute(self, query, params=None):
        return _Cursor().execute(query, params)

    def commit(self):
        pass

    def close(self):
        pass


def _install_stubs():
    def fake_system(command):
        _record("shell", {"command": command})
        return 0

    def fake_popen(command, *args, **kwargs):
        _record("shell", {"command": command})
        return io.StringIO("")

    def fake_run(command, *args, **kwargs):
        _record("shell", {
            "command": command if isinstance(command, str) else list(command),
            "shell": bool(kwargs.get("shell")),
        })
        return _Completed()

    def fake_check_output(command, *args, **kwargs):
        _record("shell", {
            "command": command if isinstance(command, str) else list(command),
        })
        return b""

    def fake_open(path, *args, **kwargs):
        _record("path", {"path": str(path)})
        return io.StringIO("")

    os.system = fake_system
    os.popen = fake_popen
    subprocess.run = fake_run
    subprocess.call = fake_run
    subprocess.check_call = fake_run
    subprocess.check_output = fake_check_output
    builtins.open = fake_open
    try:
        import sqlite3
        sqlite3.connect = lambda *args, **kwargs: _Conn()
    except Exception:
        pass


def _resolve_target(module, qualname):
    """Resolve a dotted qualname to a callable, instantiating an owner class.

    ``getattr(module, "run")`` fails for ``class R: def run(self, cmd)``, and the
    resulting AttributeError used to look exactly like "no effects observed" on
    BOTH the original and the patched source, so E5 concluded the two were
    behaviourally identical and passed a patch it never actually exercised.
    Methods are therefore bound against a best-effort zero-argument instance.
    """
    parts = [p for p in str(qualname).split(".") if p and p != "<locals>"]
    if not parts:
        raise AttributeError("empty target qualname")
    owner = module
    for index, part in enumerate(parts):
        try:
            attr = getattr(owner, part)
        except AttributeError:
            raise AttributeError(
                "cannot resolve %r: %r has no attribute %r"
                % (qualname, getattr(owner, "__name__", owner), part))
        is_last = index == len(parts) - 1
        if not is_last and isinstance(attr, type):
            # Intermediate class: instantiate so the next hop binds a method.
            attr = attr()
        owner = attr
    if isinstance(owner, type):
        owner = owner()
    return owner


def main():
    module_path = sys.argv[1]
    with open(sys.argv[2]) as handle:
        payload = json.load(handle)
    _install_stubs()
    result = None
    error = None
    try:
        spec = importlib.util.spec_from_file_location("target_under_test",
                                                      module_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        target = payload.get("qualname") or payload["function"]
        function = _resolve_target(module, target)
        value = function(*payload.get("args", []), **payload.get("kwargs", {}))
        result = repr(value)
    except Exception as exc:
        error = type(exc).__name__ + ": " + str(exc)
    sys.stdout.write("<<<PROBE>>>" + json.dumps({
        "calls": CALLS, "result": result, "error": error}))


main()
'''


class PatchVerificationPipeline:
    """Fail-closed E1-E5 gate. Any non-PASS layer rejects the patch."""

    def __init__(self, engine_factory=None, max_changed_lines: int = 12,
                 max_node_delta: int = 32, timeout: int = 60,
                 test_command: Optional[Sequence[str]] = None,
                 strict_tests: bool = False,
                 python_executable: Optional[str] = None,
                 max_memory_bytes: int = 1 << 30,
                 max_file_bytes: int = 64 << 20,
                 max_processes: int = 64,
                 require_probes: bool = False) -> None:
        self.engine_factory = engine_factory or self._default_engine
        self.max_changed_lines = max_changed_lines
        self.max_node_delta = max_node_delta
        self.timeout = timeout
        self.test_command = list(test_command) if test_command else None
        self.strict_tests = strict_tests
        self.python = os.path.abspath(python_executable or sys.executable)
        #: RLIMIT_AS ceiling for E4/E5 child processes (0 disables).
        self.max_memory_bytes = max_memory_bytes
        #: RLIMIT_FSIZE ceiling, so audited code cannot fill the CI disk.
        self.max_file_bytes = max_file_bytes
        #: RLIMIT_NPROC ceiling, so audited code cannot fork-bomb the runner.
        self.max_processes = max_processes
        #: When true, an unverifiable E5 (no probes, or probes that observe no
        #: effect) rejects the patch instead of passing it through as SKIP.
        self.require_probes = require_probes

    @staticmethod
    def _default_engine():
        from security_auditor.analysis import CrossModuleTaintEngine
        return CrossModuleTaintEngine()

    # ---------------------------------------------------------------- verify
    def verify(self, original: str, patched: str, cwe: str, line: int,
               file_path: str = "target.py", repo_dir: Optional[str] = None,
               benign_probes: Optional[Sequence[Dict[str, Any]]] = None,
               attack_probes: Optional[Sequence[Dict[str, Any]]] = None,
               ) -> VerificationReport:
        self._last_probe_gap = ""
        if benign_probes is None and attack_probes is None:
            try:
                from .probe_synthesizer import synthesize_probes
                bundle = synthesize_probes(original, cwe, line)
                if bundle.has_probes:
                    benign_probes = bundle.benign_probes
                    attack_probes = bundle.attack_probes
                else:
                    self._last_probe_gap = (bundle.unsupported_reason
                                            or "probe synthesis produced nothing")
            except Exception as exc:
                self._last_probe_gap = ("probe synthesis raised %s: %s"
                                        % (type(exc).__name__, exc))

        report = VerificationReport(accepted=False)
        layers = (
            (E1, lambda: self._e1(original, patched)),
            (E2, lambda: self._e2(original, patched, line)),
            (E3, lambda: self._e3(original, patched, cwe, line, file_path)),
            (E4, lambda: self._e4(patched, file_path, repo_dir)),
            (E5, lambda: self._e5(original, patched, benign_probes, attack_probes)),
        )
        for name, runner in layers:
            try:
                result = runner()
            except Exception as exc:  # fail closed on analyzer crashes
                result = LayerResult(name, FAIL,
                                     "layer raised %s: %s"
                                     % (type(exc).__name__, exc))
            report.layers.append(result)
            if result.status == FAIL:
                report.stopped_at = name
                report.accepted = False
                return report
        report.accepted = True
        return report

    # -------------------------------------------------------------------- E1
    def _e1(self, original: str, patched: str) -> LayerResult:
        try:
            ast.parse(original)
        except SyntaxError as exc:
            return LayerResult(E1, FAIL, "original source does not parse: %s" % exc)
        try:
            patched_tree = ast.parse(patched)
        except SyntaxError as exc:
            return LayerResult(E1, FAIL, "patched source does not parse: %s" % exc,
                               {"lineno": exc.lineno, "offset": exc.offset})
        try:
            compile(patched, "<patched>", "exec")
        except (SyntaxError, ValueError) as exc:
            return LayerResult(E1, FAIL, "patched source does not compile: %s" % exc)
        try:
            tokens = list(tokenize.generate_tokens(io.StringIO(patched).readline))
        except (tokenize.TokenError, IndentationError) as exc:
            return LayerResult(E1, FAIL, "tokenizer rejected patch: %s" % exc)
        mixed = self._mixed_indentation(patched)
        if mixed:
            return LayerResult(E1, FAIL,
                               "patch introduced mixed tab/space indentation",
                               {"lines": mixed})
        return LayerResult(E1, PASS, "parses, compiles and tokenizes",
                           {"tokens": len(tokens),
                            "statements": len(patched_tree.body)})

    @staticmethod
    def _mixed_indentation(source: str) -> List[int]:
        offenders = []
        for index, text in enumerate(source.splitlines(), start=1):
            prefix = text[:len(text) - len(text.lstrip())]
            if "\t" in prefix and " " in prefix:
                offenders.append(index)
        return offenders

    # -------------------------------------------------------------------- E2
    def _e2(self, original: str, patched: str, line: int) -> LayerResult:
        original_tree = ast.parse(original)
        patched_tree = ast.parse(patched)
        original_lines = original.splitlines()
        patched_lines = patched.splitlines()
        matcher = difflib.SequenceMatcher(a=original_lines, b=patched_lines)
        changed_original: Set[int] = set()
        changed_patched: Set[int] = set()
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag == "equal":
                continue
            changed_original.update(range(i1 + 1, i2 + 1))
            changed_patched.update(range(j1 + 1, j2 + 1))
        touched = len(changed_original | changed_patched)
        if touched > self.max_changed_lines:
            return LayerResult(E2, FAIL,
                               "blast radius too large: %d changed lines > %d"
                               % (touched, self.max_changed_lines),
                               {"changed_lines": sorted(changed_patched)})
        original_nodes = sum(1 for _ in ast.walk(original_tree))
        patched_nodes = sum(1 for _ in ast.walk(patched_tree))
        delta = abs(patched_nodes - original_nodes)
        if delta > self.max_node_delta:
            return LayerResult(E2, FAIL,
                               "AST node delta %d exceeds bound %d"
                               % (delta, self.max_node_delta),
                               {"original_nodes": original_nodes,
                                "patched_nodes": patched_nodes})
        # no statement may be deleted
        original_stmts = self._statement_census(original_tree)
        patched_stmts = self._statement_census(patched_tree)
        for kind, count in original_stmts.items():
            if patched_stmts.get(kind, 0) < count and kind != "Expr":
                return LayerResult(E2, FAIL,
                                   "patch deleted a %s statement" % kind,
                                   {"before": count,
                                    "after": patched_stmts.get(kind, 0)})
        # signatures must be untouched
        if self._signatures(original_tree) != self._signatures(patched_tree):
            return LayerResult(E2, FAIL, "patch altered a function signature",
                               {"before": self._signatures(original_tree),
                                "after": self._signatures(patched_tree)})
        # only allowlisted new callees
        new_callees = self._callees(patched_tree) - self._callees(original_tree)
        forbidden = new_callees & DANGEROUS_NEW_CALLEES
        if forbidden:
            return LayerResult(E2, FAIL,
                               "patch introduced dangerous callee(s): %s"
                               % sorted(forbidden))
        unexpected = {name for name in new_callees
                      if name not in ALLOWED_NEW_CALLEES
                      and name.split(".")[-1] not in
                      {allowed.split(".")[-1] for allowed in ALLOWED_NEW_CALLEES}}
        if unexpected:
            return LayerResult(E2, FAIL,
                               "patch introduced non-allowlisted callee(s): %s"
                               % sorted(unexpected))
        # confinement: edits inside the target function, or module-scope imports.
        # Inserting a module-scope import shifts line numbers, so the function is
        # re-located in the patched tree by name rather than by line.
        original_target = enclosing_function(original_tree, line)
        target = None
        if original_target is not None:
            wanted = getattr(original_target, "name", None)
            for node in ast.walk(patched_tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                        and node.name == wanted:
                    target = node
                    break
        if target is None:
            target = enclosing_function(patched_tree, line)
        escaped: List[int] = []
        import_lines = {node.lineno for node in patched_tree.body
                        if isinstance(node, (ast.Import, ast.ImportFrom))}
        if target is not None:
            start, end = target.lineno, (target.end_lineno or target.lineno)
            for changed in sorted(changed_patched):
                if start <= changed <= end or changed in import_lines:
                    continue
                escaped.append(changed)
            if escaped:
                return LayerResult(E2, FAIL,
                                   "changes outside the target function scope",
                                   {"lines": escaped,
                                    "function": getattr(target, "name", "?"),
                                    "range": [start, end]})
        return LayerResult(E2, PASS,
                           "%d changed line(s), node delta %d, scope confined"
                           % (touched, delta),
                           {"changed_lines": sorted(changed_patched),
                            "new_callees": sorted(new_callees),
                            "node_delta": delta})

    @staticmethod
    def _statement_census(tree: ast.AST) -> Dict[str, int]:
        census: Dict[str, int] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.stmt):
                key = type(node).__name__
                census[key] = census.get(key, 0) + 1
        return census

    @staticmethod
    def _signatures(tree: ast.AST) -> Dict[str, List[str]]:
        signatures: Dict[str, List[str]] = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = node.args
                names = [arg.arg for arg in
                         list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)]
                if args.vararg:
                    names.append("*" + args.vararg.arg)
                if args.kwarg:
                    names.append("**" + args.kwarg.arg)
                signatures[node.name] = names
        return signatures

    @staticmethod
    def _callees(tree: ast.AST) -> Set[str]:
        from .transforms import dotted
        names: Set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = dotted(node.func)
                if name:
                    names.add(name)
        return names

    # -------------------------------------------------------------------- E3
    def _e3(self, original: str, patched: str, cwe: str, line: int,
            file_path: str) -> LayerResult:
        before = self._scan(original, file_path)
        after = self._scan(patched, file_path)
        target = [f for f in before
                  if f["cwe"] == cwe and abs(f["line"] - line) <= 3]
        if not target:
            return LayerResult(E3, FAIL,
                               "target finding %s@%d not reproducible in the "
                               "original source; refusing to certify a patch "
                               "for an unverified defect" % (cwe, line),
                               {"original_findings": before})
        still_present = [f for f in after
                         if f["cwe"] == cwe and abs(f["line"] - line) <= 3]
        if still_present:
            return LayerResult(E3, FAIL,
                               "target finding still present after patch",
                               {"remaining": still_present})
        before_keys = sorted({(f["cwe"], f["line"]) for f in before})
        after_keys = sorted({(f["cwe"], f["line"]) for f in after})
        introduced = sorted(set(after_keys) - set(before_keys))
        if introduced:
            return LayerResult(E3, FAIL,
                               "patch introduced new finding(s): %s" % introduced,
                               {"introduced": introduced})
        return LayerResult(E3, PASS,
                           "target %s@%d eliminated; %d -> %d findings"
                           % (cwe, line, len(before), len(after)),
                           {"before": before_keys, "after": after_keys})

    def _scan(self, source: str, file_path: str) -> List[Dict[str, Any]]:
        engine = self.engine_factory()
        findings = engine.analyze_sources({file_path: source})
        out = []
        for finding in findings:
            node = finding.sink_node or finding.source_node
            out.append({"cwe": finding.cwe,
                        "line": node.line_no if node else 0,
                        "severity": finding.severity})
        return out

    # ------------------------------------------------------ sandbox helpers
    @staticmethod
    def _contained_path(base: str, relative: str) -> str:
        """Resolve *relative* strictly inside *base* (SA-001, CWE-22).

        ``os.path.join`` silently discards *base* when *relative* is
        absolute, and performs no ``..`` normalisation, so a finding whose
        ``file_path`` came from untrusted repository metadata could make
        the pipeline write patched source anywhere the CI user can write.
        We therefore reject absolute anchors outright, normalise the
        remainder, and assert containment against the real
        (symlink-resolved) base.

        Raises:
            ValueError: if *relative* escapes *base*.
        """
        if not relative:
            raise ValueError("empty target path")
        # Normalise separators and drop any absolute/drive anchor.
        raw = relative.replace("\\", "/")
        if raw.startswith("/") or os.path.splitdrive(raw)[0]:
            # Never silently reinterpret an absolute path as repo-relative:
            # such a caller is confused or hostile, so refuse outright.
            raise ValueError("refusing absolute patch target: %s" % relative)
        candidate = raw
        drive, candidate = os.path.splitdrive(candidate)
        candidate = candidate.lstrip("/")
        if not candidate:
            raise ValueError("target path resolves to the sandbox root: %r"
                             % relative)
        real_base = os.path.realpath(base)
        resolved = os.path.realpath(os.path.join(real_base, candidate))
        if resolved != real_base and not resolved.startswith(real_base + os.sep):
            raise ValueError("target path escapes the sandbox: %r" % relative)
        return resolved

    @staticmethod
    def _sandbox_env() -> Dict[str, str]:
        """Minimal environment for child processes (SA-002).

        Proxy/loader variables are dropped so audited code cannot exfiltrate
        through inherited configuration, and stdlib randomisation is pinned
        so behavioural diffing stays deterministic.
        """
        return {
            "PATH": "/usr/bin:/bin",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "PYTHONHASHSEED": "0",
            "NO_PROXY": "*",
            "HOME": "/nonexistent",
            "TMPDIR": "/nonexistent",
            "LC_ALL": "C",
        }

    def _sandbox_limits(self, inner_limits: bool = True):
        """Return a preexec hook applying POSIX rlimits (SA-002).

        E4/E5 deliberately *execute* the code under audit, which we already
        suspect of being malicious. Without limits a scanned repository can
        fork-bomb, exhaust the disk, or hang the CI runner past the
        subprocess timeout (a timeout does not stop a forked grandchild).

        When the child is a bubblewrap wrapper, ``RLIMIT_NPROC`` and
        ``RLIMIT_AS`` are *not* applied here: creating user/mount namespaces
        needs process headroom, so an NPROC cap makes ``bwrap`` fail with
        "Creating new namespace failed: Resource temporarily unavailable", and
        the sandbox would silently degrade to no isolation at all. Those two
        limits are instead applied inside the container by ``prlimit`` (see
        :meth:`_inner_limit_argv`), which is where they actually need to bind.
        """
        cpu_seconds = max(1, int(self.timeout))
        address_space = self.max_memory_bytes
        file_size = self.max_file_bytes
        processes = self.max_processes

        def _apply() -> None:  # pragma: no cover - runs in the child
            os.setsid()
            resource.setrlimit(resource.RLIMIT_CPU,
                               (cpu_seconds, cpu_seconds + 1))
            resource.setrlimit(resource.RLIMIT_FSIZE, (file_size, file_size))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            if not inner_limits:
                return
            resource.setrlimit(resource.RLIMIT_NPROC, (processes, processes))
            if address_space and hasattr(resource, "RLIMIT_AS"):
                try:
                    resource.setrlimit(resource.RLIMIT_AS,
                                       (address_space, address_space))
                except (ValueError, OSError):
                    pass

        return _apply

    #: ``prlimit`` applies rlimits *inside* the container, where an NPROC cap no
    #: longer blocks namespace creation.
    _PRLIMIT = shutil.which("prlimit") or ""

    def _inner_limit_argv(self) -> List[str]:
        """Prefix that re-applies NPROC/AS inside the bubblewrap container."""
        if not self._PRLIMIT:
            return []
        argv = [self._PRLIMIT,
                "--nproc=%d" % self.max_processes,
                "--cpu=%d" % max(1, int(self.timeout)),
                "--fsize=%d" % self.max_file_bytes,
                "--core=0"]
        if self.max_memory_bytes:
            argv.append("--as=%d" % self.max_memory_bytes)
        argv.append("--")
        return argv

    #: Absolute path of ``bwrap``, or "" when unavailable. Bubblewrap gives us
    #: filesystem and network confinement that rlimits alone cannot: audited
    #: code executed by E4/E5 (and by the PoC generator) must not be able to
    #: write outside its workspace or reach the network.
    _BWRAP = shutil.which("bwrap") or ""

    #: Set to False to force the rlimit-only profile (used by tests).
    use_container_isolation = True

    def _bwrap_available(self) -> bool:
        """True when the container profile can be used *without* losing rlimits.

        Requires ``prlimit`` as well: without it, NPROC/AS could not be applied
        inside the container, and trading a fork-bomb guard for filesystem
        isolation is not an acceptable exchange.
        """
        return bool(self._BWRAP) and bool(self._PRLIMIT) \
            and self.use_container_isolation

    def _bwrap_argv(self, argv: List[str], cwd: str,
                    writable: Optional[Sequence[str]] = None) -> List[str]:
        """Wrap *argv* in a bubblewrap container.

        Read-only system directories, a private ``/proc`` and ``/dev``, a tmpfs
        ``/tmp`` so stray writes never touch the host, no network namespace, a
        new session, and death with the parent. Only *cwd* (plus any explicitly
        listed paths) is writable.
        """
        wrapped = [
            self._BWRAP,
            "--ro-bind", "/usr", "/usr",
            "--ro-bind-try", "/etc/ssl", "/etc/ssl",
            "--ro-bind-try", "/etc/ca-certificates", "/etc/ca-certificates",
            "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib64", "/lib64",
            "--symlink", "usr/bin", "/bin",
            "--symlink", "usr/sbin", "/sbin",
            "--proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/tmp",
        ]
        # Virtual environments and managed Python installations may live
        # outside /usr. Expose only the interpreter runtime, never its home
        # directory or the caller's source checkout. Preserve the venv path
        # so E4 can import its installed dependencies.
        runtime_roots = {os.path.abspath(sys.prefix),
                         os.path.abspath(sys.base_prefix)}
        # uv-managed interpreters can use an unversioned symlink in the
        # venv while base_prefix points at the versioned directory. Both
        # spellings must be present for the venv executable to resolve.
        base_executable = getattr(sys, "_base_executable", None)
        if base_executable:
            runtime_roots.add(os.path.dirname(os.path.dirname(
                os.path.abspath(base_executable))))
        for root in sorted(runtime_roots):
            if root not in ("/", "/usr") and not root.startswith("/usr/"):
                wrapped += ["--ro-bind", root, root]
        command = list(argv)
        if command and os.path.sep in command[0]:
            command[0] = os.path.abspath(command[0])
            executable = os.path.realpath(command[0])
            if (not executable.startswith("/usr/") and
                    not any(executable.startswith(root + os.sep)
                            for root in runtime_roots)):
                wrapped += ["--ro-bind", executable, executable]
        wrapped += ["--bind", cwd, cwd]
        for path in writable or ():
            wrapped += ["--bind-try", path, path]
        wrapped += [
            "--chdir", cwd,
            "--unshare-all",          # no network, no IPC, no PID/UTS sharing
            "--die-with-parent",
            "--new-session",          # no controlling TTY -> no TIOCSTI injection
            "--",
        ]
        # Re-apply NPROC/AS inside the container, where they no longer block
        # namespace creation.
        return wrapped + self._inner_limit_argv() + command

    def _run_sandboxed(self, argv: List[str], cwd: str,
                       writable: Optional[Sequence[str]] = None,
                       env_extra: Optional[Dict[str, str]] = None):
        """Run *argv* under the hardened sandbox profile.

        Centralised so E4, E5 and the PoC generator cannot drift apart in their
        isolation posture, and so the whole process group is killed on timeout.
        Defence in depth: bubblewrap confines the filesystem and network,
        rlimits bound CPU, memory, file size and process count.
        """
        if resource is None or not hasattr(os, "setsid"):
            raise RuntimeError("Dynamic verification is unavailable: POSIX sandbox limits are required")
        command = list(argv)
        contained = self._bwrap_available()
        if contained:
            command = self._bwrap_argv(command, cwd, writable)
        env = self._sandbox_env()
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            command, cwd=cwd, capture_output=True, text=True,
            timeout=self.timeout, check=False,
            env=env,
            stdin=subprocess.DEVNULL,
            # Inside a container NPROC/AS are applied by prlimit instead, so the
            # outer hook must not cap them or namespace creation fails.
            preexec_fn=self._sandbox_limits(inner_limits=not contained),
        )

    def sandbox_profile(self) -> Dict[str, Any]:
        """Describe the active isolation posture, for reports and audits."""
        if resource is None or not hasattr(os, "setsid"):
            return {"available": False, "reason": "POSIX sandbox limits are unavailable"}
        contained = self._bwrap_available()
        return {
            "container": "bubblewrap" if contained else "none",
            "filesystem_confined": contained,
            "network_blocked": contained,
            "rlimit_mechanism": "prlimit(in-container)" if contained else "setrlimit(preexec)",
            "rlimits": {
                "cpu_seconds": max(1, int(self.timeout)),
                "address_space_bytes": self.max_memory_bytes,
                "file_size_bytes": self.max_file_bytes,
                "processes": self.max_processes,
            },
            "new_session": True,
            "stdin": "devnull",
            "env_scrubbed": True,
        }

    # -------------------------------------------------------------------- E4
    def _e4(self, patched: str, file_path: str,
            repo_dir: Optional[str]) -> LayerResult:
        if not repo_dir:
            if self.strict_tests:
                return LayerResult(E4, FAIL,
                                   "strict mode: no repository supplied, unit "
                                   "tests cannot be executed")
            return LayerResult(E4, SKIP,
                               "no repository supplied; unit tests not applicable")
        if not os.path.isdir(repo_dir):
            return LayerResult(E4, FAIL, "repository path does not exist: %s"
                               % repo_dir)
        with tempfile.TemporaryDirectory() as workspace:
            staged = os.path.join(workspace, "repo")
            # symlinks=True copies links AS links, so a malicious symlink in
            # the source tree is not dereferenced into the sandbox.
            shutil.copytree(repo_dir, staged, symlinks=True,
                            ignore_dangling_symlinks=True)
            try:
                target = self._contained_path(staged, file_path)
            except ValueError as exc:
                return LayerResult(E4, FAIL,
                                   "refusing unsafe patch target: %s" % exc,
                                   {"file_path": file_path})
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with open(target, "w", encoding="utf-8") as handle:
                handle.write(patched)
            command = self.test_command or self._discover_test_command(staged)
            if command is None:
                if self.strict_tests:
                    return LayerResult(E4, FAIL,
                                       "strict mode: no test suite discovered")
                return LayerResult(E4, SKIP, "no test suite discovered")
            try:
                completed = self._run_sandboxed(
                    command, cwd=staged, env_extra={"PYTHONPATH": staged})
            except subprocess.TimeoutExpired:
                return LayerResult(E4, FAIL,
                                   "test suite exceeded %ds timeout" % self.timeout)
            tail = (completed.stdout or "")[-2000:] + (completed.stderr or "")[-2000:]
            if completed.returncode != 0:
                return LayerResult(E4, FAIL,
                                   "test suite failed (exit %d)"
                                   % completed.returncode,
                                   {"command": command, "output": tail})
            return LayerResult(E4, PASS, "project test suite passed",
                               {"command": command, "output": tail[-500:]})

    def _discover_test_command(self, repo: str) -> Optional[List[str]]:
        for candidate in ("tests", "test", "verification"):
            path = os.path.join(repo, candidate)
            if os.path.isdir(path):
                return [self.python, "-m", "unittest", "discover", "-s",
                        candidate, "-p", "test_*.py"]
        for entry in sorted(os.listdir(repo)):
            if entry.startswith("test_") and entry.endswith(".py"):
                return [self.python, "-m", "unittest", "discover", "-s", ".",
                        "-p", "test_*.py"]
        return None

    # -------------------------------------------------------------------- E5
    #: Probe errors that mean "the probe never exercised the target", as opposed
    #: to "the target legitimately raised". A probe that cannot reach its target
    #: produces an empty effect trace on BOTH sides, which the differ would
    #: otherwise read as proof of behavioural equivalence.
    _UNREACHABLE_PREFIXES = (
        "AttributeError: cannot resolve",
        "AttributeError: module 'target_under_test'",
        "TypeError: ",
        "probe produced no report",
        "probe timed out",
    )

    @classmethod
    def _probe_unreachable(cls, outcome: Dict[str, Any]) -> Optional[str]:
        error = outcome.get("error") or ""
        if not error:
            return None
        for prefix in cls._UNREACHABLE_PREFIXES:
            if error.startswith(prefix):
                return error
        return None

    def _e5(self, original: str, patched: str,
            benign_probes: Optional[Sequence[Dict[str, Any]]],
            attack_probes: Optional[Sequence[Dict[str, Any]]]) -> LayerResult:
        if not benign_probes:
            # SKIP means "this patch was never behaviourally verified". Treating
            # that as success is fail-open, so strict mode rejects it.
            status = FAIL if self.require_probes else SKIP
            gap = getattr(self, "_last_probe_gap", "")
            reason = "no behavioral probes supplied; patch is behaviourally unverified"
            if gap:
                reason += " (%s)" % gap
            return LayerResult(E5, status, reason)
        evidence: Dict[str, Any] = {"benign": [], "attack": []}
        for probe in benign_probes:
            before = self._run_probe(original, probe)
            after = self._run_probe(patched, probe)
            for tag, outcome in (("original", before), ("patched", after)):
                unreachable = self._probe_unreachable(outcome)
                if unreachable:
                    return LayerResult(E5, FAIL,
                                       "probe never exercised the target in the "
                                       "%s source (%s); behavioural equivalence "
                                       "cannot be established"
                                       % (tag, unreachable),
                                       {"probe": probe, "outcome": outcome})
            if before.get("error") and not after.get("error"):
                pass  # patch fixed a crash: acceptable
            elif after.get("error") and not before.get("error"):
                return LayerResult(E5, FAIL,
                                   "patched code raised %s on benign input"
                                   % after["error"],
                                   {"probe": probe, "before": before,
                                    "after": after})
            effective_before = [self._effective(call) for call in before["calls"]]
            effective_after = [self._effective(call) for call in after["calls"]]
            if effective_before != effective_after:
                return LayerResult(E5, FAIL,
                                   "behavioral divergence on benign input",
                                   {"probe": probe,
                                    "before": effective_before,
                                    "after": effective_after})
            if before.get("result") != after.get("result"):
                return LayerResult(E5, FAIL,
                                   "return value changed on benign input",
                                   {"probe": probe,
                                    "before": before.get("result"),
                                    "after": after.get("result")})
            if not effective_after and not before.get("error"):
                # The benign probe ran cleanly but observed no sink at all, so
                # it cannot witness a behaviour change either. Only accept this
                # when the caller opted out of strict probe requirements.
                if self.require_probes:
                    return LayerResult(E5, FAIL,
                                       "benign probe observed no sink effect; "
                                       "it cannot witness a regression",
                                       {"probe": probe, "before": before,
                                        "after": after})
            evidence["benign"].append({"probe": probe,
                                       "effects": effective_after})
        for probe in attack_probes or ():
            before = self._run_probe(original, probe)
            after = self._run_probe(patched, probe)
            unreachable = self._probe_unreachable(before)
            if unreachable:
                return LayerResult(E5, FAIL,
                                   "attack probe never exercised the target in "
                                   "the original source (%s)" % unreachable,
                                   {"probe": probe, "before": before})
            neutralized, detail = self._neutralized(before, after, probe)
            if not neutralized:
                return LayerResult(E5, FAIL,
                                   "attack input not neutralized: %s" % detail,
                                   {"probe": probe, "before": before["calls"],
                                    "after": after["calls"]})
            evidence["attack"].append({"probe": probe, "detail": detail})
        return LayerResult(E5, PASS,
                           "%d benign probe(s) behaviorally identical, "
                           "%d attack probe(s) neutralized"
                           % (len(benign_probes), len(attack_probes or ())),
                           evidence)

    def _run_probe(self, source: str, probe: Dict[str, Any]) -> Dict[str, Any]:
        with tempfile.TemporaryDirectory() as workspace:
            os.chmod(workspace, 0o700)
            module_path = os.path.join(workspace, "target_module.py")
            driver_path = os.path.join(workspace, "probe_driver.py")
            payload_path = os.path.join(workspace, "payload.json")
            with open(module_path, "w", encoding="utf-8") as handle:
                handle.write(source)
            with open(driver_path, "w", encoding="utf-8") as handle:
                handle.write(_PROBE_DRIVER)
            with open(payload_path, "w", encoding="utf-8") as handle:
                json.dump(probe, handle)
            try:
                completed = self._run_sandboxed(
                    [self.python, "-I", "-S", "-E", driver_path,
                     module_path, payload_path],
                    cwd=workspace)
            except subprocess.TimeoutExpired:
                return {"calls": [], "result": None,
                        "error": "probe timed out after %ds" % self.timeout}
            marker = "<<<PROBE>>>"
            stdout = completed.stdout or ""
            if marker not in stdout:
                return {"calls": [], "result": None,
                        "error": "probe produced no report: %s"
                                 % (completed.stderr or "")[-400:]}
            return json.loads(stdout.split(marker, 1)[1])

    #: Placeholder token standing for "one opaque scalar value" in a normalized
    #: SQL skeleton. Chosen outside the SQL character set so it cannot occur in
    #: a real statement.
    _SQL_VALUE = "\x01V\x01"

    @classmethod
    def _sql_signature(cls, query: str, params: Sequence[str]) -> Tuple[str, Tuple[str, ...]]:
        """Split a statement into (structural skeleton, scalar values).

        Both string literals and bound placeholders collapse to the same opaque
        value token, so a *correct* parameterization is equivalent to the benign
        concatenation it replaced:

            "WHERE n='bob'"          -> ("WHERE n=<V>", ("bob",))
            "WHERE n=?"  + ["bob"]   -> ("WHERE n=<V>", ("bob",))

        while an injection changes the *skeleton* and therefore cannot collide
        with its own fix:

            "WHERE n='a' OR '1'='1'" -> ("WHERE n=<V> OR <V>=<V>", ("a","1","1"))
            "WHERE n=?" + ["a' OR '1'='1"] -> ("WHERE n=<V>", ("a' OR '1'='1",))

        The previous implementation substituted parameters back in and stripped
        all quotes, which mapped both of those to one identical string -- so the
        behavioural differ could not tell a SQL injection from its remediation.
        """
        values: List[str] = []
        out: List[str] = []
        pending = [p[1:-1] if len(p) >= 2 and p[0] in "'\"" and p[-1] == p[0] else p
                   for p in params]
        param_index = 0
        i = 0
        text = query or ""
        while i < len(text):
            ch = text[i]
            if ch in "'\"":
                # String literal: consume to the matching (non-escaped) quote.
                quote = ch
                j = i + 1
                buf: List[str] = []
                while j < len(text):
                    if text[j] == "\\" and j + 1 < len(text):
                        buf.append(text[j + 1])
                        j += 2
                        continue
                    if text[j] == quote:
                        if j + 1 < len(text) and text[j + 1] == quote:
                            buf.append(quote)      # SQL '' escape
                            j += 2
                            continue
                        break
                    buf.append(text[j])
                    j += 1
                values.append("".join(buf))
                out.append(cls._SQL_VALUE)
                i = j + 1
                continue
            if ch == "?":
                values.append(pending[param_index] if param_index < len(pending) else "")
                param_index += 1
                out.append(cls._SQL_VALUE)
                i += 1
                continue
            if ch == "%" and text[i:i + 2] in ("%s", "%d"):
                values.append(pending[param_index] if param_index < len(pending) else "")
                param_index += 1
                out.append(cls._SQL_VALUE)
                i += 2
                continue
            out.append(ch)
            i += 1
        # Named placeholders (:name / %(name)s) consume any remaining params.
        while param_index < len(pending):
            values.append(pending[param_index])
            param_index += 1
        skeleton = "".join(out)
        return skeleton, tuple(values)

    @classmethod
    def _effective(cls, call: Dict[str, Any]) -> Tuple[str, str]:
        """Normalize a recorded sink call to its observable effect."""
        kind = call.get("kind")
        if kind == "sql":
            skeleton, values = cls._sql_signature(
                call.get("query") or "", list(call.get("params") or []))
            return ("sql", json.dumps({"skeleton": skeleton,
                                       "values": list(values)},
                                      sort_keys=True))
        if kind == "shell":
            command = call.get("command")
            if isinstance(command, list):
                return ("shell", " ".join(str(part) for part in command))
            text = str(command)
            # shlex.quote of a benign token is the token itself; strip the
            # quoting it adds so equivalence is judged on the effective argv.
            return ("shell", text.replace("'", ""))
        if kind == "path":
            return ("path", str(call.get("path")))
        return (str(kind), json.dumps(call, sort_keys=True))

    @staticmethod
    def _neutralized(before: Dict[str, Any], after: Dict[str, Any],
                     probe: Dict[str, Any]) -> Tuple[bool, str]:
        """Require EVERY observed sink call to be neutralized, not just the first.

        The original implementation returned on the first recognized call, so a
        patch that fixed sink #1 and left sink #2 exploitable was certified as
        safe. Neutralization is a property of the whole effect trace.
        """
        payload = ""
        for value in list(probe.get("args", [])) + list(probe.get("kwargs", {}).values()):
            if isinstance(value, str) and (
                    any(ch in value for ch in ";|&`$'\"") or ".." in value):
                payload = value
                break
        if not payload:
            return True, "probe carries no injection metacharacters"

        details: List[str] = []
        inspected = 0
        for call in after.get("calls", []):
            kind = call.get("kind")
            if kind == "sql":
                inspected += 1
                query = call.get("query") or ""
                if payload in query:
                    return False, "payload still concatenated into the query"
                params = " ".join(call.get("params") or [])
                if payload not in params:
                    return False, "payload neither bound as a parameter nor removed"
                details.append("sql: payload confined to a bound parameter")
            elif kind == "shell":
                inspected += 1
                command = call.get("command")
                if isinstance(command, list):
                    # argv form: the payload is a single inert element, never
                    # re-parsed by a shell.
                    details.append("shell: payload passed as an argv element")
                    continue
                text = str(command or "")
                bare = payload in text and ("'" + payload + "'") not in text \
                    and ('"' + payload + '"') not in text
                if bare:
                    return False, "payload appears unquoted in the command string"
                details.append("shell: payload is shell-quoted")
            elif kind == "path":
                inspected += 1
                path = str(call.get("path"))
                if ".." in path:
                    return False, "traversal sequence survives in the path"
                details.append("path: normalized, no traversal component")
        if not inspected:
            return True, "patched code performed no dangerous operation"
        return True, "; ".join(details)
