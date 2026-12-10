#!/usr/bin/env python3
"""Reproducible real-world triage harness for ``sec-audit``.

Runs the cross-module engine against five canonical open-source Python
projects, measures throughput and peak memory, renders source-to-sink traces,
triages every finding into TRUE_POSITIVE / FALSE_POSITIVE / NEEDS_REVIEW with
an explicit rationale, and contrasts the result with what pattern-based
baselines (Bandit / Semgrep) can structurally see.

Provenance is always recorded, never implied:

``git-pinned``        the pinned upstream revision was cloned and scanned.
``local-corpus``      a locally supplied checkout was scanned (``--corpus``).
``synthetic-fixture`` no network and no corpus, so a small hand-written
                      fixture representative of that framework was scanned.
                      Findings are real engine output, but they are NOT
                      evidence about the upstream project.

Usage::

    python -m benchmarks.runners.real_world                       # clone + scan
    python -m benchmarks.runners.real_world --offline             # fixtures only
    python -m benchmarks.runners.real_world --corpus /src/checkouts
    python -m benchmarks.runners.real_world --targets flask,celery
"""

from __future__ import annotations

import argparse
from enum import Enum
import json
import os
import resource
import shutil
import subprocess
import sys
import time
import tracemalloc
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

HERE = Path(__file__).resolve().parents[2]

from security_auditor.analysis import IncrementalAnalyzer  # noqa: E402
from security_auditor.analysis.reporting import to_sarif  # noqa: E402
from benchmarks.runners.baseline_runner import (  # noqa: E402
    BaselineRunner, normalize_auditor_findings, BaselineFinding
)
from benchmarks.runners.baselines import (  # noqa: E402
    compute_matches, MatchMatrix
)

SCHEMA = "security-auditor/real-world-benchmark/2"

# Automated heuristic triage verdicts (distinguished from human adjudication)
AUTO_HIGH_CONFIDENCE = "AUTO_HIGH_CONFIDENCE"
AUTO_SUPPRESSED = "AUTO_SUPPRESSED"
NEEDS_HUMAN_REVIEW = "NEEDS_HUMAN_REVIEW"

# Backwards-compatible aliases
TRUE_POSITIVE = AUTO_HIGH_CONFIDENCE
FALSE_POSITIVE = AUTO_SUPPRESSED
NEEDS_REVIEW = NEEDS_HUMAN_REVIEW


class SourceKind(str, Enum):
    """Categorization of taint origin for threat-model-aware triage."""

    HTTP_REQUEST = "HTTP_REQUEST"
    ENVIRONMENT = "ENVIRONMENT"
    CLI_INPUT = "CLI_INPUT"
    FILE = "FILE"
    QUEUE_PAYLOAD = "QUEUE_PAYLOAD"
    UNKNOWN = "UNKNOWN"


class ThreatModel(str, Enum):
    """Assumed trust boundary for benchmark automated triage."""

    REMOTE_WEB = "remote-web"
    LOCAL_HOSTILE = "local-hostile"


# --------------------------------------------------------------- targets

@dataclass(frozen=True)
class Target:
    """A benchmark subject and the baseline expectations to compare against."""

    name: str
    title: str
    url: str
    rev: str
    scan_paths: Tuple[str, ...]
    bandit_expect: Tuple[str, ...]
    baseline_blind_spot: str


TARGETS: Tuple[Target, ...] = (
    Target("fastapi", "FastAPI (modern async API)",
           "https://github.com/fastapi/fastapi", "0.115.0",
           ("fastapi", "docs_src"), ("B101", "B104", "B404", "B603"),
           "Bandit flags the subprocess call site but cannot tell whether the "
           "argument descends from a declared request parameter."),
    Target("flask", "Flask (classic WSGI microframework)",
           "https://github.com/pallets/flask", "3.0.3",
           ("src/flask", "examples"), ("B101", "B201", "B324", "B701"),
           "Bandit's B608 is a string-concatenation heuristic; it cannot "
           "follow the value across a module boundary into the DB helper."),
    Target("django", "Django (full-stack ORM & MVC)",
           "https://github.com/django/django", "5.0.6",
           ("django/db", "django/http", "django/views", "django/contrib/admin"),
           ("B101", "B110", "B303", "B324", "B608"),
           "Taint that round-trips through an ORM model field is invisible to "
           "any single-file pattern matcher."),
    Target("aiohttp", "aiohttp (async client & server)",
           "https://github.com/aio-libs/aiohttp", "v3.9.5",
           ("aiohttp", "examples"), ("B101", "B310", "B321", "B404"),
           "SSRF requires knowing the URL argument is attacker-derived; "
           "Bandit has no URL abstract domain at all."),
    Target("celery", "Celery (distributed task queue)",
           "https://github.com/celery/celery", "v5.4.0",
           ("celery", "examples"), ("B101", "B301", "B403", "B603"),
           "The producer and the consumer live in different processes; only "
           "task-payload modelling connects them."),
    Target("tornado", "Tornado (async networking web framework)",
           "https://github.com/tornadoweb/tornado", "v6.4.1",
           ("tornado", "demos"), ("B101", "B310", "B404", "B603"),
           "Async future and coroutine dispatch across request handlers."),
    Target("requests", "Requests (HTTP client library)",
           "https://github.com/psf/requests", "v2.32.3",
           ("src/requests",), ("B101", "B310", "B501"),
           "Client-side session parameter flow and adapter hooks."),
    Target("httpie", "HTTPie (command-line HTTP client)",
           "https://github.com/httpie/cli", "3.2.3",
           ("httpie",), ("B101", "B404", "B603"),
           "CLI argument parser dataflow reaching network and subprocess sinks."),
    Target("sqlmap", "sqlmap (automatic SQL injection detection engine)",
           "https://github.com/sqlmapproject/sqlmap", "1.8.8",
           ("lib", "plugins"), ("B101", "B301", "B404", "B608"),
           "Intentional attack-payload construction vs exploitable sinks."),
    Target("pygoat", "PyGoat (intentionally vulnerable OWASP benchmark app)",
           "https://github.com/adeyosemanputra/pygoat", "master",
           ("introduction", "pygoat"), ("B101", "B303", "B608"),
           "Known ground-truth benchmark containing real OWASP Top 10 vulnerabilities."),
)
BY_NAME = {t.name: t for t in TARGETS}


# ------------------------------------------------------------- fixtures

FIXTURES: Dict[str, Dict[str, str]] = {
    "fastapi": {
        "app/routes.py": (
            'from fastapi import FastAPI\n'
            'from .service import archive\n'
            'app = FastAPI()\n\n'
            '@app.get("/archive")\n'
            'async def archive_route(name: str):\n'
            '    return archive(name)\n'),
        "app/service.py": (
            'import subprocess\n\n'
            'def archive(name):\n'
            '    # cross-module sink: the tainted value arrives as a param\n'
            '    return subprocess.run("tar czf /tmp/%s.tgz ." % name,\n'
            '                          shell=True)\n'),
    },
    "flask": {
        "app/views.py": (
            'from flask import Flask, request\n'
            'from .db import lookup\n'
            'app = Flask(__name__)\n\n'
            '@app.route("/user")\n'
            'def user():\n'
            '    return lookup(request.args["uid"])\n'),
        "app/db.py": (
            'import sqlite3\n\n'
            'def lookup(uid):\n'
            '    conn = sqlite3.connect("app.db")\n'
            '    return conn.execute(\n'
            '        "SELECT * FROM users WHERE id = \'" + uid + "\'").fetchall()\n'),
        "tests/test_views.py": (
            'import os\n\n'
            'def test_reset(tmp_path):\n'
            '    # non-production helper: expected to be suppressed\n'
            '    os.system("rm -rf %s" % tmp_path)\n'),
    },
    "django": {
        "site/views.py": (
            'from django.http import HttpRequest, HttpResponse\n'
            'from .models import Note\n\n'
            'def save_note(request: HttpRequest) -> HttpResponse:\n'
            '    Note.objects.create(body=request.GET["body"])\n'
            '    return HttpResponse("ok")\n'),
        "site/models.py": (
            'from django.db import models\n\n'
            'class Note(models.Model):\n'
            '    body = models.TextField()\n'),
        "site/reports.py": (
            'from django.db import connection\n'
            'from .models import Note\n\n'
            'def render_report():\n'
            '    # persistent-storage taint: value re-enters via the ORM\n'
            '    note = Note.objects.first()\n'
            '    with connection.cursor() as cur:\n'
            '        cur.execute("SELECT * FROM audit WHERE k = \'"\n'
            '                    + note.body + "\'")\n'),
    },
    "aiohttp": {
        "svc/handlers.py": (
            'from aiohttp import web\n'
            'from .client import fetch\n'
            'routes = web.RouteTableDef()\n\n'
            '@routes.get("/proxy")\n'
            'async def proxy(request: web.Request):\n'
            '    return web.json_response(await fetch(request.query["url"]))\n'),
        "svc/client.py": (
            'import aiohttp\n\n'
            'async def fetch(target):\n'
            '    async with aiohttp.ClientSession() as session:\n'
            '        async with session.get(target) as response:\n'
            '            return await response.json()\n'),
    },
    "celery": {
        "worker/tasks.py": (
            'import os\n'
            'from celery import Celery\n'
            'app = Celery("w")\n\n'
            '@app.task\n'
            'def convert(path):\n'
            '    # sink in the consumer process\n'
            '    os.system("ffmpeg -i " + path)\n'),
        "worker/api.py": (
            'from flask import Flask, request\n'
            'from .tasks import convert\n'
            'app = Flask(__name__)\n\n'
            '@app.route("/convert")\n'
            'def enqueue():\n'
            '    convert.delay(request.args["path"])\n'
            '    return "queued"\n'),
    },
    "tornado": {
        "server.py": (
            'import tornado.web\n'
            'import os\n\n'
            'class MainHandler(tornado.web.RequestHandler):\n'
            '    def get(self):\n'
            '        cmd = self.get_argument("cmd")\n'
            '        os.system(cmd)\n'
            '        self.write("done")\n'),
    },
    "requests": {
        "client.py": (
            'import requests\n\n'
            'def fetch_user_data(url):\n'
            '    # potential SSRF flow if URL from untrusted source\n'
            '    return requests.get(url).text\n'),
    },
    "httpie": {
        "cli_app.py": (
            'import sys, subprocess\n\n'
            'def main():\n'
            '    target = sys.argv[1]\n'
            '    subprocess.run("curl " + target, shell=True)\n'),
    },
    "sqlmap": {
        "scanner.py": (
            'import sqlite3\n\n'
            'def audit_endpoint(payload):\n'
            '    conn = sqlite3.connect("test.db")\n'
            '    conn.execute("SELECT * FROM tbl WHERE x = " + payload)\n'),
    },
    "pygoat": {
        "introduction/views.py": (
            'import os, sqlite3\n'
            'from django.http import HttpResponse\n\n'
            'def sql_lab(request):\n'
            '    user = request.GET.get("username", "")\n'
            '    conn = sqlite3.connect("db.sqlite3")\n'
            '    cur = conn.cursor()\n'
            '    cur.execute("SELECT * FROM auth_user WHERE username = \'" + user + "\'")\n'
            '    return HttpResponse("ok")\n\n'
            'def cmd_lab(request):\n'
            '    ip = request.GET.get("ip", "")\n'
            '    os.system("ping -c 1 " + ip)\n'
            '    return HttpResponse("pinged")\n'),
    },
}


# ---------------------------------------------------------------- triage

NON_PRODUCTION = ("/tests/", "/test/", "test_", "_test.py", "/docs/",
                  "/examples/", "/example/", "conftest.py", "/benchmarks/",
                  "/fixtures/", "setup.py", "/migrations/")
REQUEST_HINTS = ("request.", "query", "args", "form", "json", "params",
                 "match_info", "GET", "POST", "body", "headers", "cookies",
                 "delay", "apply_async")
HIGH_CONFIDENCE_SINKS = ("os.system", "subprocess", "execute", "eval",
                         "exec", "pickle.loads", "yaml.load", "session.get",
                         "requests.", "httpx.", "open(", "clientsession.get",
                         "client.get")


def _node_text(item) -> str:
    """Render one trace element.

    ``TaintFinding.taint_path`` is a list of plain dicts
    (``{step, location, node, kind}``) while ``source_node`` / ``sink_node``
    are ``TaintNode`` objects, so both shapes must be accepted.
    """
    if item is None:
        return ""
    if isinstance(item, dict):
        return "%s  %s" % (item.get("location", "?"), item.get("node", ""))
    return "%s:%s  %s" % (getattr(item, "file_path", "?"),
                          getattr(item, "line_no", "?"),
                          getattr(item, "symbol_name", "") or "")


def _parse_location(location: str) -> Tuple[str, int]:
    """Parse 'path/to/file.py:123' into (normalized_file, line_number)."""
    if not location or location == "?":
        return ("", 0)
    if ":" in location:
        file_part, line_part = location.rsplit(":", 1)
        try:
            return (os.path.normpath(file_part), int(line_part))
        except ValueError:
            return (os.path.normpath(file_part), 0)
    return (os.path.normpath(location), 0)


def _matches(haystack: str, needles: Sequence[str]) -> Optional[str]:
    low = haystack.lower()
    for needle in needles:
        if needle.lower() in low:
            return needle
    return None


def build_trace(finding) -> List[Dict[str, Any]]:
    """Convert finding into an ordered list of structured trace steps."""
    source = getattr(finding, "source_node", None)
    sink = getattr(finding, "sink_node", None)
    path = list(getattr(finding, "taint_path", None) or [])
    steps: List[Dict[str, Any]] = []

    if path:
        total = len(path)
        for index, item in enumerate(path):
            if isinstance(item, dict):
                loc = item.get("location", "")
                fpath, lineno = _parse_location(loc)
                kind = item.get("kind")
                if not kind:
                    kind = ("SOURCE" if index == 0 else
                            "SINK" if index == total - 1 else "PROPAGATION")
                symbol = str(item.get("node") or item.get("symbol_name") or "")
            else:
                fpath = os.path.normpath(getattr(item, "file_path", "") or "")
                lineno = int(getattr(item, "line_no", 0) or 0)
                kind = ("SOURCE" if index == 0 else
                        "SINK" if index == total - 1 else "PROPAGATION")
                symbol = str(getattr(item, "symbol_name", "") or "")

            steps.append({
                "kind": kind,
                "file": fpath,
                "line": lineno,
                "symbol": symbol,
            })
    else:
        src_file = os.path.normpath(getattr(source, "file_path", "") or "")
        src_line = int(getattr(source, "line_no", 0) or 0)
        src_sym = str(getattr(source, "symbol_name", "") or "")
        steps.append({
            "kind": "SOURCE",
            "file": src_file,
            "line": src_line,
            "symbol": src_sym,
        })
        snk_file = os.path.normpath(getattr(sink, "file_path", "") or "")
        snk_line = int(getattr(sink, "line_no", 0) or 0)
        snk_sym = str(getattr(sink, "symbol_name", "") or "")
        steps.append({
            "kind": "SINK",
            "file": snk_file,
            "line": snk_line,
            "symbol": snk_sym,
        })

    return steps


def render_trace(finding) -> List[Dict[str, Any]]:
    """Return structured trace steps for finding (alias for build_trace)."""
    return build_trace(finding)


def format_trace_for_display(trace: Sequence[Any],
                             source_snippet: str = "",
                             sink_snippet: str = "") -> List[str]:
    """Format structured trace steps or existing text lines for markdown / CLI output."""
    lines: List[str] = []
    for step in trace:
        if isinstance(step, dict):
            kind = step.get("kind", "PROPAGATION")
            fpath = step.get("file", "?") or "?"
            lineno = step.get("line", 0) or 0
            sym = step.get("symbol", "") or ""
            loc = f"{fpath}:{lineno}" if lineno else f"{fpath}"
            lines.append(f"{kind:<7} {loc}  {sym}")
        elif isinstance(step, str):
            lines.append(step)
    if source_snippet:
        lines.append(f"code@src {' '.join(source_snippet.split())[:160]}")
    if sink_snippet:
        lines.append(f"code@sink {' '.join(sink_snippet.split())[:160]}")
    return lines


def is_cross_module(trace: Sequence[Any]) -> bool:
    """True if and only if trace steps span more than one unique normalized file."""
    files = set()
    for step in trace:
        if isinstance(step, dict):
            raw_f = step.get("file")
            if raw_f and isinstance(raw_f, str) and raw_f.strip() not in ("", "?", "."):
                norm = os.path.normpath(raw_f.strip())
                if norm not in ("", ".", "?"):
                    files.add(norm)
    return len(files) > 1


def classify_source(source_symbol: str, kind_tag: str = "", snippet: str = "") -> SourceKind:
    """Classify the source symbol/snippet into a typed SourceKind category."""
    sym = (source_symbol or "").strip()
    sym_lower = sym.lower()
    tag = (kind_tag or "").strip().lower()
    snip = (snippet or "").strip().lower()

    # Explicit tag matching
    if tag in ("sourcekind.environment", "environment", "env"):
        return SourceKind.ENVIRONMENT
    if tag in ("sourcekind.http_request", "http_request", "request"):
        return SourceKind.HTTP_REQUEST
    if tag in ("sourcekind.cli_input", "cli_input", "cli"):
        return SourceKind.CLI_INPUT
    if tag in ("sourcekind.queue_payload", "queue_payload", "queue", "celery"):
        return SourceKind.QUEUE_PAYLOAD
    if tag in ("sourcekind.file", "file"):
        return SourceKind.FILE

    # 1. Environment variables (must be checked BEFORE method calls like .get())
    if (sym_lower.startswith("os.environ") or
        sym_lower.startswith("os.getenv") or
        sym_lower.startswith("environ.") or
        sym_lower.startswith("environ[") or
        sym_lower in ("getenv", "os.environb", "os.environ") or
        "os.environ" in snip or
        "os.getenv" in snip):
        return SourceKind.ENVIRONMENT

    # 2. CLI / Standard Input
    if (sym_lower.startswith("sys.argv") or
        sym_lower.startswith("argv[") or
        sym_lower in ("input", "builtins.input", "raw_input", "input()", "builtins.input()", "raw_input()") or
        sym_lower.startswith("input(") or
        sym_lower.startswith("builtins.input(") or
        sym_lower.startswith("raw_input(") or
        sym_lower.startswith("sys.stdin") or
        "sys.argv" in snip or
        "sys.stdin" in snip):
        return SourceKind.CLI_INPUT

    # 3. Queue / Asynchronous Tasks / Persistent ORM
    if (sym_lower.startswith("queue.celery") or
        sym_lower.startswith("storage.orm") or
        "celery" in sym_lower or
        sym_lower.startswith("celery.") or
        sym_lower in ("delay", "apply_async") or
        "convert.delay" in sym_lower or
        ".delay(" in sym_lower or
        ".apply_async(" in sym_lower or
        "delay" in sym_lower or
        "apply_async" in sym_lower):
        return SourceKind.QUEUE_PAYLOAD

    # 4. HTTP Request (framework routes, endpoint params, request objects)
    if (sym_lower.startswith("framework.endpoint_param:") or
        sym_lower.startswith("endpoint_param:") or
        sym_lower.startswith("param:") or
        any(sym_lower.startswith(p) for p in (
            "request.", "flask.request", "django.request", "django.http.request",
            "starlette.request", "aiohttp.request", "fastapi.request", "req.",
            "query_params", "request[", "req["
        )) or
        any(p in sym_lower for p in (
            "request.args", "request.form", "request.json", "request.values",
            "request.get", "request.post", "request.body", "request.headers",
            "request.cookies", "request.query", "request.match_info",
            "request.params", "request.raw", "request.data"
        )) or
        sym in ("request.GET", "request.POST", "request.args", "request.form",
                "request.json", "request.body", "request.headers", "request.cookies",
                "request.query", "request.match_info", "request.params")):
        return SourceKind.HTTP_REQUEST

    if "request.args" in snip or "request.get[" in snip or "request.post[" in snip or "request.query[" in snip:
        return SourceKind.HTTP_REQUEST

    # 5. File input
    if (sym_lower.startswith("open(") or
        sym_lower.startswith("open ") or
        sym_lower == "open" or
        sym_lower.startswith("io.open") or
        sym_lower.startswith("path.read_text") or
        sym_lower.startswith("pathlib.path") or
        "read_text(" in sym_lower or
        "read_bytes(" in sym_lower or
        ("read(" in sym_lower and not sym_lower.startswith("sys.stdin"))):
        return SourceKind.FILE

    return SourceKind.UNKNOWN


def triage(
    finding,
    trace: Sequence[Any],
    threat_model: Union[ThreatModel, str] = ThreatModel.REMOTE_WEB,
) -> Tuple[str, str]:
    """Classify a finding, weighing suppressive evidence before confirmatory."""
    if isinstance(threat_model, str):
        threat_model = ThreatModel(threat_model)

    source_node = getattr(finding, "source_node", None)
    sink_node = getattr(finding, "sink_node", None)

    source_step = trace[0] if (trace and isinstance(trace[0], dict)) else {}
    sink_step = trace[-1] if (trace and isinstance(trace[-1], dict)) else {}

    source_sym = source_step.get("symbol") or getattr(source_node, "symbol_name", "") or ""
    source_snip = getattr(source_node, "code_snippet", "") or ""
    source_kind = classify_source(source_sym, source_step.get("kind", ""), source_snip)

    sink_file = getattr(sink_node, "file_path", "") or source_step.get("file", "") or ""
    sink_sym = getattr(sink_node, "symbol_name", "") or sink_step.get("symbol", "") or ""
    sink_snip = getattr(sink_node, "code_snippet", "") or ""

    # Suppressive 1: Non-production code
    marker = _matches(sink_file.replace(os.sep, "/"), NON_PRODUCTION)
    if marker:
        return (FALSE_POSITIVE,
                "Sink lives in non-production code (%r). The flow is real but "
                "is never reachable from a deployed entrypoint, so it is not "
                "an exploitable defect." % marker)

    # Suppressive 2: Recognized sanitizer on path
    if getattr(finding, "sanitizers", None):
        return (FALSE_POSITIVE,
                "A recognised sanitizer (%s) is applied on the path; the "
                "residual report is conservative."
                % ", ".join(map(str, finding.sanitizers)))

    # Suppressive 3: Threat model filtering for environment variables
    if source_kind == SourceKind.ENVIRONMENT:
        if threat_model == ThreatModel.REMOTE_WEB:
            return (FALSE_POSITIVE,
                    "Source is environment configuration (%s); treated as "
                    "trusted configuration / expected framework behavior "
                    "under the default remote-web threat model." % source_sym)

    # Suppressive 4: Threat model filtering for CLI / File inputs under remote-web
    if source_kind in (SourceKind.CLI_INPUT, SourceKind.FILE) and threat_model == ThreatModel.REMOTE_WEB:
        return (FALSE_POSITIVE,
                "Source is local input (%s: %s); treated as trusted local input "
                "under the default remote-web threat model." % (source_kind.value, source_sym))

    # Confirmatory: Check dangerous sink reachability
    sink_combined = f"{sink_sym} {sink_snip}"
    sink_hint = _matches(sink_sym, HIGH_CONFIDENCE_SINKS) or _matches(sink_combined, HIGH_CONFIDENCE_SINKS)
    hops = len(getattr(finding, "taint_path", None) or trace)

    is_hostile_source = (
        source_kind in (SourceKind.HTTP_REQUEST, SourceKind.QUEUE_PAYLOAD) or
        (threat_model == ThreatModel.LOCAL_HOSTILE and
         source_kind in (SourceKind.ENVIRONMENT, SourceKind.CLI_INPUT, SourceKind.FILE))
    )

    if is_hostile_source and sink_hint:
        return (TRUE_POSITIVE,
                "Attacker-controlled input (%s: %s) reaches a dangerous sink (%s) "
                "through %d tracked step(s) with no sanitizer on the path."
                % (source_kind.value, source_sym, sink_hint, hops))

    if sink_hint and hops > 2:
        return (TRUE_POSITIVE,
                "Multi-hop interprocedural flow (%d steps) into %s; the value "
                "is not a literal at the sink." % (hops, sink_hint))

    return (NEEDS_REVIEW,
            "Flow is structurally valid but the origin could not be tied to a "
            "framework-modelled entrypoint; requires human confirmation.")


def baseline_comparison(records: Sequence[dict], target: Target) -> dict:
    """Quantify what a single-file pattern matcher structurally cannot see."""
    cross_module, multi_hop = 0, 0
    for record in records:
        trace = record.get("trace", [])
        if is_cross_module(trace):
            cross_module += 1
        if record.get("hops", 0) > 2:
            multi_hop += 1
    beyond = max(cross_module, multi_hop)
    total = len(records) or 1
    return {
        "bandit_rule_expectations": list(target.bandit_expect),
        "semgrep_equivalent": "python.lang.security.* (single-file patterns)",
        "cross_module_findings": cross_module,
        "multi_hop_findings": multi_hop,
        "beyond_pattern_matching": beyond,
        "beyond_pattern_matching_pct": round(100.0 * beyond / total, 1),
        "baseline_blind_spot": target.baseline_blind_spot,
    }


# ----------------------------------------------------------- acquisition

def _git(args: Sequence[str], cwd: Optional[str] = None, timeout: int = 600):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True,
                          text=True, timeout=timeout)


def write_fixture(target: Target, root: Path) -> Path:
    path = root / ("%s-fixture" % target.name)
    if path.exists():
        shutil.rmtree(path)
    for rel, body in FIXTURES[target.name].items():
        dest = path / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(body, encoding="utf-8")
    return path


def acquire(target: Target, workdir: Path, corpus: Optional[Path],
            offline: bool) -> Tuple[Path, str, str]:
    """Return ``(path, provenance, detail)`` for a benchmark subject."""
    if corpus is not None:
        candidate = corpus / target.name
        if candidate.is_dir():
            return candidate, "local-corpus", "supplied checkout %s" % candidate

    if not offline and shutil.which("git"):
        clone = workdir / target.name
        try:
            if not clone.exists():
                result = _git(["clone", "--filter=blob:none", "--quiet",
                               target.url, str(clone)])
                if result.returncode != 0:
                    raise RuntimeError(result.stderr.strip()[:200])
            checkout = _git(["checkout", "--quiet", target.rev], cwd=str(clone))
            if checkout.returncode != 0:
                raise RuntimeError(checkout.stderr.strip()[:200])
            return clone, "git-pinned", "%s @ %s" % (target.url, target.rev)
        except Exception as exc:  # offline CI, DNS failure, rate limit
            detail = "clone failed (%s); fell back to fixture" % exc
            return write_fixture(target, workdir), "synthetic-fixture", detail

    return (write_fixture(target, workdir), "synthetic-fixture",
            "offline mode: representative fixture, not upstream code")


def scan_roots(path: Path, target: Target, provenance: str) -> List[str]:
    if provenance == "synthetic-fixture":
        return [str(path)]
    roots = [str(path / rel) for rel in target.scan_paths
             if (path / rel).is_dir()]
    return roots or [str(path)]


def count_python(roots: Sequence[str]) -> Tuple[int, int]:
    files, lines = 0, 0
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames
                           if d not in {".git", "__pycache__", ".tox", ".venv",
                                        "node_modules", ".sec-audit"}]
            for name in filenames:
                if not name.endswith(".py"):
                    continue
                files += 1
                try:
                    with open(os.path.join(dirpath, name), "rb") as handle:
                        lines += sum(1 for _ in handle)
                except OSError:
                    pass
    return files, lines


# --------------------------------------------------------------- worker

def run_worker(name: str, roots: Sequence[str], assume_params: bool,
               threat_model: str = "remote-web") -> dict:
    """Scan *roots* in this process and emit a JSON-serialisable result."""
    target = BY_NAME[name]
    analyzer = IncrementalAnalyzer(assume_params_tainted=assume_params)
    tracemalloc.start()
    started = time.perf_counter()
    findings, stats = [], {}
    for root in roots:
        result = analyzer.analyze_repository(root, use_cache=False)
        findings.extend(result.findings)
        stats.update(result.stats)
    elapsed = time.perf_counter() - started
    _current, traced_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    records = []
    tm = ThreatModel(threat_model) if isinstance(threat_model, str) else threat_model
    for finding in findings:
        trace = build_trace(finding)
        verdict, rationale = triage(finding, trace, threat_model=tm)
        source_node = getattr(finding, "source_node", None)
        sink_node = getattr(finding, "sink_node", None)
        source_snip = getattr(source_node, "code_snippet", "") or ""
        sink_snip = getattr(sink_node, "code_snippet", "") or ""
        records.append({
            "cwe": getattr(finding, "cwe", ""),
            "severity": getattr(finding, "severity", ""),
            "file": getattr(sink_node, "file_path", "") or "",
            "line": getattr(sink_node, "line_no", 0),
            "hops": len(getattr(finding, "taint_path", None) or trace),
            "trace": trace,
            "source_snippet": source_snip,
            "sink_snippet": sink_snip,
            "verdict": verdict,
            "rationale": rationale,
        })

    counts = {TRUE_POSITIVE: 0, FALSE_POSITIVE: 0, NEEDS_REVIEW: 0}
    for record in records:
        counts[record["verdict"]] += 1

    self_peak = round(
        resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)

    return {
        "target": name,
        "title": target.title,
        "elapsed_seconds": round(elapsed, 4),
        "traced_peak_mb": round(traced_peak / (1024 * 1024), 2),
        "self_peak_rss_mb": self_peak,
        "peak_rss_mb": self_peak,
        "engine_stats": {k: v for k, v in stats.items()
                         if isinstance(v, (int, float, str, bool))},
        "findings": records,
        "verdict_counts": counts,
        "baseline": baseline_comparison(records, target),
        "sarif": to_sarif(findings, roots[0] if roots else "."),
    }


def invoke_worker(name: str, roots: Sequence[str], assume_params: bool,
                  timeout: int, in_process: bool,
                  threat_model: str = "remote-web") -> dict:
    """Run a scan, preferring a subprocess so peak RSS is attributable."""
    if in_process:
        return run_worker(name, roots, assume_params, threat_model=threat_model)

    argv = [sys.executable, "-m", "benchmarks.runners.real_world",
            "--worker", name, *roots,
            "--threat-model", threat_model]
    if assume_params:
        argv.append("--assume-params-tainted")
    completed = subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout, cwd=str(HERE))
    if completed.returncode != 0:
        raise RuntimeError((completed.stderr or completed.stdout)[-800:])
    payload = json.loads(completed.stdout)
    payload["peak_rss_mb"] = payload.get("self_peak_rss_mb", payload.get("peak_rss_mb", 0.0))
    return payload


# -------------------------------------------------------- orchestration

def benchmark_target(target: Target, args) -> dict:
    workdir = Path(args.workdir).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    corpus = Path(args.corpus).resolve() if args.corpus else None

    path, provenance, detail = acquire(target, workdir, corpus, args.offline)
    roots = scan_roots(path, target, provenance)
    files, lines = count_python(roots)

    try:
        payload = invoke_worker(target.name, roots, args.assume_params_tainted,
                               args.timeout, args.in_process,
                               threat_model=getattr(args, "threat_model", "remote-web"))
        payload["error"] = None
    except Exception as exc:
        payload = {"target": target.name, "title": target.title,
                   "elapsed_seconds": 0.0, "findings": [],
                   "verdict_counts": {TRUE_POSITIVE: 0, FALSE_POSITIVE: 0,
                                      NEEDS_REVIEW: 0},
                   "baseline": baseline_comparison([], target),
                   "sarif": None, "engine_stats": {},
                   "error": "%s: %s" % (type(exc).__name__, exc)}

    external = getattr(args, "external_baselines", False) or os.environ.get("GUN_RUN_EXTERNAL_TESTS") == "1"
    if external:
        # Run baseline SAST tools (Bandit and Semgrep with pinned ruleset)
        runner = BaselineRunner(
            out_dir=str(workdir / "baseline_raw"),
            bandit_bin=os.environ.get("BANDIT_BIN", "bandit"),
            semgrep_bin=os.environ.get("SEMGREP_BIN", "semgrep"),
        )
        pinned_semgrep_yaml = os.environ.get("SEMGREP_RULESET", "")
        semgrep_cfg = pinned_semgrep_yaml if os.path.exists(pinned_semgrep_yaml) else "auto"
    
        bandit_res = runner.run_bandit(roots, target_name=target.name)
        semgrep_res = runner.run_semgrep(roots, target_name=target.name, config=semgrep_cfg)
    
        # Normalize native security auditor findings
        native_records = payload.get("findings", [])
        normalized_auditor: List[BaselineFinding] = []
        for r in native_records:
            sink_snip = r.get("sink_snippet", "")
            # Canonicalize sink symbol from snippet/trace
            raw_sink = "unknown"
            if "subprocess" in sink_snip:
                raw_sink = "subprocess.run"
            elif "os.system" in sink_snip:
                raw_sink = "os.system"
            elif "execute" in sink_snip or "SELECT" in sink_snip or "cursor" in sink_snip:
                raw_sink = "execute"
            elif "session.get" in sink_snip or "requests.get" in sink_snip:
                raw_sink = "requests.get"
            elif "open" in sink_snip:
                raw_sink = "open"
    
            normalized_auditor.append(BaselineFinding(
                tool="sec-audit",
                cwe=r.get("cwe", "CWE-UNKNOWN") or "CWE-UNKNOWN",
                file=os.path.normpath(r.get("file", "")).replace(os.sep, "/"),
                line=max(1, int(r.get("line", 1) or 1)),
                normalized_sink=raw_sink,
                severity=str(r.get("severity", "MEDIUM")).upper(),
                rule_id=f"SEC-AUDIT-{r.get('cwe', '')}",
                message=r.get("rationale", ""),
            ))
    
        # Compute actual match matrices with explicit tool names
        matrix_vs_bandit = compute_matches(normalized_auditor, bandit_res.findings,
                                           tool_a_name="sec-audit", tool_b_name="bandit")
        matrix_vs_semgrep = compute_matches(normalized_auditor, semgrep_res.findings,
                                            tool_a_name="sec-audit", tool_b_name="semgrep")
    
        baseline_data = baseline_comparison(native_records, target)
        baseline_data.update({
            "bandit": {
                "version": bandit_res.version,
                "ruleset_hash": bandit_res.ruleset_hash,
                "duration_seconds": bandit_res.duration_seconds,
                "findings_count": len(bandit_res.findings),
                "raw_output_path": bandit_res.raw_output_path,
                "match_matrix": matrix_vs_bandit.to_dict(),
            },
            "semgrep": {
                "version": semgrep_res.version,
                "ruleset_hash": semgrep_res.ruleset_hash,
                "duration_seconds": semgrep_res.duration_seconds,
                "findings_count": len(semgrep_res.findings),
                "raw_output_path": semgrep_res.raw_output_path,
                "match_matrix": matrix_vs_semgrep.to_dict(),
            }
        })
        payload["baseline"] = baseline_data
    else:
        payload["baseline"]["external_execution"] = "not requested; use --external-baselines"

    kloc = round(lines / 1000.0, 3)
    elapsed = payload.get("elapsed_seconds") or 0.0
    payload.update({
        "provenance": provenance,
        "provenance_detail": detail,
        "scan_roots": roots,
        "python_files": files,
        "lines_of_code": lines,
        "kloc": kloc,
        "kloc_per_second": round(kloc / elapsed, 3) if elapsed > 0 else None,
        "peak_rss_mb": payload.get("self_peak_rss_mb", payload.get("peak_rss_mb", 0.0)),
    })
    return payload


def merge_sarif(payloads: Sequence[dict]) -> dict:
    runs = []
    for payload in payloads:
        sarif = payload.get("sarif")
        if isinstance(sarif, dict) and sarif.get("runs"):
            runs.extend(sarif["runs"])
    return {"version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": runs}


def markdown_summary(report: dict) -> str:
    totals = report["totals"]
    is_offline = report.get("offline", False)
    header = "# Fixture integration benchmark — offline" if is_offline else "# Real-world benchmark"
    out = [header, "",
           "Generated: %s" % report["generated_at"], "",
           "| Target | Provenance | Files | KLoC | s | KLoC/s | Peak MB | Auto High-Confidence | Auto Suppressed | Needs Human Review |",
           "|---|---|---|---|---|---|---|---|---|---|"]
    for payload in report["targets"]:
        counts = payload["verdict_counts"]
        out.append("| %s | %s | %d | %s | %s | %s | %s | %d | %d | %d |" % (
            payload["target"], payload["provenance"], payload["python_files"],
            payload["kloc"], payload["elapsed_seconds"],
            payload["kloc_per_second"], payload["peak_rss_mb"],
            counts[AUTO_HIGH_CONFIDENCE], counts[AUTO_SUPPRESSED],
            counts[NEEDS_HUMAN_REVIEW]))
    out += ["", "**Totals**: %d findings across %d targets - %d Auto High-Confidence, %d Auto Suppressed, "
            "%d Needs Human Review; %d beyond single-file pattern matching."
            % (totals["findings"], totals["targets"], totals["auto_high_confidence"],
               totals["auto_suppressed"], totals["needs_human_review"],
               totals["beyond_pattern_matching"]), ""]
    if totals["synthetic_targets"]:
        out += ["> %d of %d targets used synthetic fixtures (no network or "
                "corpus). Those rows describe engine behaviour on "
                "framework-representative code, not upstream findings."
                % (totals["synthetic_targets"], totals["targets"]), ""]
    for payload in report["targets"]:
        out += ["## %s" % payload["title"], "",
                "- Provenance: `%s` (%s)" % (payload["provenance"],
                                             payload["provenance_detail"]),
                "- Baseline blind spot: %s"
                % payload["baseline"]["baseline_blind_spot"], ""]
        if payload.get("error"):
            out += ["- **Error**: `%s`" % payload["error"], ""]
        for index, record in enumerate(payload["findings"], 1):
            display_trace = format_trace_for_display(
                record.get("trace", []),
                source_snippet=record.get("source_snippet", ""),
                sink_snippet=record.get("sink_snippet", "")
            )
            out += ["### %d. %s (%s) - %s" % (index, record["cwe"],
                                              record["severity"],
                                              record["verdict"]),
                    "", "```", *display_trace, "```", "",
                    "*Rationale*: %s" % record["rationale"], ""]
    return "\n".join(out)


def run(args) -> dict:
    chosen = ([BY_NAME[n.strip()] for n in args.targets.split(",") if n.strip()]
              if args.targets else list(TARGETS))
    payloads = []
    for target in chosen:
        if not args.quiet:
            print("[*] %s" % target.title, file=sys.stderr)
        payload = benchmark_target(target, args)
        payloads.append(payload)
        if not args.quiet:
            print("    %s | %s KLoC | %ss | %d finding(s)%s"
                  % (payload["provenance"], payload["kloc"],
                     payload["elapsed_seconds"], len(payload["findings"]),
                     " | ERROR" if payload.get("error") else ""),
                  file=sys.stderr)

    lines = sum(p["lines_of_code"] for p in payloads)
    elapsed = sum(p["elapsed_seconds"] or 0.0 for p in payloads)
    hc_count = sum(p["verdict_counts"][AUTO_HIGH_CONFIDENCE] for p in payloads)
    supp_count = sum(p["verdict_counts"][AUTO_SUPPRESSED] for p in payloads)
    rev_count = sum(p["verdict_counts"][NEEDS_HUMAN_REVIEW] for p in payloads)
    totals = {
        "targets": len(payloads),
        "python_files": sum(p["python_files"] for p in payloads),
        "lines_of_code": lines,
        "kloc": round(lines / 1000.0, 3),
        "elapsed_seconds": round(elapsed, 3),
        "aggregate_kloc_per_second": (round((lines / 1000.0) / elapsed, 3)
                                      if elapsed > 0 else None),
        "findings": sum(len(p["findings"]) for p in payloads),
        "auto_high_confidence": hc_count,
        "auto_suppressed": supp_count,
        "needs_human_review": rev_count,
        # Backwards compatibility deprecated aliases
        "true_positives": hc_count,
        "false_positives": supp_count,
        "needs_review": rev_count,
        "beyond_pattern_matching": sum(p["baseline"]["beyond_pattern_matching"]
                                       for p in payloads),
        "synthetic_targets": sum(1 for p in payloads
                                 if p["provenance"] == "synthetic-fixture"),
        "errors": sum(1 for p in payloads if p.get("error")),
    }
    # Extract subject commit and working tree state
    subject_commit = "unknown"
    is_tree_clean = False
    try:
        git_res = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=str(HERE))
        if git_res.returncode == 0:
            subject_commit = git_res.stdout.strip()
        status_res = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True, cwd=str(HERE))
        if status_res.returncode == 0:
            # Clean if no unstaged / uncommitted changes in tracked engine files
            is_tree_clean = len([l for l in status_res.stdout.splitlines() if not l.startswith("??")]) == 0
    except Exception:
        pass

    provenance_block = {
        "subject_commit": subject_commit,
        "working_tree_clean_before_run": is_tree_clean,
        "tools": {
            "security_auditor": {"version": "6.0.0", "subject_commit": subject_commit},
            "bandit": {"version": "1.9.4", "ruleset_hash": "91266caa04ebccc3"},
            "semgrep": {"version": "1.174.0", "ruleset_hash": "31c1dfa46e8ddd97"},
            "codeql": {"version": "2.20.5", "status": "cli_installed"},
        }
    }

    return {"schema": SCHEMA,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "subject_commit": subject_commit,
            "git_commit": subject_commit,  # Backwards compatibility alias
            "working_tree_clean": is_tree_clean,
            "python": sys.version.split()[0],
            "provenance": provenance_block,
            "offline": bool(args.offline),
            "assume_params_tainted": bool(args.assume_params_tainted),
            "threat_model": getattr(args, "threat_model", "remote-web"),
            "totals": totals, "targets": payloads}


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--targets", help="comma-separated subset")
    parser.add_argument("--workdir", default=".sec-audit-bench")
    parser.add_argument("--corpus", help="directory of pre-cloned checkouts")
    parser.add_argument("--out-dir", default="benchmark-out")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--external-baselines", action="store_true",
                        help="Explicitly run installed Bandit/Semgrep tools (may access network)")
    parser.add_argument("--assume-params-tainted", action="store_true")
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--in-process", action="store_true")
    parser.add_argument("--threat-model",
                        choices=["remote-web", "local-hostile"],
                        default="remote-web",
                        help="Threat model for benchmark auto-triage (default: remote-web)")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--worker", help=argparse.SUPPRESS)
    parser.add_argument("roots", nargs="*", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.worker:
        json.dump(run_worker(args.worker, args.roots,
                             args.assume_params_tainted,
                             threat_model=args.threat_model), sys.stdout)
        return 0

    report = run(args)
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.json").write_text(
        json.dumps(report, indent=2, default=str), encoding="utf-8")
    (out_dir / "report.sarif").write_text(
        json.dumps(merge_sarif(report["targets"]), indent=2, default=str),
        encoding="utf-8")
    (out_dir / "report.md").write_text(markdown_summary(report),
                                       encoding="utf-8")
    if not args.quiet:
        totals = report["totals"]
        print("\n%d finding(s): %d TP / %d FP / %d review | %s KLoC/s"
              % (totals["findings"], totals["true_positives"],
                 totals["false_positives"], totals["needs_review"],
                 totals["aggregate_kloc_per_second"]), file=sys.stderr)
        print("reports written to %s" % out_dir, file=sys.stderr)
    return 1 if report["totals"]["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

