#!/usr/bin/env python3
"""Resumable pinned GUN v2 core benchmark and opt-in LLM shadow runner."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path


SCHEMA = """
CREATE TABLE IF NOT EXISTS repositories (
  slug TEXT PRIMARY KEY, url TEXT NOT NULL, commit_sha TEXT NOT NULL,
  status TEXT NOT NULL, started_at REAL, finished_at REAL, elapsed_seconds REAL,
  finding_count INTEGER, error TEXT, output_json TEXT
);
CREATE TABLE IF NOT EXISTS triage (
  finding_id TEXT PRIMARY KEY, slug TEXT NOT NULL, status TEXT NOT NULL,
  confidence REAL NOT NULL, model_id TEXT NOT NULL, prompt_hash TEXT NOT NULL,
  rationale_json TEXT NOT NULL, evidence_json TEXT NOT NULL,
  prompt_chars INTEGER NOT NULL, estimated_input_tokens INTEGER NOT NULL,
  actual_input_tokens INTEGER, actual_output_tokens INTEGER,
  elapsed_seconds REAL NOT NULL, error TEXT
);
"""


def run_checked(command, timeout, cwd=None):
    return subprocess.run(command, capture_output=True, text=True,
                          timeout=timeout, check=False, cwd=cwd)


def checkout(url: str, sha: str, destination: Path, timeout: int) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    commands = [
        ["git", "init", "-q"],
        ["git", "remote", "add", "origin", url],
        ["git", "fetch", "--depth", "1", "origin", sha],
        ["git", "checkout", "-q", "--detach", "FETCH_HEAD"],
    ]
    for command in commands:
        result = run_checked(command, timeout, cwd=destination)
        if result.returncode:
            raise RuntimeError(f"{' '.join(command)}: {result.stderr[-500:]}")


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def scan_repository(repo: dict, gun_root: Path, timeout: int,
                    workers: int) -> tuple[int, str]:
    with tempfile.TemporaryDirectory(prefix="gun-v2-") as tmp:
        checkout(repo["url"], repo["commit_sha"], Path(tmp), timeout)
        command = [__import__("sys").executable, "-m", "security_auditor.scan", tmp,
                   "--no-cache", "--no-sca", "--json", "--quiet",
                   "--workers", str(workers)]
        result = run_checked(command, timeout)
        if result.returncode not in (0, 1):
            raise RuntimeError(result.stderr[-1000:] or "scan failed")
        return len(json.loads(result.stdout or "[]")), result.stdout


def load_manifest(path: Path) -> list[dict]:
    records = []
    for line_number, line in enumerate(path.read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"{path}:{line_number} is not JSONL; run build_pinned_manifest.py first"
            ) from exc
    return [record for record in records if record.get("status") == "ok"]


def init_db(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.executescript(SCHEMA)
    connection.commit()
    return connection


def run_llm_shadow(args, connection):
    if not args.sample_file:
        raise SystemExit("llm-shadow requires --sample-file containing TaintSlice JSONL")
    from security_auditor.analysis.llm_triager import LLMTriagerEngine, TaintSlice

    triager = LLMTriagerEngine()
    slices = []
    for line_number, line in enumerate(args.sample_file.read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
            slices.append(TaintSlice(**raw))
        except Exception as exc:
            raise ValueError(f"{args.sample_file}:{line_number} invalid TaintSlice: {exc}") from exc
        if len(slices) >= args.max_slices:
            break

    seen = set()
    for taint_slice in slices:
        slice_hash = taint_slice.slice_hash()
        if slice_hash in seen:
            continue
        seen.add(slice_hash)
        if connection.execute("select 1 from triage where prompt_hash=?", (slice_hash,)).fetchone():
            continue
        system_prompt, user_prompt = __import__(
            "analysis.llm_triager", fromlist=["build_triage_prompt"]
        ).build_triage_prompt(taint_slice)
        estimated_tokens = (len(system_prompt) + len(user_prompt) + 3) // 4
        used_tokens = connection.execute(
            "select coalesce(sum(estimated_input_tokens), 0) from triage"
        ).fetchone()[0]
        if used_tokens + estimated_tokens > args.max_input_tokens:
            raise SystemExit(
                f"LLM input-token budget exceeded: {used_tokens + estimated_tokens} > "
                f"{args.max_input_tokens}")
        started = time.perf_counter()
        decision = triager.triage_finding(taint_slice)
        elapsed = time.perf_counter() - started
        prompt_chars = len(system_prompt) + len(user_prompt)
        usage = getattr(triager.client, "last_usage", {}) if triager.client else {}
        provider_error = getattr(triager.client, "last_error", None) if triager.client else None
        connection.execute(
            "insert or replace into triage values (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (taint_slice.finding_id, taint_slice.environment.get("repository", "unknown"),
             decision.status.value, decision.confidence, decision.model_id,
             decision.prompt_hash, json.dumps(list(decision.rationale_codes)),
             json.dumps(list(decision.evidence_refs)), prompt_chars,
             estimated_tokens, usage.get("input_tokens"),
             usage.get("output_tokens"), elapsed, provider_error))
        connection.commit()


def run_core(args, manifest, connection, gun_root):
    for repo in manifest:
        previous = connection.execute(
            "select status from repositories where slug=? and commit_sha=?",
            (repo["slug"], repo["commit_sha"])).fetchone()
        if previous and previous[0] == "ok":
            continue
        started = time.perf_counter()
        try:
            count, output = scan_repository(repo, gun_root, args.timeout,
                                            args.workers)
            connection.execute(
                "insert or replace into repositories values (?,?,?,?,?,?,?,?,?,?)",
                (repo["slug"], repo["url"], repo["commit_sha"], "ok", started,
                 time.time(), time.perf_counter() - started, count, None, output))
        except Exception as exc:
            connection.execute(
                "insert or replace into repositories values (?,?,?,?,?,?,?,?,?,?)",
                (repo["slug"], repo["url"], repo["commit_sha"], "error", started,
                 time.time(), time.perf_counter() - started, 0,
                 f"{type(exc).__name__}: {exc}", None))
        connection.commit()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--gun-root", type=Path,
                        default=Path(__file__).resolve().parents[2])
    parser.add_argument("--mode", choices=("core", "llm-shadow"), default="core")
    parser.add_argument("--sample-file", type=Path)
    parser.add_argument("--allow-llm-spend", action="store_true")
    parser.add_argument("--max-slices", type=int, default=200)
    parser.add_argument("--max-input-tokens", type=int, default=150000)
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--workers", type=int, default=1,
                        help="Parallel file workers passed to the installed scanner")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.workers < 1:
        parser.error("--workers must be at least 1")
    manifest = load_manifest(args.manifest)
    if args.dry_run:
        print(json.dumps({"mode": args.mode, "repositories": len(manifest),
                          "database": str(args.database),
                          "workers": args.workers,
                          "llm_calls_enabled": bool(args.allow_llm_spend)}, indent=2))
        return 0
    if args.mode == "llm-shadow" and not args.allow_llm_spend:
        raise SystemExit("llm-shadow requires --allow-llm-spend")
    connection = init_db(args.database)
    try:
        if args.mode == "core":
            run_core(args, manifest, connection, args.gun_root.resolve())
            return 0
        run_llm_shadow(args, connection)
        return 0
    finally:
        connection.close()


if __name__ == "__main__":
    raise SystemExit(main())
