"""Benchmark runner for the T6.0 cross-module engine.

Implements the same BaseSASTRunner contract as ReferenceEngineRunner so that
BenchmarkEvaluator can score T5.0 and T6.0 on identical ground truth.

Unlike ReferenceEngineRunner (one engine instance reused across every case,
which leaks per-file state such as import_aliases), a fresh whole-program
solution is computed per scan target. For real repositories use
``scan_repository`` so that cross-file taint is actually exercised.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from security_auditor.analysis import CrossModuleTaintEngine
from security_auditor.evaluation.runners import BaseSASTRunner


class CrossModuleEngineRunner(BaseSASTRunner):
    def __init__(self, assume_params_tainted: bool = False,
                 policy_path: Optional[str] = None,
                 max_rounds: int = 6) -> None:
        self.assume_params_tainted = assume_params_tainted
        self.policy_path = policy_path
        self.max_rounds = max_rounds
        self.last_stats: Dict[str, Any] = {}

    def name(self) -> str:
        return "T6.0 CrossModuleTaintEngine"

    def is_available(self) -> bool:
        return True

    def _engine(self) -> CrossModuleTaintEngine:
        return CrossModuleTaintEngine(
            policy_path=self.policy_path,
            assume_params_tainted=self.assume_params_tainted,
            max_rounds=self.max_rounds,
        )

    @staticmethod
    def _normalize(findings) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for f in findings:
            line_no = f.sink_node.line_no if f.sink_node else (
                f.source_node.line_no if f.source_node else 1)
            out.append({
                "cwe": f.cwe,
                "line_no": line_no,
                "severity": f.severity,
                "rule_id": f.finding_id,
                "file": f.sink_node.file_path if f.sink_node else "",
                "path_len": len(f.taint_path or []),
            })
        return out

    def scan_file(self, file_path: str) -> List[Dict[str, Any]]:
        engine = self._engine()
        findings = engine.analyze_file(file_path)
        self.last_stats = engine.stats()
        return self._normalize(findings)

    def scan_repository(self, repo_path: str) -> List[Dict[str, Any]]:
        engine = self._engine()
        findings = engine.analyze_repository(repo_path)
        self.last_stats = engine.stats()
        return self._normalize(findings)

    def scan_sources(self, sources: Dict[str, str]) -> List[Dict[str, Any]]:
        engine = self._engine()
        findings = engine.analyze_sources(sources)
        self.last_stats = engine.stats()
        return self._normalize(findings)
