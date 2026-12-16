import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Dict, Any, Optional
from security_auditor.config import (
    CORPUS_V1_DIR,
    CORPUS_V2_DIR,
    CORPUS_V21_DIR,
    CORPUS_V22_DIR,
    CORPUS_CVE_DIR
)
from security_auditor.evaluation.runners import BaseSASTRunner, ReferenceEngineRunner, BanditRunner, SemgrepRunner
from security_auditor.evaluation.runners_t60 import CrossModuleEngineRunner

CORPUS_MAP = {
    "v1": CORPUS_V1_DIR,
    "v2": CORPUS_V2_DIR,
    "v21": CORPUS_V21_DIR,
    "v22": CORPUS_V22_DIR,
    "cve": CORPUS_CVE_DIR
}

@dataclass
class EvaluationMetrics:
    engine_name: str
    corpus_name: str
    total_cases: int = 0
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    line_hits: int = 0
    line_opportunities: int = 0
    details: List[Dict[str, Any]] = field(default_factory=list)

    @property
    def precision(self) -> float:
        return (self.tp / (self.tp + self.fp)) * 100.0 if (self.tp + self.fp) > 0 else 0.0

    @property
    def recall(self) -> float:
        return (self.tp / (self.tp + self.fn)) * 100.0 if (self.tp + self.fn) > 0 else 0.0

    @property
    def f1_score(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) > 0 else 0.0

    @property
    def line_accuracy(self) -> float:
        return (self.line_hits / self.line_opportunities) * 100.0 if self.line_opportunities > 0 else 0.0

class BenchmarkEvaluator:
    """
    Independent Benchmark Evaluator:
    Runs any SAST runner against verified ground-truth corpora with per-case & per-line validation.
    """
    def __init__(self, runner: Optional[BaseSASTRunner] = None):
        self.runner = runner or CrossModuleEngineRunner()

    def evaluate_corpus(self, corpus_key: str = "v2") -> EvaluationMetrics:
        corpus_dir = CORPUS_MAP[corpus_key]
        
        # CVE fixtures model API entrypoints where function parameters receive user data
        runner = self.runner
        if corpus_key == "cve":
            if isinstance(runner, CrossModuleEngineRunner):
                runner = CrossModuleEngineRunner(assume_params_tainted=True)
            elif isinstance(runner, ReferenceEngineRunner):
                runner = ReferenceEngineRunner(assume_params_tainted=True)

        metrics = EvaluationMetrics(
            engine_name=runner.name(),
            corpus_name=corpus_key
        )

        if not os.path.isdir(corpus_dir):
            raise FileNotFoundError(
                f"Benchmark corpus not found: {corpus_dir}. Run from a source checkout "
                "or set GUN_CORPORA_DIR to benchmarks/corpora."
            )

        case_files = sorted([f for f in os.listdir(corpus_dir) if f.endswith(".json")])
        metrics.total_cases = len(case_files)

        for fname in case_files:
            fpath = os.path.join(corpus_dir, fname)
            with open(fpath, encoding="utf-8") as f:
                case_data = json.load(f)
            code = case_data.get("code")
            expected_vuln = case_data.get("is_vulnerable")
            if not isinstance(code, str) or not isinstance(expected_vuln, bool):
                raise ValueError(f"Invalid benchmark case: {fpath}")

            expected_cwe = case_data.get("cwe", "")
            expected_line = case_data.get("vulnerable_line", None)

            with tempfile.TemporaryDirectory() as tmp_dir:
                tmp_file = os.path.join(tmp_dir, "test_target.py")
                with open(tmp_file, "w", encoding="utf-8") as tf:
                    tf.write(code)

                raw_findings = runner.scan_file(tmp_file)
                detected_cwes = [f["cwe"] for f in raw_findings]
                has_matching_cwe = expected_cwe in detected_cwes if expected_cwe else len(raw_findings) > 0
                has_any_finding = len(raw_findings) > 0

                # Per-case truth evaluation
                is_tp = expected_vuln and has_matching_cwe
                # An unrelated warning cannot satisfy a positive label.
                is_fp = not expected_vuln and has_any_finding
                is_tn = not expected_vuln and not has_any_finding
                is_fn = expected_vuln and not has_matching_cwe

                if is_tp:
                    metrics.tp += 1
                elif is_fp:
                    metrics.fp += 1
                elif is_tn:
                    metrics.tn += 1
                elif is_fn:
                    metrics.fn += 1

                # Line localization accuracy (within +/- 3 lines)
                line_matched = False
                if is_tp and expected_line is not None:
                    metrics.line_opportunities += 1
                    for f in raw_findings:
                        if f["cwe"] == expected_cwe:
                            f_line = f.get("line_no", 0)
                            if abs(f_line - expected_line) <= 3:
                                line_matched = True
                                metrics.line_hits += 1
                                break

                metrics.details.append({
                    "case_id": fname.replace(".json", ""),
                    "expected_vuln": expected_vuln,
                    "expected_cwe": expected_cwe,
                    "detected_cwes": detected_cwes,
                    "verdict": "TP" if is_tp else ("FP" if is_fp else ("TN" if is_tn else "FN")),
                    "line_matched": line_matched
                })

        return metrics

    def print_summary(self, metrics: EvaluationMetrics):
        print(f"\n==========================================================================================")
        print(f"=== 📊 SAST BENCHMARK EVALUATION RESULTS: {metrics.engine_name.upper()} ===")
        print(f"=== Corpus: {metrics.corpus_name.upper()} ({metrics.total_cases} total cases) ===")
        print(f"==========================================================================================")
        print(f"  • True Positives (TP) : {metrics.tp}")
        print(f"  • False Positives (FP): {metrics.fp}")
        print(f"  • True Negatives (TN) : {metrics.tn}")
        print(f"  • False Negatives (FN): {metrics.fn}")
        print(f"------------------------------------------------------------------------------------------")
        print(f"  🎯 Precision         : {metrics.precision:.1f}%")
        print(f"  🎯 Recall            : {metrics.recall:.1f}%")
        print(f"  🎯 F1-Score          : {metrics.f1_score:.1f}%")
        if metrics.line_opportunities > 0:
            print(f"  🎯 Line Localization : {metrics.line_accuracy:.1f}% ({metrics.line_hits}/{metrics.line_opportunities} TP hits within +/- 3 lines)")
        print(f"==========================================================================================\n")
