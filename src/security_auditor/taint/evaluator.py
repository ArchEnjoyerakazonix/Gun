from security_auditor.config import CORPUS_V1_DIR, CORPUS_V2_DIR, CORPUS_V21_DIR, CORPUS_V22_DIR, CORPUS_CVE_DIR, DATABASE_PATH, DEFAULT_DATA_DIR
import sqlite3
import json
from typing import List, Dict, Tuple
from security_auditor.taint.engine import InterproceduralTaintEngine
from security_auditor.taint.semantics import SecuritySemanticsEngine

DB_PATH = str(DATABASE_PATH)

class BenchmarkEvaluator:
    """
    Benchmark Evaluator:
    Evaluates T2 Analysis Engine against BenchmarkCase & NegativeCase records.
    Calculates:
    - True Positives (TP)
    - False Positives (FP)
    - False Negatives (FN)
    - Precision = TP / (TP + FP)
    - Recall = TP / (TP + FN)
    - Regression Rate
    """

    @staticmethod
    def run_benchmark_evaluation(vulnerable_repo_dir: str, safe_repo_dir: str) -> Dict[str, float]:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Load BenchmarkCases
        cursor.execute("SELECT benchmark_id, expected_json FROM benchmark_cases")
        bench_rows = cursor.fetchall()
        
        # Load NegativeCases
        cursor.execute("SELECT negative_id, code_snippet, reason_safe FROM negative_cases")
        neg_rows = cursor.fetchall()
        
        tp = 0
        fp = 0
        fn = 0
        
        engine = InterproceduralTaintEngine()
        semantics = SecuritySemanticsEngine()

        # 1. Evaluate Vulnerable Positive Benchmark Cases
        for b_id, expected_json in bench_rows:
            expected = json.loads(expected_json)
            findings = engine.analyze_python_repository(vulnerable_repo_dir)
            
            # Check if expected CWE finding was detected
            matched = False
            for f in findings:
                if f.cwe in expected.get("cwe", []):
                    matched = True
                    break
                    
            if matched:
                tp += 1
            else:
                fn += 1

        # 2. Evaluate Safe Negative Cases (Expect 0 Findings)
        neg_findings = engine.analyze_python_repository(safe_repo_dir)
        fp += len(neg_findings)

        precision = (tp / float(tp + fp)) if (tp + fp) > 0 else 1.0
        recall = (tp / float(tp + fn)) if (tp + fn) > 0 else 0.0
        regression_rate = 0.0 if (fp == 0 and fn == 0) else (fp + fn) / float(tp + fp + fn)

        results = {
            "TP": tp,
            "FP": fp,
            "FN": fn,
            "Precision": round(precision, 4),
            "Recall": round(recall, 4),
            "Regression_Rate": round(regression_rate, 4)
        }
        return results

if __name__ == "__main__":
    print("=== 🔬 TESTING T2 BENCHMARK EVALUATOR ===")
    res = BenchmarkEvaluator.run_benchmark_evaluation(
        vulnerable_repo_dir="/tmp/t1_bench_test/vulnerable",
        safe_repo_dir="/tmp/t1_bench_test/safe"
    )
    print(json.dumps(res, indent=2))
