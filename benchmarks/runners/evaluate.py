"""Evaluate compact corpora with explicit engine and corpus identities."""
import argparse
import hashlib
import json
import platform
from pathlib import Path

from security_auditor.config import CORPORA_ROOT
from security_auditor.evaluation.evaluator import BenchmarkEvaluator, CORPUS_MAP
from security_auditor.evaluation.runners import ReferenceEngineRunner
from security_auditor.evaluation.runners_t60 import CrossModuleEngineRunner


def evaluate(engine="reference"):
    runner = ReferenceEngineRunner() if engine == "reference" else CrossModuleEngineRunner()
    evaluator = BenchmarkEvaluator(runner)
    digest = hashlib.sha256()
    for path in sorted(Path(CORPORA_ROOT).glob("*/*.json")):
        digest.update(str(path.relative_to(CORPORA_ROOT)).encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
    rows = []
    for name in CORPUS_MAP:
        m = evaluator.evaluate_corpus(name)
        rows.append(dict(corpus=name, cases=m.total_cases, tp=m.tp, fp=m.fp, tn=m.tn,
                         fn=m.fn, precision=m.precision, recall=m.recall, f1=m.f1_score))
    if sum(row["cases"] for row in rows) != 210:
        raise RuntimeError("Expected 210 compact corpus cases; check the corpus path and inventory")
    return dict(schema=1, engine=runner.name(), python=platform.python_version(),
                corpus_sha256=digest.hexdigest(), corpora=rows,
                scope="Compact illustrative fixtures; not verified upstream CVE source snapshots")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=["reference", "cross-module"], default="reference")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = evaluate(args.engine)
    text = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text)
    print(text, end="")


if __name__ == "__main__":
    main()
