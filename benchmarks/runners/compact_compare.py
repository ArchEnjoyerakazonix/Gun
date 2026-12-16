"""Compare exact CWE labels on the bundled, synthetic Python snippets."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import tempfile

from security_auditor.evaluation.evaluator import BenchmarkEvaluator, CORPUS_MAP


def score(labels, predictions):
    matrix = dict(tp=0, fp=0, tn=0, fn=0)
    for name, (positive, cwe) in labels.items():
        hit = cwe in predictions[name]
        key = ("tp" if hit else "fn") if positive else ("fp" if hit else "tn")
        matrix[key] += 1
    tp = matrix["tp"]
    for metric, other in [("precision", "fp"), ("recall", "fn")]:
        total = tp + matrix[other]
        matrix[metric] = round(100 * tp / total, 2) if total else None
    return matrix


def compare(rules, folder):
    labels, gun = {}, {}
    for corpus, root in CORPUS_MAP.items():
        for path in Path(root).glob("*.json"):
            case = json.loads(path.read_text())
            name = f"{corpus}_{path.stem}.py"
            (folder / name).write_text(case["code"])
            labels[name] = case["is_vulnerable"], case["cwe"]
        for row in BenchmarkEvaluator().evaluate_corpus(corpus).details:
            gun[f"{corpus}_{row['case_id']}.py"] = row["detected_cwes"]
    if len(labels) != 210 or labels.keys() != gun.keys():
        raise ValueError("Incomplete compact corpus")
    results = {"GUN": score(labels, gun)}
    commands = {
        "Bandit": ["bandit", "-q", "-r", ".", "-f", "json", "--exit-zero"],
        "Semgrep": ["semgrep", "scan", "--config", str(rules.resolve()), "--metrics=off",
                    "--disable-version-check", "--no-git-ignore", "--json", "--jobs", "2", "."],
    }
    for tool, command in commands.items():
        report = json.loads(subprocess.check_output(command, cwd=folder))
        bandit = tool == "Bandit"
        paths = set(report["metrics"]) - {"_totals"} if bandit else report["paths"]["scanned"]
        if report["errors"] or {Path(p).name for p in paths} != labels.keys():
            raise RuntimeError(f"Incomplete {tool} scan: {report['errors']}")
        predictions = {name: set() for name in labels}
        missing = 0
        for item in report["results"]:
            if bandit:
                name = item["filename"]
                raw = f"CWE-{item['issue_cwe']['id']}"
            else:
                name = item["path"]
                raw = str(item["extra"]["metadata"].get("cwe", ""))
            codes = re.findall(r"\bCWE-\d+\b", raw)
            missing += int(not codes)
            predictions[Path(name).name].update(codes)
        version = (subprocess.check_output(["bandit", "--version"], text=True).splitlines()[0]
                   if bandit else report["version"])
        results[tool] = dict(score(labels, predictions), version=version,
                             findings_without_cwe=missing)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        print(json.dumps(compare(args.rules, Path(directory)), indent=2))
