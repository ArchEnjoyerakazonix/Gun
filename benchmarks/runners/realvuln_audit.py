"""Audit aggregate counts from archived RealVuln reports without running scanners."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
from unittest.mock import patch

BASELINE = Path(__file__).resolve().parents[1] / "results/realvuln-python-after-convergence-2026-12-14.json"


def location_scope(entry):
    files = {entry["file"], *(loc["file"] for loc in entry.get("acceptable_locations", []))}
    python_files = {name for name in files if Path(name).suffix.lower() in {".py", ".pyi"}}
    if not python_files:
        return "outside_python"
    return "python_only" if python_files == files else "mixed"


def bucket(entry, findings, skipped, location_matches):
    files = {entry["file"], *(loc["file"] for loc in entry.get("acceptable_locations", []))}
    if files <= skipped:
        return "all_locations_skipped"
    nearby = [f for f in findings if f.file in files]
    if not nearby:
        return "no_report_in_file"
    same_code = [f for f in nearby if f.cwe in entry["acceptable_cwes"]]
    if any(location_matches(f, entry) for f in same_code):
        return "competing_match"
    if same_code:
        return "same_cwe_outside_range"
    if any(location_matches(f, entry) for f in nearby):
        return "other_cwe_in_range"
    return "other_cwe_outside_range"


def audit(report, truth, root, expected, matcher, finding_type):
    stats = report["stats"]
    if (report["analysis"]["analysis_complete"] is not True or
            stats["parse_error_count"] or stats["selected_tier"] != "all"):
        raise ValueError("Expected a complete all-tier report without parse errors")

    def relative(path):
        path = Path(path)
        return path.relative_to(root).as_posix() if path.is_absolute() else path.as_posix()

    skipped = {relative(item["path"]) for item in stats["discovery_skips"]}
    findings = [finding_type(file=relative(row["sink"]["file_path"]), cwe=row["cwe"],
                             line=row["sink"]["line_no"], scanner="gun", function=None,
                             severity=None, rule_id=None, message=None)
                for row in report["findings"]]
    if any(not f.cwe for f in findings):
        raise ValueError("Missing CWE metadata")

    def matches(tolerance):
        with patch.object(matcher, "DEFAULT_LINE_TOLERANCE", tolerance):
            return matcher.match_findings(findings, truth, matcher_version="maximum-v2")

    baseline = matches(10)
    counts = Counter(m.classification.lower() for m in baseline)
    if any(counts[k] != expected[k] for k in ("tp", "fp", "tn", "fn")):
        raise ValueError("Score differs from the archived comparison")
    misses = Counter(bucket(m.ground_truth_entry, findings, skipped,
                            matcher._finding_within_gt_locations)
                     for m in baseline if m.classification == "FN")
    scopes = Counter(f"{m.classification.lower()}_{location_scope(m.ground_truth_entry)}"
                     for m in baseline if m.classification in {"TP", "FN"})
    return dict(**scopes, modules=stats["index"]["modules"], skipped=len(skipped),
                reports=len(findings), positive=counts["tp"] + counts["fn"],
                missed=counts["fn"], **misses,
                **{f"tp_margin_{n}": sum(m.classification == "TP" for m in matches(n))
                   for n in (0, 5, 10, 20)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("benchmark", type=Path)
    parser.add_argument("reports", type=Path)
    parser.add_argument("root_template", help="Original absolute target path containing {repo}")
    parser.add_argument("--parameter-run", choices=("default", "assume"),
                        help="Audit a pinned paired run using its report digests")
    args = parser.parse_args()
    sys.path.insert(0, str(args.benchmark.resolve()))
    from parsers.base import NormalisedFinding
    from scorer import matcher

    source = (BASELINE.with_name("realvuln-parameter-assumption-2026-12-14.json")
              if args.parameter_run else BASELINE)
    reference = json.loads(source.read_text())
    results, hashes = {}, {}
    totals = Counter()
    projects = reference["projects" if args.parameter_run else "repos"]
    for name, archived in projects.items():
        path = args.benchmark / "ground-truth" / f"realvuln-{name}" / "ground-truth.json"
        if sha256(path.read_bytes()).hexdigest() != archived["ground_truth_sha256"]:
            raise ValueError(f"Ground truth changed for {name}")
        suffix = args.parameter_run or "gun-latest"
        raw = (args.reports / f"{name}-{suffix}.json").read_bytes()
        if args.parameter_run:
            run = archived["runs"][args.parameter_run]
            if sha256(raw).hexdigest() != run["report_sha256"]:
                raise ValueError(f"Report changed for {name}")
            expected = run["all_tiers"]
        else:
            expected = archived["tools"]["gun"]
        hashes[name] = sha256(raw).hexdigest()
        results[name] = audit(json.loads(raw), matcher.load_ground_truth(str(path)),
                              Path(args.root_template.format(repo=name)),
                              expected, matcher, NormalisedFinding)
        totals.update(results[name])
    print(json.dumps(dict(baseline=source.name, parameter_run=args.parameter_run, report_sha256=hashes,
                          projects=results, totals=totals), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
