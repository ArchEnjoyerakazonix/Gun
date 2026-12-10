import argparse
import json
import os
import sys
from security_auditor.evaluation.evaluator import BenchmarkEvaluator, CORPUS_MAP
from security_auditor.evaluation.runners import ReferenceEngineRunner, BanditRunner, SemgrepRunner

def main():
    parser = argparse.ArgumentParser(
        prog="security-auditor",
        description="Rigorous SAST Benchmark Suite & Dynamic Verification Engine"
    )
    from . import __version__
    parser.add_argument("--version", action="version", version=f"GUN {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # evaluate sub-command
    eval_parser = subparsers.add_parser("evaluate", help="Run benchmark evaluation against ground-truth corpora")
    eval_parser.add_argument("--corpus", choices=["v1", "v2", "v21", "v22", "cve", "all"], default="v2", help="Benchmark corpus to evaluate")
    eval_parser.add_argument("--engine", choices=["reference", "bandit", "semgrep"], default="reference", help="SAST engine runner")
    eval_parser.add_argument("--assume-params-tainted", action="store_true", help="Enable aggressive parameter tainting (audit mode)")

    # scan sub-command
    scan_parser = subparsers.add_parser("scan", help="Scan target file or directory with Reference Engine")
    scan_parser.add_argument("path", help="Path to Python file or repository")
    scan_parser.add_argument("--json", action="store_true", help="Deprecated alias for --format json")
    scan_parser.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    scan_parser.add_argument("--output", help="Write machine-readable output to a file")
    scan_parser.add_argument("--no-cache", action="store_true", help="Disable incremental analysis cache")
    scan_parser.add_argument("--cache", help="Custom SQLite cache path")
    scan_parser.add_argument("--baseline", help="Report only fingerprints absent from a JSON/SARIF baseline")
    scan_parser.add_argument("--stats", action="store_true", help="Print cache and solver statistics to stderr")
    scan_parser.add_argument("--assume-params-tainted", action="store_true", help="Aggressively taint all function parameters")
    scan_parser.add_argument("--max-files", type=int, default=20000)
    scan_parser.add_argument("--max-file-bytes", type=int, default=8 << 20)

    args = parser.parse_args()

    if args.command == "evaluate":
        if args.engine == "reference":
            runner = ReferenceEngineRunner(assume_params_tainted=args.assume_params_tainted)
        elif args.engine == "bandit":
            runner = BanditRunner()
            if not runner.is_available():
                print("Error: 'bandit' executable not found on PATH. Install with: pip install bandit")
                sys.exit(1)
        elif args.engine == "semgrep":
            runner = SemgrepRunner()
            if not runner.is_available():
                print("Error: 'semgrep' executable not found on PATH. Install with: pip install semgrep")
                sys.exit(1)
        else:
            runner = ReferenceEngineRunner()

        evaluator = BenchmarkEvaluator(runner=runner)
        corpora = list(CORPUS_MAP.keys()) if args.corpus == "all" else [args.corpus]

        for c in corpora:
            metrics = evaluator.evaluate_corpus(c)
            evaluator.print_summary(metrics)

    elif args.command == "scan":
        from security_auditor.analysis import CrossModuleTaintEngine, IncrementalAnalyzer
        from security_auditor.analysis.reporting import (finding_record, load_baseline,
                                                         new_findings, to_sarif)
        target = args.path
        if os.path.isfile(target):
            engine = CrossModuleTaintEngine(assume_params_tainted=args.assume_params_tainted)
            findings = engine.analyze_file(target)
            stats = engine.stats()
        elif os.path.isdir(target):
            analyzer = IncrementalAnalyzer(assume_params_tainted=args.assume_params_tainted,
                                           cache_path=args.cache,
                                           max_files=args.max_files,
                                           max_file_bytes=args.max_file_bytes)
            result = analyzer.analyze_repository(target, use_cache=not args.no_cache)
            findings, stats = result.findings, result.stats
        else:
            print(f"Error: Target path '{target}' does not exist.")
            return 2

        if args.baseline:
            findings = new_findings(findings, load_baseline(args.baseline), target)
        output_format = "json" if args.json else args.format
        if output_format == "sarif":
            rendered = json.dumps(to_sarif(findings, target), indent=2)
        elif output_format == "json":
            rendered = json.dumps([finding_record(f, target) for f in findings], indent=2)
        else:
            lines = [f"Scan results for: {target}", f"Total findings: {len(findings)}", ""]
            for f in findings:
                lines.extend([f"  [{f.severity}] {f.cwe} ({f.finding_id})",
                              f"    Source: {f.source_node.symbol_name}",
                              f"    Sink  : {f.sink_node.symbol_name} at {f.sink_node.file_path}:{f.sink_node.line_no}", ""])
            rendered = "\n".join(lines)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as stream:
                stream.write(rendered + "\n")
        else:
            print(rendered)
        if args.stats:
            print(json.dumps(stats, indent=2, default=str), file=sys.stderr)
        return 1 if findings else 0

if __name__ == "__main__":
    sys.exit(main())
