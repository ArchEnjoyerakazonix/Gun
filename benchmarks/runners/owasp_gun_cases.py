"""Run GUN independently on each OWASP BenchmarkPython case file.

This evaluation deliberately discards inter-file context; it is not equivalent
to GUN's whole-repository CLI scan. It records incomplete cases as failures.
"""
import argparse
import json
import time
from pathlib import Path

from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.reporting import finding_record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cases', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    root = args.cases.resolve()
    paths = sorted(root.glob('BenchmarkTest[0-9][0-9][0-9][0-9][0-9].py'))
    if not paths:
        parser.error('No BenchmarkTestNNNNN.py cases found')
    start = time.monotonic()
    results, incomplete = [], []
    for path in paths:
        engine = CrossModuleTaintEngine()
        findings = engine.analyze_file(str(path))
        if not engine.analysis_complete:
            incomplete.append(path.name)
        results.extend(finding_record(finding, str(root)) for finding in findings)
    report = {'schema_version': 'gun-report/2',
              'analysis': {'analysis_complete': not incomplete,
                           'incomplete_cases': incomplete},
              'stats': {'mode': 'one-file-at-a-time', 'case_files': len(paths),
                        'elapsed_seconds': round(time.monotonic() - start, 3)},
              'findings': results}
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report['stats']))
    if incomplete:
        raise SystemExit(2)


if __name__ == '__main__':
    main()
