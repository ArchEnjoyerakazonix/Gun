"""Score scanner JSON against OWASP BenchmarkPython case labels.

This is a file-level, exact-CWE comparison, not an official OWASP scorecard.
Only findings with a CWE matching the case label count. Cases are not copied
into this repository; pass paths to the pinned upstream CSV and scanner output.
"""
import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path

CASE = re.compile(r'(BenchmarkTest\d{5})(?:\.py)?$')
CWE = re.compile(r'\bCWE[-_ ]?(\d+)\b', re.IGNORECASE)


def cwe_numbers(value):
    if isinstance(value, int):
        return {str(value)} if value > 0 else set()
    if isinstance(value, (list, tuple)):
        return set().union(*(cwe_numbers(item) for item in value)) if value else set()
    return set(CWE.findall(str(value or '')))


def case_name(path):
    match = CASE.search(Path(str(path)).name)
    return match.group(1) if match else None


def labels_from_csv(path):
    with open(path, encoding='utf-8', newline='') as f:
        rows = list(csv.reader(line for line in f if not line.startswith('#')))
    result = {}
    for name, category, vulnerable, cwe, *_ in rows:
        if name in result or not CASE.fullmatch(name) or vulnerable not in ('true', 'false') or not cwe.isdigit():
            raise ValueError(f'Invalid or duplicate label: {name}')
        result[name] = {'category': category, 'vulnerable': vulnerable == 'true', 'cwe': cwe}
    return result


def tool_findings(tool, report):
    if tool.startswith('gun'):
        if report.get('analysis', {}).get('analysis_complete') is not True:
            raise ValueError('GUN analysis is incomplete or missing completeness status')
        for item in report.get('findings', []):
            if tool == 'gun-strict' and item.get('tier', 'strict') != 'strict':
                continue
            yield item.get('sink', {}).get('file_path', ''), cwe_numbers(item.get('cwe'))
    elif tool == 'bandit':
        if report.get('errors'):
            raise ValueError('Bandit reported analysis errors')
        for item in report.get('results', []):
            yield item.get('filename', ''), cwe_numbers(item.get('issue_cwe', {}).get('id'))
    elif tool == 'semgrep':
        if report.get('errors'):
            raise ValueError('Semgrep reported analysis errors')
        for item in report.get('results', []):
            yield item.get('path', ''), cwe_numbers(item.get('extra', {}).get('metadata', {}).get('cwe'))
    else:
        raise ValueError(f'Unknown tool: {tool}')


def score(labels, tool, report):
    matched = set()
    raw_findings = untagged = outside = 0
    for path, cwes in tool_findings(tool, report):
        raw_findings += 1
        name = case_name(path)
        if not cwes:
            untagged += 1
        if name not in labels:
            outside += 1
        elif labels[name]['cwe'] in cwes:
            matched.add(name)
    results = Counter()
    per_category = {}
    for name, info in labels.items():
        hit = name in matched
        key = ('tp' if hit else 'fn') if info['vulnerable'] else ('fp' if hit else 'tn')
        results[key] += 1
        category = per_category.setdefault(info['category'], Counter())
        category[key] += 1
    tp, fp, tn, fn = (results[k] for k in ('tp', 'fp', 'tn', 'fn'))
    return {'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn,
            'precision': tp / (tp + fp) if tp + fp else None,
            'recall': tp / (tp + fn) if tp + fn else None,
            'false_positive_rate': fp / (fp + tn) if fp + tn else None,
            'raw_findings': raw_findings, 'untagged_findings': untagged,
            'findings_outside_labeled_cases': outside,
            'per_category': {k: {field: values[field] for field in ('tp', 'fp', 'tn', 'fn')}
                             for k, values in sorted(per_category.items())}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--expected', required=True)
    parser.add_argument('--cases', required=True, type=Path)
    parser.add_argument('--gun', required=True)
    parser.add_argument('--bandit', required=True)
    parser.add_argument('--semgrep', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--exclude-incomplete-gun-cases', action='store_true',
                        help='Exclude GUN non-converged cases from every tool, and report them')
    args = parser.parse_args()
    labels = labels_from_csv(args.expected)
    reports = {name: json.loads(Path(getattr(args, name)).read_text(encoding='utf-8'))
               for name in ('gun', 'bandit', 'semgrep')}
    expected_names = set(labels)
    case_names = {case_name(p) for p in args.cases.glob('BenchmarkTest*.py')}
    bandit_names = {case_name(p) for p in reports['bandit'].get('metrics', {})} - {None}
    semgrep_names = {case_name(p) for p in reports['semgrep'].get('paths', {}).get('scanned', [])} - {None}
    gun_stats = reports['gun'].get('stats', {})
    gun_cases = (gun_stats.get('total_modules') if gun_stats.get('mode') == 'full'
                 else gun_stats.get('case_files'))
    if (case_names != expected_names or bandit_names != expected_names
            or semgrep_names != expected_names
            or gun_cases != len(expected_names)):
        raise ValueError('Missing or unexpected benchmark cases in inputs or scanner coverage')
    incomplete = reports['gun'].get('analysis', {}).get('incomplete_cases', [])
    excluded = {case_name(name) for name in incomplete}
    if excluded:
        if not args.exclude_incomplete_gun_cases or None in excluded or not excluded <= expected_names:
            raise ValueError('GUN has incomplete cases; explicitly exclude them from every tool')
        labels = {name: info for name, info in labels.items() if name not in excluded}
        reports['gun']['analysis']['analysis_complete'] = True
    elif reports['gun'].get('analysis', {}).get('analysis_complete') is not True:
        raise ValueError('GUN completeness status is missing or inconsistent')
    for report, key, path_key in ((reports['gun'], 'findings', None),
                                  (reports['bandit'], 'results', 'filename'),
                                  (reports['semgrep'], 'results', 'path')):
        report[key] = [item for item in report.get(key, [])
                       if case_name(item.get(path_key, '') if path_key else
                                    item.get('sink', {}).get('file_path', '')) not in excluded]
    result = {'method': 'file-level exact-CWE presence per labeled case; not an official OWASP scorecard',
              'excluded_incomplete_gun_cases': sorted(excluded),
              'cases': len(labels),
              'positive_cases': sum(info['vulnerable'] for info in labels.values()),
              'negative_cases': sum(not info['vulnerable'] for info in labels.values()),
              'tools': {name: score(labels, name, reports[source]) for name, source in
                        [('gun-strict', 'gun'), ('gun-all', 'gun'), ('bandit', 'bandit'), ('semgrep', 'semgrep')]}}
    Path(args.output).write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
