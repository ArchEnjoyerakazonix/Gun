"""Score JSON scanner output with the pinned RealVuln matcher's public rules.

Run scans separately and pass the external benchmark checkout, target checkout
and reports. External dataset source and reports are not redistributed.
"""
import argparse
import collections
import json
import re
import sys
from pathlib import Path


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--benchmark', type=Path, required=True)
    ap.add_argument('--ground-truth', type=Path, required=True)
    ap.add_argument('--target', type=Path, required=True)
    ap.add_argument('--gun', type=Path, required=True)
    ap.add_argument('--bandit', type=Path, required=True)
    ap.add_argument('--semgrep', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    args = ap.parse_args()
    sys.path.insert(0, str(args.benchmark.resolve()))
    from parsers.base import NormalisedFinding
    from scorer.matcher import load_ground_truth, match_findings

    gt = load_ground_truth(str(args.ground_truth))
    root = args.target.resolve()
    def path_of(value):
        path = Path(value)
        if path.is_absolute():
            try:
                path = path.relative_to(root)
            except ValueError as exc:
                raise ValueError(f'Finding outside target: {path}') from exc
        if '..' in path.parts:
            raise ValueError(f'Unsafe relative finding path: {path}')
        return path.as_posix()

    def make(path, cwe, line, tool, rule=None):
        return NormalisedFinding(file=path_of(path), cwe=cwe, line=line,
                                 function=None, severity=None, rule_id=rule,
                                 message=None, scanner=tool)
    reports = {name: json.loads(getattr(args, name).read_text())
               for name in ('gun', 'bandit', 'semgrep')}
    if reports['bandit'].get('errors') or reports['semgrep'].get('errors'):
        raise ValueError('Scanner reported errors')
    findings = {}
    untagged = collections.Counter()
    findings['gun'] = [make(x['sink']['file_path'], x['cwe'], x['sink']['line_no'], 'gun')
                       for x in reports['gun'].get('findings', []) if x.get('cwe')]
    findings['gun-strict'] = [make(x['sink']['file_path'], x['cwe'], x['sink']['line_no'], 'gun-strict')
                              for x in reports['gun'].get('findings', [])
                              if x.get('cwe') and x.get('tier', 'strict') == 'strict']
    findings['bandit'] = []
    for x in reports['bandit'].get('results', []):
        cwe = x.get('issue_cwe', {}).get('id')
        if cwe:
            findings['bandit'].append(make(x['filename'], f'CWE-{cwe}', x.get('line_number'), 'bandit', x.get('test_id')))
        else:
            untagged['bandit'] += 1
    findings['semgrep'] = []
    for x in reports['semgrep'].get('results', []):
        raw = x.get('extra', {}).get('metadata', {}).get('cwe', [])
        if isinstance(raw, str):
            raw = [raw]
        cwes = {m.group(0).upper() for item in raw for m in [re.search(r'CWE-\d+', str(item), re.I)] if m}
        if not cwes:
            untagged['semgrep'] += 1
        for cwe in sorted(cwes):
            findings['semgrep'].append(make(x['path'], cwe, x.get('start', {}).get('line'), 'semgrep', x.get('check_id')))

    result = {'repo_id': gt['repo_id'], 'commit_sha': gt['commit_sha'],
              'matcher': 'RealVuln maximum-v2: file + acceptable CWE + line range +/- 10',
              'gun_analysis': reports['gun'].get('analysis'),
              'gun_comparable': reports['gun'].get('analysis', {}).get('analysis_complete') is True,
              'tools': {}}
    for name, items in findings.items():
        matches = match_findings(items, gt, matcher_version='maximum-v2')
        counts = collections.Counter(m.classification for m in matches)
        fp_traps = sum(m.classification == 'FP' and m.ground_truth_entry is not None for m in matches)
        tp, fp, fn, tn = (counts[x] for x in ('TP', 'FP', 'FN', 'TN'))
        result['tools'][name] = {'tp': tp, 'fp': fp, 'fn': fn, 'tn': tn,
                                 'fp_matched_safe_traps': fp_traps,
                                 'fp_unmatched_findings': fp - fp_traps,
                                 'recall': tp / (tp + fn) if tp + fn else None,
                                 'precision': tp / (tp + fp) if tp + fp else None,
                                 'normalised_findings': len(items),
                                 'untagged_findings': untagged[name]}
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
