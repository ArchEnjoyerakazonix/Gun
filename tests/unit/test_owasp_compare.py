import unittest

from benchmarks.runners.owasp_compare import cwe_numbers, case_name, score


class OwaspScoringTests(unittest.TestCase):
    def test_cwe_and_case_parsing(self):
        self.assertEqual(cwe_numbers(['CWE-79: XSS', 'CWE-89']), {'79', '89'})
        self.assertEqual(case_name('/tmp/BenchmarkTest00001.py'), 'BenchmarkTest00001')
        self.assertIsNone(case_name('/tmp/not-a-case.py'))

    def test_exact_cwe_and_safe_cases(self):
        labels = {
            'BenchmarkTest00001': {'category': 'xss', 'vulnerable': True, 'cwe': '79'},
            'BenchmarkTest00002': {'category': 'xss', 'vulnerable': False, 'cwe': '79'},
            'BenchmarkTest00003': {'category': 'xss', 'vulnerable': True, 'cwe': '79'},
        }
        report = {'errors': [], 'results': [
            {'filename': 'BenchmarkTest00001.py', 'issue_cwe': {'id': 79}},
            {'filename': 'BenchmarkTest00002.py', 'issue_cwe': {'id': 79}},
            {'filename': 'BenchmarkTest00003.py', 'issue_cwe': {'id': 20}},
        ]}
        result = score(labels, 'bandit', report)
        self.assertEqual((result['tp'], result['fp'], result['fn']), (1, 1, 1))
        self.assertEqual(result['precision'], 0.5)
        self.assertEqual(result['recall'], 0.5)

    def test_incomplete_analysis_is_rejected(self):
        with self.assertRaises(ValueError):
            score({}, 'gun-all', {'analysis': {'analysis_complete': False}})
        with self.assertRaises(ValueError):
            score({}, 'semgrep', {'errors': [{'message': 'failed'}]})

    def test_gun_strict_excludes_audit(self):
        labels = {'BenchmarkTest00001': {'category': 'xss', 'vulnerable': True, 'cwe': '79'}}
        report = {'analysis': {'analysis_complete': True}, 'findings': [
            {'tier': 'audit', 'cwe': 'CWE-79', 'sink': {'file_path': 'BenchmarkTest00001.py'}}]}
        self.assertEqual(score(labels, 'gun-strict', report)['fn'], 1)
        self.assertEqual(score(labels, 'gun-all', report)['tp'], 1)


if __name__ == '__main__':
    unittest.main()
