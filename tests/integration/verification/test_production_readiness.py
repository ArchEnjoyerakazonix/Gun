"""Production-readiness contracts for modern Python and repository scanning."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.incremental import IncrementalAnalyzer
from security_auditor.analysis.reporting import to_sarif


def cwes(source: str):
    return sorted({f.cwe for f in CrossModuleTaintEngine().analyze_source_code(source)})


class TestModernFlow(unittest.TestCase):
    def test_walrus_and_async_with(self):
        source = """
import os
from flask import request

async def run(req):
    if (data := request.args.get('cmd')):
        os.system(data)
"""
        self.assertEqual(cwes(source), ["CWE-78"])

    def test_nested_mapping_pattern(self):
        source = """
import os
def run(payload):
    match payload:
        case {'user_input': value, **rest}:
            os.system(value)
run({'user_input': request.args.get('cmd')})
"""
        self.assertEqual(cwes(source), ["CWE-78"])

    def test_async_for_flow(self):
        source = """
import os
async def run(items):
    async for item in items:
        os.system(item)
run(request.args['items'])
"""
        self.assertEqual(cwes(source), ["CWE-78"])


class TestRealWorldSinks(unittest.TestCase):
    def test_process_and_archive_sinks(self):
        source = """
import os
import subprocess
import tarfile
from flask import request

def run(archive: tarfile.TarFile):
    cmd = request.args.get('cmd')
    subprocess.Popen(cmd, shell=True)
    os.system(cmd)
    archive.extractall(request.args.get('dest'))
"""
        findings = CrossModuleTaintEngine().analyze_source_code(source)
        self.assertEqual(sorted({f.cwe for f in findings}), ["CWE-22", "CWE-78"])

    def test_constant_controls(self):
        source = """
import os
import subprocess
def run():
    subprocess.run(['id'], shell=False)
    os.system('true')
"""
        self.assertEqual(cwes(source), [])


class TestProductionDiagnostics(unittest.TestCase):
    def test_parse_errors_are_reported_and_scan_continues(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, 'broken.py').write_text('def broken(:\n', encoding='utf-8')
            Path(root, 'safe.py').write_text('x = 1\n', encoding='utf-8')
            engine = CrossModuleTaintEngine()
            self.assertEqual(engine.analyze_repository(root), [])
            self.assertIn(str(Path(root, 'broken.py')), engine.index.parse_errors)
            self.assertGreaterEqual(engine.stats()['parse_error_count'], 1)

    def test_file_size_limit_is_visible(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root, 'large.py')
            path.write_text('x = 1\n' * 100, encoding='utf-8')
            engine = CrossModuleTaintEngine()
            engine.analyze_repository(root, max_file_bytes=4)
            self.assertIn(str(path), engine.index.parse_errors)

    def test_sarif_contains_columns_and_flow(self):
        source = "import os\ncmd = request.args['cmd']\nos.system(cmd)\n"
        finding = CrossModuleTaintEngine().analyze_source_code(source)[0]
        sarif = to_sarif([finding])
        result = sarif['runs'][0]['results'][0]
        region = result['locations'][0]['physicalLocation']['region']
        self.assertIn('startColumn', region)
        self.assertIn('endColumn', region)
        self.assertTrue(result['codeFlows'][0]['threadFlows'][0]['locations'])


if __name__ == '__main__':
    unittest.main()
