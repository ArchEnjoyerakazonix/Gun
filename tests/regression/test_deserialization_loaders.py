"""CWE-502 coverage for deserialization loaders and safe-loader suppression.

Cases mirror real code and semgrep-rules ground truth (avoid-insecure-deserialization,
avoid-pyyaml-load, avoid-jsonpickle, tainted-pickle-deserialization).
"""
import pytest

from security_auditor.analysis import CrossModuleTaintEngine

PRELUDE = """
import os
import sys
import _pickle
import cPickle
import dill
import shelve
import marshal
import jsonpickle
import yaml
from base64 import b64decode

payload = sys.argv[1]
"""


def _cwes(body: str, bounty_mode: bool = True):
    engine = CrossModuleTaintEngine()
    findings = engine.analyze_source_code(PRELUDE + body, file_path="t.py")
    if bounty_mode:
        findings = [
            f for f in findings
            if not str(getattr(getattr(f, "source_node", None),
                               "symbol_name", "")).endswith("_hygiene")
        ]
    return [f.cwe for f in findings]


VULNERABLE = [
    # _pickle / cPickle / dill
    '_pickle.loads(payload)',
    'cPickle.loads(payload)',
    'dill.loads(payload)',
    'dill.loads(b64decode(payload))',
    # shelve
    'shelve.loads(payload)',
    'shelve.open(payload)',
    # marshal
    'marshal.loads(payload)',
    # jsonpickle
    'jsonpickle.decode(payload)',
    'jsonpickle.unpickler.decode(payload)',
    # yaml unsafe load
    'yaml.unsafe_load(payload)',
    'yaml.unsafe_load_all(payload)',
    # yaml.load without safe loader
    'yaml.load(payload)',
    'yaml.load_all(payload)',
    'yaml.load(payload, Loader=yaml.Loader)',
    'yaml.load(payload, Loader=yaml.UnsafeLoader)',
    'yaml.load(payload, Loader=yaml.CLoader)',
    'yaml.load_all(payload, Loader=yaml.Loader)',
]

SAFE = [
    # literal payloads
    "_pickle.loads('hardcoded')",
    "cPickle.loads('hardcoded')",
    "dill.loads('hardcoded')",
    "marshal.loads(b'code')",
    "jsonpickle.decode('foobar')",
    # shelve with constant path
    "name = 'foobar'\nshelve.open(f'/tmp/path/{name}')",
    "shelve.open('/tmp/cache.db')",
    # yaml with explicit safe loaders
    'yaml.safe_load(payload)',
    'yaml.safe_load_all(payload)',
    'yaml.load(payload, Loader=yaml.SafeLoader)',
    'yaml.load(payload, Loader=yaml.CSafeLoader)',
    'yaml.load(payload, Loader=yaml.BaseLoader)',
    'yaml.load_all(payload, Loader=yaml.SafeLoader)',
    'yaml.load_all(payload, Loader=yaml.CSafeLoader)',
    'yaml.load_all(payload, Loader=yaml.BaseLoader)',
    # safe loader held in variable
    'ldr = yaml.SafeLoader\nyaml.load(payload, Loader=ldr)',
]


@pytest.mark.parametrize("body", VULNERABLE)
def test_deserialization_vulnerable(body):
    assert "CWE-502" in _cwes(body), body


@pytest.mark.parametrize("body", SAFE)
def test_deserialization_safe(body):
    assert "CWE-502" not in _cwes(body), body
