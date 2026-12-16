import json

import pytest

from benchmarks.runners.compact_compare import score
from security_auditor.evaluation.evaluator import BenchmarkEvaluator, CORPUS_MAP


class UnrelatedWarning:
    def name(self):
        return "test"

    def scan_file(self, path):
        return [{"cwe": "CWE-20"}]


def test_wrong_category_is_a_miss(tmp_path, monkeypatch):
    monkeypatch.setitem(CORPUS_MAP, "sample", tmp_path)
    case = {"code": "pass", "is_vulnerable": True, "cwe": "CWE-22"}
    (tmp_path / "one.json").write_text(json.dumps(case))
    metrics = BenchmarkEvaluator(UnrelatedWarning()).evaluate_corpus("sample")
    assert metrics.fn == 1 and metrics.fp == 0
    assert metrics.details[0]["verdict"] == "FN"


def test_bad_fixture_stops_evaluation(tmp_path, monkeypatch):
    monkeypatch.setitem(CORPUS_MAP, "sample", tmp_path)
    (tmp_path / "one.json").write_text("{}")
    with pytest.raises(ValueError, match="Invalid benchmark case"):
        BenchmarkEvaluator(UnrelatedWarning()).evaluate_corpus("sample")


def test_exact_category_deduplicates_and_ignores_unrelated_warnings():
    labels = {"a": (True, "CWE-22"), "b": (False, "CWE-22")}
    result = score(labels, {"a": ["CWE-22", "CWE-22"], "b": ["CWE-20"]})
    assert result == dict(tp=1, tn=1, fp=0, fn=0, precision=100, recall=100)
