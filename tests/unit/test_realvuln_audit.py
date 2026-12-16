from types import SimpleNamespace

import pytest

from benchmarks.runners.realvuln_audit import bucket


@pytest.mark.parametrize("file,code,near,expected", [
    ("unrelated", "A", False, "no_report_in_file"),
    ("alternate", "A", True, "competing_match"),
    ("primary", "B", True, "other_cwe_in_range"),
    ("primary", "B", False, "other_cwe_outside_range"),
    ("alternate", "A", False, "same_cwe_outside_range"),
])
def test_bucket(file, code, near, expected):
    entry = dict(file="primary", acceptable_locations=[dict(file="alternate")],
                 acceptable_cwes=["A"])
    finding = SimpleNamespace(file=file, cwe=code)
    assert bucket(entry, [finding], set(), lambda f, e: near) == expected


def test_partial_skip_preserves_alternate_location():
    entry = dict(file="p", acceptable_locations=[dict(file="q")])
    assert bucket(entry, [], {"p"}, None) == "no_report_in_file"
    assert bucket(entry, [], {"p", "q"}, None) == "all_locations_skipped"


def test_location_scope_includes_alternatives():
    from benchmarks.runners.realvuln_audit import location_scope

    entry = {"file": "template.html"}
    assert location_scope(entry) == "outside_python"
    entry["acceptable_locations"] = [{"file": "view.py"}]
    assert location_scope(entry) == "mixed"
    entry["file"] = "helper.py"
    assert location_scope(entry) == "python_only"
