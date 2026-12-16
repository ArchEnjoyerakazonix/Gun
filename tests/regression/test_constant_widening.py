"""Constant propagation must stabilize without losing unrelated facts."""
import pytest

from security_auditor.analysis import CrossModuleTaintEngine
from security_auditor.analysis.incremental import value_from_data, value_to_data
from security_auditor.analysis.values import BOTTOM, MAX_CONSTANT_LENGTH, Value

SOURCE = """
class Box:
    def update(self):
        self.label = "prefix_" + self.label
"""


@pytest.mark.parametrize("solver", ["rounds", "worklist"])
def test_recursive_field_reaches_a_stable_unknown(solver):
    engine = CrossModuleTaintEngine(solver=solver)
    engine.analyze_source_code(SOURCE)
    assert engine.analysis_complete
    label = engine.heap_out[("cls:snippet.Box", "label")]
    assert label.constants_widened
    assert label.join(Value().with_constants(["later"])) == label


def test_explicit_limit_still_reports_incomplete():
    engine = CrossModuleTaintEngine(max_rounds=2)
    engine.analyze_source_code(SOURCE)
    assert not engine.analysis_complete


def test_cache_keeps_unknown_distinct_from_bottom():
    value = Value().with_constants(["x" * (MAX_CONSTANT_LENGTH + 1)])
    restored = value_from_data(value_to_data(value))
    assert restored == value != BOTTOM
    assert restored.taint_only().constants_widened
    assert not Value().with_constants(["new"]).join(restored).constants


def test_large_format_product_preserves_data_flow():
    source = 'part = "a" if flag else "b"\nresult = f"{input()}' + "{part}" * 32 + '"'
    engine = CrossModuleTaintEngine()
    engine.analyze_source_code(source)
    assert engine.globals_out["snippet"]["result"].is_tainted


def test_product_is_bounded_before_expansion():
    pair = Value().with_constants(["a", "b"])
    assert pair.concatenate([pair, pair]).constants == {"aa", "ab", "ba", "bb"}
    assert pair.concatenate([pair] * 32).constants_widened
