"""STEP 3: the type-compatibility proof (`_types_provably_incompatible`).

Semantics under test:
- same class                      -> compatible (never prune)
- ancestor/descendant             -> compatible (never prune)
- siblings sharing a visible base -> compatible (a base-typed reference may
  hold either; naive "sibling => prune" erases real flows)
- siblings sharing an EXTERNAL base -> compatible (we cannot see through it)
- unrelated leaves (no common ancestor except implicit object) -> incompatible
- hierarchy=None                  -> always False (safe default)
- empty/Any type sets             -> always False (guarded in proves_non_alias)
"""
import pytest
from security_auditor.analysis.alias import TypeHierarchy, _types_provably_incompatible


@pytest.fixture
def hier():
    # app.Base <- app.A, app.B (repo siblings)
    # app.Lone, app.Lone2 <- ext.Lib (shared EXTERNAL base)
    # other.Foo / other.Bar are unrelated leaves
    return TypeHierarchy.from_base_chains({
        "app.Base": ["app.Base"],
        "app.A": ["app.A", "app.Base"],
        "app.B": ["app.B", "app.Base"],
        "app.Lone": ["app.Lone", "ext.Lib"],
        "app.Lone2": ["app.Lone2", "ext.Lib"],
        "other.Foo": ["other.Foo"],
        "other.Bar": ["other.Bar"],
    })


@pytest.mark.parametrize("a,b", [
    ("app.A", "app.A"),            # same class
    ("app.A", "app.Base"),         # descendant of
    ("app.Base", "app.A"),         # ancestor of
    ("app.A", "app.B"),            # siblings through a visible base
    ("app.Lone", "app.Lone2"),     # siblings through the external base only
])
def test_compatible_pairs(hier, a, b):
    assert hier.are_compatible(a, b)


@pytest.mark.parametrize("a,b", [
    ("other.Foo", "other.Bar"),    # unrelated leaves
    ("app.A", "other.Foo"),        # different branches entirely
    ("app.Lone", "other.Foo"),     # external base is not shared here
])
def test_incompatible_pairs(hier, a, b):
    assert hier.are_incompatible(a, b)


def test_unknown_class_is_incompatible_but_consulted_safely(hier):
    # A class the hierarchy never saw cannot be proven related to anything.
    assert hier.are_incompatible("unknown.Cls", "other.Foo")


def test_all_pairs_disjointness(hier):
    assert _types_provably_incompatible(
        frozenset({"other.Foo"}), frozenset({"other.Bar"}), hierarchy=hier)
    assert _types_provably_incompatible(
        frozenset({"app.A"}), frozenset({"other.Bar"}), hierarchy=hier)
    # one compatible pair (siblings through app.Base) poisons the proof
    assert not _types_provably_incompatible(
        frozenset({"app.A"}), frozenset({"app.B", "other.Bar"}),
        hierarchy=hier)


def test_no_hierarchy_is_always_false():
    assert _types_provably_incompatible(
        frozenset({"Foo"}), frozenset({"Bar"}), hierarchy=None) is False


def test_empty_type_sets_are_always_false(hier):
    assert _types_provably_incompatible(frozenset(), frozenset({"Bar"}),
                                        hierarchy=hier) is False
    assert _types_provably_incompatible(frozenset({"Foo"}), frozenset(),
                                        hierarchy=hier) is False
