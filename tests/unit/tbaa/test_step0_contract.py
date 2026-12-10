"""STEP 0 executable contract tests.

STATUS: EXECUTABLE -- SAFE DEFAULT
TBAA MODE: NO-PRUNE

These tests validate the *interface itself*, not an end-to-end differential
run against GUN's fixpoint engine -- that engine (`CrossModuleTaintEngine`
and the constraint-graph builder referenced from `scan.py`) is not part of
this lean export, so a real `Findings_TBAA0 == Findings_baseline` run over
an actual corpus is Gemini's integration task once it has the full
repository (see ARCHITECTURE doc section 6).

What these tests DO prove, right now, with no engine required:

1. `NoPruneTBAA` never prunes, for any input -- this is what makes
   `E_TBAA0 == E_baseline` true *by construction* rather than by hoping the
   fixpoint happens to agree.
2. `AliasContext.proves_non_alias()` is a hard conjunction: a context that
   is "favorable" on every field but one still fails. This is the
   regression test for the exact failure mode the review was worried about
   -- `can_prune_alias` quietly turning back into a type-oracle `may_alias`
   under a new name.
3. The default, no-argument `AliasContext()` proves nothing. If this test
   ever fails, someone flipped a default from unsafe to unsafe-looking-safe.

Level A/B semantic corpus (T01-T12 from the TBAA test battery) belongs in a
sibling file once there is a real `can_prune_alias` implementation with
pruning logic to exercise; against `NoPruneTBAA` every one of those cases
trivially retains the edge, so encoding all twelve here would test the
default constructor, not the semantics they are meant to check.
"""

from __future__ import annotations

import itertools

import pytest

from security_auditor.analysis.alias import (
    AliasContext,
    NoPruneTBAA,
    OriginConfidence,
    infer_alloc_type,
)


# ------------------------------------------------------------ NoPruneTBAA

def test_no_prune_tbaa_retains_default_context():
    pruner = NoPruneTBAA()
    assert pruner.can_prune_alias("cls:Foo", "cls:Bar", AliasContext()) is False


def test_no_prune_tbaa_retains_even_a_fully_favorable_context():
    """The pruner ignores the context entirely -- this is the point of STEP 0."""
    favorable = AliasContext(
        left_types=frozenset({"Foo"}),
        right_types=frozenset({"Bar"}),
        left_escaped=False,
        right_escaped=False,
        left_dynamic_access=False,
        right_dynamic_access=False,
        left_monkey_patched=False,
        right_monkey_patched=False,
        closed_world=True,
        left_origin_confidence=OriginConfidence.PROVEN,
        right_origin_confidence=OriginConfidence.PROVEN,
        analysis_epoch="epoch-1",
    )
    pruner = NoPruneTBAA()
    assert pruner.can_prune_alias("cls:Foo", "cls:Bar", favorable) is False


def test_no_prune_tbaa_is_exhaustively_false_over_the_boolean_gate_space():
    """E_TBAA0 == E_baseline requires 'never prunes', not 'usually doesn't'."""
    bool_fields = [
        "left_escaped", "right_escaped",
        "left_dynamic_access", "right_dynamic_access",
        "left_monkey_patched", "right_monkey_patched",
        "closed_world",
    ]
    pruner = NoPruneTBAA()
    for combo in itertools.product([True, False], repeat=len(bool_fields)):
        ctx = AliasContext(**dict(zip(bool_fields, combo)))
        assert pruner.can_prune_alias("a", "b", ctx) is False


# ------------------------------------------------------------ proves_non_alias gating

def test_default_context_proves_nothing():
    assert AliasContext().proves_non_alias() is False


@pytest.mark.parametrize(
    "override",
    [
        {"closed_world": False},
        {"left_escaped": True},
        {"right_escaped": True},
        {"left_dynamic_access": True},
        {"right_dynamic_access": True},
        {"left_monkey_patched": True},
        {"right_monkey_patched": True},
        {"left_origin_confidence": OriginConfidence.ASSUMED},
        {"right_origin_confidence": OriginConfidence.ASSUMED},
        {"analysis_epoch": ""},
        {"left_types": frozenset()},
        {"right_types": frozenset()},
        {"left_types": frozenset({"Any"})},
        {"right_types": frozenset({"Any"})},
    ],
)
def test_single_unfavorable_field_blocks_proof(override):
    """Every gate is load-bearing on its own -- a single failing field must
    block proof even when every other field is maximally favorable.

    This is the direct regression test for 'exact-same-class cannot be
    assumed safe just because the types match' from the review: it proves
    the *mechanism* (any one unmet gate blocks the whole conjunction)
    without yet asserting a specific type-compatibility verdict, since
    `_types_provably_incompatible` is intentionally unimplemented at STEP 0.
    """
    favorable = dict(
        left_types=frozenset({"Foo"}),
        right_types=frozenset({"Bar"}),
        left_escaped=False,
        right_escaped=False,
        left_dynamic_access=False,
        right_dynamic_access=False,
        left_monkey_patched=False,
        right_monkey_patched=False,
        closed_world=True,
        left_origin_confidence=OriginConfidence.PROVEN,
        right_origin_confidence=OriginConfidence.PROVEN,
        analysis_epoch="epoch-1",
    )
    favorable.update(override)
    assert AliasContext(**favorable).proves_non_alias() is False


def test_fully_favorable_context_proves_nothing_without_hierarchy():
    """With no TypeHierarchy wired in, even a maximally favorable context
    proves nothing -- the safe default lives in the type-compat function
    (``hierarchy=None`` returns False), not in caller discipline.
    """
    fully_favorable = AliasContext(
        left_types=frozenset({"Foo"}),
        right_types=frozenset({"Bar"}),
        left_escaped=False,
        right_escaped=False,
        left_dynamic_access=False,
        right_dynamic_access=False,
        left_monkey_patched=False,
        right_monkey_patched=False,
        closed_world=True,
        left_origin_confidence=OriginConfidence.PROVEN,
        right_origin_confidence=OriginConfidence.PROVEN,
        analysis_epoch="epoch-1",
    )
    assert fully_favorable.proves_non_alias() is False


def test_fully_favorable_context_with_hierarchy_proves_disjoint_classes():
    """STEP 3/4: with a real CHA hierarchy and every gate open, unrelated
    classes are provably non-aliasing.  (The STEP 0 variant of this test
    asserting an unconditional False was retired when the proof shipped;
    per its docstring, that change is sanctioned by a corpus-backed
    enablement decision recorded in the architecture doc.)"""
    from security_auditor.analysis.alias import TypeHierarchy

    favorable = AliasContext(
        left_types=frozenset({"Foo"}),
        right_types=frozenset({"Bar"}),
        left_escaped=False,
        right_escaped=False,
        left_dynamic_access=False,
        right_dynamic_access=False,
        left_monkey_patched=False,
        right_monkey_patched=False,
        closed_world=True,
        left_origin_confidence=OriginConfidence.PROVEN,
        right_origin_confidence=OriginConfidence.PROVEN,
        analysis_epoch="epoch-1",
        hierarchy=TypeHierarchy({}),
    )
    assert favorable.proves_non_alias() is True


# ------------------------------------------------------------ infer_alloc_type

@pytest.mark.parametrize(
    "alloc_key,expected",
    [
        ("cls:Foo", "Foo"),
        ("cls:pkg.mod.Foo", "pkg.mod.Foo"),
        ("cls:", ""),
        ("not_a_class_obj_key", ""),
        ("", ""),
    ],
)
def test_infer_alloc_type(alloc_key, expected):
    assert infer_alloc_type(alloc_key) == expected


def test_infer_alloc_type_never_returns_a_list():
    """Regression test for the exact bug v2.1 section 5.2 corrects."""
    result = infer_alloc_type("cls:Foo")
    assert isinstance(result, str)
