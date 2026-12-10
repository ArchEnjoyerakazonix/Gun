"""GUN v2.1 -- TBAA alias-pruning contract (STEP 0: typed interface, safe default).

STATUS: EXECUTABLE -- PROOF-READY, RULE DISABLED
TBAA MODE: NO-PRUNE (NoPruneTBAA is still the only wired default)

This module intentionally prunes *nothing*. Its only job right now is to give
the rest of v2.1 (Level A/B semantic tests, the differential harness, and
eventually one real pruning rule at a time) a real, importable interface to
test against, instead of a pseudocode function living only in a spec.

Why this exists as its own module rather than a bare `may_alias()` function:

    A single free function of the shape

        may_alias(var_type, alloc_type, *, dynamic=False, closed_world=False)

    invites exactly one failure mode: someone eventually implements it by
    comparing `var_type == alloc_type` and calling it done. That is a type
    *oracle*, not a proof. `AliasPruner.can_prune_alias()` answers a
    narrower question on purpose: "does this specific, fully-populated
    AliasContext constitute a sufficient proof, under the analysis's own
    declared assumptions, that `left` and `right` cannot alias?" -- not
    "do the types look different?". `AliasContext.proves_non_alias()` is
    where that proof obligation lives, as an explicit conjunction of gates,
    not a heuristic score.

Relationship to `Value.objs` (see `analysis/values.py`):

    `Value.objs` is `FrozenSet[str]` -- opaque allocation-site keys, e.g.
    `cls:<TypeName>` (see `infer_alloc_type` below).
    v2.1 spec section 5.2). `Value.join()` unions `objs` unconditionally;
    that union MUST remain sound and is NOT the integration point for TBAA.
    An `AliasPruner` is meant to be consulted *before* two allocation-site
    keys are allowed to participate in the same def-use / points-to edge
    in the constraint-graph builder -- i.e. upstream of `Value.join()`,
    not inside it. That builder is not part of this lean export; locating
    the exact call site is an explicit open task, see ARCHITECTURE doc
    section 2.5.

Nothing in this file may prune an edge yet. `NoPruneTBAA` is the only
concrete `AliasPruner` shipped here, and it always returns False. This
gives the STEP 0 release invariant for free, by construction:

    E_TBAA0 == E_baseline
    Findings_TBAA0 == Findings_baseline

because no edge this pruner is consulted on is ever removed.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from typing import FrozenSet, Mapping, Optional, Sequence


# --------------------------------------------------------------------- origin

class OriginConfidence(Enum):
    """How the type/allocation information attached to one side was derived.

    Intentionally two values, not a five-point scale. A confidence scale
    invites "medium confidence" to quietly become "good enough to prune" the
    first time someone is under deadline pressure. There is no such thing as
    partial proof for a pruning decision: either this side's type/alloc-site
    information was derived under a rule the analysis is willing to stand
    behind (PROVEN), or it was not (ASSUMED) -- and ASSUMED must never clear
    the pruning gate, full stop.
    """

    #: Derived under a rule the analysis explicitly verifies: e.g. a single,
    #: unambiguous allocation site reaches this point with no join, no
    #: dynamic attribute access, and no unresolved call in between.
    PROVEN = "proven"

    #: Everything else, including "the type-inference pass produced a
    #: value" and "widening had already merged multiple sources by the time
    #: this was read". This is the default for a reason.
    ASSUMED = "assumed"


# --------------------------------------------------------------------- context

@dataclass(frozen=True)
class AliasContext:
    """Everything a pruning decision for one (left, right) pair may consult.

    Every boolean defaults to the *unsafe-to-prune* value (escaped=True,
    dynamic_access=True, monkey_patched=True). A caller must positively
    demonstrate safety for every field; an `AliasContext()` constructed with
    no arguments proves nothing and `proves_non_alias()` on it is False.

    `analysis_epoch` exists so that alloc-site/type information gathered in
    one fixpoint iteration is never silently compared against information
    from a different iteration once incremental SCC recomputation (v2.1
    section 4.2) is implemented -- an empty epoch is treated as "unknown
    iteration" and blocks proof, the same as any other unproven field.
    """

    left_alloc_sites: FrozenSet[str] = frozenset()
    right_alloc_sites: FrozenSet[str] = frozenset()

    left_types: FrozenSet[str] = frozenset()
    right_types: FrozenSet[str] = frozenset()

    left_escaped: bool = True
    right_escaped: bool = True

    left_dynamic_access: bool = True
    right_dynamic_access: bool = True

    left_monkey_patched: bool = True
    right_monkey_patched: bool = True

    closed_world: bool = False

    left_origin_confidence: OriginConfidence = OriginConfidence.ASSUMED
    right_origin_confidence: OriginConfidence = OriginConfidence.ASSUMED

    analysis_epoch: str = ""

    #: Class-hierarchy view backing ``_types_provably_incompatible``.  ``None``
    #: (the default) means "no hierarchy available": the type-compatibility
    #: proof cannot run and ``proves_non_alias()`` stays False -- the safe
    #: default is baked into the type, not into caller discipline.
    hierarchy: Optional["TypeHierarchy"] = None

    def proves_non_alias(self) -> bool:
        """True only if every gate needed to justify pruning is satisfied.

        This is a hard conjunction, deliberately written as early returns
        rather than a single boolean expression, so that adding a new
        required gate later is a one-line insertion and not a rebalancing
        of operator precedence. Every `return False` here is a *reason*,
        not just a value -- keep them in that order if you extend this.
        """
        if not self.closed_world:
            return False
        if self.left_escaped or self.right_escaped:
            return False
        if self.left_dynamic_access or self.right_dynamic_access:
            return False
        if self.left_monkey_patched or self.right_monkey_patched:
            return False
        if self.left_origin_confidence is not OriginConfidence.PROVEN:
            return False
        if self.right_origin_confidence is not OriginConfidence.PROVEN:
            return False
        if not self.analysis_epoch:
            return False
        if not self.left_types or not self.right_types:
            return False
        if "Any" in self.left_types or "Any" in self.right_types:
            return False
        return _types_provably_incompatible(
            self.left_types, self.right_types, hierarchy=self.hierarchy)


def _types_provably_incompatible(left_types: FrozenSet[str],
                                 right_types: FrozenSet[str],
                                 hierarchy: Optional["TypeHierarchy"] = None) -> bool:
    """Whether `left_types` and `right_types` can be proven disjoint.

    All-pairs disjointness (STEP 4 spec): the sets are incompatible iff NO
    left type is compatible with NO right type.  A single compatible pair
    (same class, ancestor/descendant relation, or a shared base -- including
    an *external* base the analysis cannot see through) forces False: the
    safe direction is always "retain the edge".

    ``hierarchy=None`` -- no class-hierarchy information was supplied --
    returns False unconditionally.  This is the STEP 0 behavior preserved
    for any caller that has not wired a `TypeHierarchy` in; a proof
    function must never guess.
    """
    if hierarchy is None:
        return False
    if not left_types or not right_types:
        return False
    return all(
        hierarchy.are_incompatible(left, right)
        for left in left_types for right in right_types
    )


class TypeHierarchy:
    """Immutable CHA view used by the type-compatibility proof.

    Built once per analysis run from ``RepositoryIndex.base_chain`` (which
    keeps *external* base FQNs on purpose).  Two classes are compatible iff
    they are the same class or one appears in the other's transitive
    ancestor set.  Anything else -- unrelated leaves, or siblings whose
    only common base is implicit ``object`` -- is provably disjoint *as
    class identities*.

    Deliberate divergence from the naive "sibling => incompatible" reading:
    siblings sharing a *visible* (or external) base are compatible here,
    because a base-typed reference may hold either -- pruning on siblinghood
    alone would erase genuinely possible flows.
    """

    def __init__(self, ancestors: Mapping[str, FrozenSet[str]]) -> None:
        self._ancestors: Mapping[str, FrozenSet[str]] = dict(ancestors)

    @classmethod
    def from_base_chains(cls,
                         chains: Mapping[str, Sequence[str]]) -> "TypeHierarchy":
        """Build from ``{class_fqn: base_chain}``; chain[0] is the class itself."""
        return cls({
            fqn: frozenset(chain[1:])
            for fqn, chain in chains.items() if chain
        })

    def are_compatible(self, left: str, right: str) -> bool:
        if left == right:
            return True
        left_anc = self._ancestors.get(left, ())
        right_anc = self._ancestors.get(right, ())
        if right in left_anc or left in right_anc:
            return True
        # Siblings through a shared base (visible or external): a base-typed
        # reference may hold either, so they are not provably disjoint.
        return bool(frozenset(left_anc) & frozenset(right_anc))

    def are_incompatible(self, left: str, right: str) -> bool:
        return not self.are_compatible(left, right)


# --------------------------------------------------------------------- pruner

class AliasPruner(ABC):
    """Interface consulted before treating two allocation sites as related.

    `can_prune_alias` returning True is a claim, not a guess: "within the
    analysis's declared model, `left` and `right` are proven not to alias".
    It is never "probably not" or "types look different". Callers MUST NOT
    downgrade this to a confidence score -- there is exactly one bit of
    information here, and it means what the docstring says or the caller
    should not be asking the question this way.
    """

    @abstractmethod
    def can_prune_alias(self, left: str, right: str, context: AliasContext) -> bool:
        """Return True only if `context` proves `left` and `right` cannot alias.

        `left` and `right` are opaque allocation-site keys (`Value.objs`
        members). Implementations MUST treat an `AliasContext` that does not
        satisfy `proves_non_alias()` as insufficient, and MUST return False
        for any input they are not certain about -- silence/uncertainty
        means "retain the edge", never "prune it".
        """
        raise NotImplementedError


class NoPruneTBAA(AliasPruner):
    """STEP 0 safe default. Retains every edge, unconditionally.

    This is not a placeholder to be optimized away quickly -- it is the
    baseline every future pruning rule is differential-tested against. Wire
    this in first, prove `E_TBAA0 == E_baseline` and
    `Findings_TBAA0 == Findings_baseline` on the reference corpus, and only
    then move to STEP 4 (enable exactly one real rule, gated on
    `AliasContext.proves_non_alias()`, and re-run the differential corpus
    before considering a second rule).
    """

    def can_prune_alias(self, left: str, right: str, context: AliasContext) -> bool:
        return False


# --------------------------------------------------------------------- alloc keys

def infer_alloc_type(alloc_key: str) -> str:
    """Extract the type name from a `cls:<TypeName>` allocation key.

    Corrected per v2.1 spec section 5.2: returns a string, never a list, and
    an empty string for anything that is not a `cls:` key. This does
    NOT by itself justify pruning -- it is a pure string operation, feeding
    `AliasContext.left_types` / `right_types`, which still requires every
    other gate in `proves_non_alias()` before a decision follows from it.
    """
    if not alloc_key.startswith("cls:"):
        return ""
    parts = alloc_key.split(":", 1)
    return parts[1] if len(parts) == 2 else ""
