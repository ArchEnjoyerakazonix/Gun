"""Declarative Model Schema for Security Auditor (Models-as-Data architecture).

Defines immutable, typed schema structures for framework models, sources, sinks,
sanitizers, propagators, and predicate guards.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple, Any, FrozenSet


class SchemaValidationError(ValueError):
    """Raised when a declarative YAML/JSON model pack violates schema rules."""
    pass


@dataclass(frozen=True)
class AttributeSpec:
    attr_name: str
    result_type: Optional[str] = None
    source_kind: Optional[str] = None
    element_type: Optional[str] = None
    is_tainted: bool = False
    proven_capabilities: FrozenSet[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class MethodSpec:
    method_name: str
    result_type: Optional[str] = None
    source_kind: Optional[str] = None
    is_source: bool = False
    is_sink: bool = False
    sink_cwe: Optional[str] = None
    category: str = ""
    severity: str = "CRITICAL"
    dangerous_args: Tuple[int, ...] = ()
    dangerous_keywords: Tuple[str, ...] = ()
    suppress_if_capabilities: Tuple[str, ...] = ()
    requires_capabilities: Tuple[str, ...] = ()
    safe_keyword_values: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    unsafe_keyword_values: Dict[str, Tuple[str, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class TypeModel:
    fqn: str
    attributes: Dict[str, AttributeSpec] = field(default_factory=dict)
    methods: Dict[str, MethodSpec] = field(default_factory=dict)
    element_type: Optional[str] = None
    proven_capabilities: FrozenSet[str] = field(default_factory=frozenset)  # e.g. {"FILE_LIKE"}, {"PATH_LIKE"}
    doc: str = ""


@dataclass(frozen=True)
class SinkModel:
    cwe: str
    category: str
    severity: str
    fqns: Tuple[str, ...]
    dangerous_args: Tuple[int, ...] = ()
    dangerous_keywords: Tuple[str, ...] = ()
    receiver_dangerous: bool = False
    suppress_if_capabilities: Tuple[str, ...] = ()
    requires_capabilities: Tuple[str, ...] = ()
    safe_keyword_values: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    unsafe_keyword_values: Dict[str, Tuple[str, ...]] = field(default_factory=dict)
    configuration_sink: bool = False
    requires_pinned_revision: bool = False
    doc: str = ""


@dataclass(frozen=True)
class SourceModel:
    entrypoint_annotations: Tuple[str, ...] = ()
    entrypoint_names: Tuple[str, ...] = ()
    attribute_sources: Dict[str, str] = field(default_factory=dict)  # "GET" -> "django.request.GET"
    mark_kind: str = ""
    doc: str = ""


@dataclass(frozen=True)
class SanitizerModel:
    fqn: str
    clears_cwes: Tuple[str, ...] = ()
    target_arg: int = 0
    doc: str = ""


@dataclass(frozen=True)
class PropagatorModel:
    fqn: str
    from_arg: Optional[int] = None
    to_result: bool = True
    wrapper_type: Optional[str] = None
    doc: str = ""


@dataclass(frozen=True)
class PredicateGuardModel:
    fqn: str
    constraint: str
    target_arg_pos: int = 0
    target_kwarg: str = "url"
    allowlist_arg_pos: Optional[int] = 1
    allowlist_kwarg: Optional[str] = "allowed_hosts"
    allows_ssrf_when_concrete: bool = True
    doc: str = ""


@dataclass(frozen=True)
class ModelPack:
    name: str
    version: str
    framework: str
    description: str = ""
    types: Dict[str, TypeModel] = field(default_factory=dict)
    sinks: Tuple[SinkModel, ...] = field(default_factory=tuple)
    sources: Tuple[SourceModel, ...] = field(default_factory=tuple)
    sanitizers: Tuple[SanitizerModel, ...] = field(default_factory=tuple)
    propagators: Tuple[PropagatorModel, ...] = field(default_factory=tuple)
    predicate_guards: Tuple[PredicateGuardModel, ...] = field(default_factory=tuple)
