"""Declarative Model Loader & Compiler (Models-as-Data architecture).

Discovers, parses, validates, and indexes YAML/JSON model packs for frameworks,
sinks, sources, sanitizers, and predicate guards.
"""

from __future__ import annotations

import os
import glob
import re
from typing import Dict, List, Optional, Set, Tuple, Any, Iterable
import yaml
import json

from security_auditor.analysis.models_schema import (
    ModelPack, TypeModel, AttributeSpec, MethodSpec, SinkModel,
    SourceModel, SanitizerModel, PropagatorModel, PredicateGuardModel,
    SchemaValidationError
)
from security_auditor.analysis.frameworks import SinkEffect

VALID_TOP_LEVEL_KEYS = frozenset({
    "name", "version", "framework", "description", "types", "sinks",
    "sources", "sanitizers", "propagators", "predicate_guards",
})
VALID_SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})
CWE_PATTERN = re.compile(r"^CWE-\d+$")


def _parse_keyword_value_map(raw: Any, field_name: str, origin: str, strict: bool) -> Dict[str, Tuple[str, ...]]:
    """Parse and validate a keyword->allowed/unsafe literal value mapping."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        if strict:
            raise SchemaValidationError(f"'{field_name}' must be a mapping in {origin}")
        return {}
    out: Dict[str, Tuple[str, ...]] = {}
    for k, vals in raw.items():
        if vals is not None and not isinstance(vals, (list, tuple)):
            if strict:
                raise SchemaValidationError(f"'{field_name}.{k}' must be a list of values in {origin}")
            continue
        out[str(k)] = tuple(repr(v) for v in (vals or ()))
    return out


class ModelRegistry:
    """Compiled repository of declarative framework and library models."""

    def __init__(self) -> None:
        self.packs: Dict[str, ModelPack] = {}
        self.types: Dict[str, TypeModel] = {}
        self.sources_by_annotation: Dict[str, SourceModel] = {}
        self.sources_by_entrypoint: Dict[str, List[SourceModel]] = {}
        self.sinks: List[SinkModel] = []
        self.sinks_by_fqn: Dict[str, List[SinkModel]] = {}
        self.sinks_by_tail: Dict[str, List[SinkModel]] = {}
        self.sanitizers: Dict[str, SanitizerModel] = {}
        self.predicate_guards: Dict[str, PredicateGuardModel] = {}
        self.propagators: Dict[str, PropagatorModel] = {}
        self.call_result_types: Dict[str, str] = {}
        self.method_result_types: Dict[Tuple[str, str], str] = {}
        self.load_errors: List[str] = []

    # ------------------------------------------------------------- parsing
    def load_pack_dict(self, data: Dict[str, Any], origin: str = "", strict: bool = True) -> ModelPack:
        """Parse and strictly validate a dictionary representation of a model pack."""
        if not isinstance(data, dict):
            raise SchemaValidationError(f"Model pack root must be a dictionary, got {type(data).__name__} in {origin}")

        if strict:
            unknown_keys = set(data.keys()) - VALID_TOP_LEVEL_KEYS
            if unknown_keys:
                raise SchemaValidationError(f"Unknown top-level keys in {origin}: {sorted(unknown_keys)}")

        if "name" not in data or not str(data["name"]).strip():
            raise SchemaValidationError(f"Missing required field 'name' in {origin}")
        name = str(data["name"]).strip()

        version = str(data.get("version", "1.0.0")).strip()
        framework = str(data.get("framework", name)).strip()
        description = str(data.get("description", ""))

        # ------------------------------------------------------------- Types
        types_map: Dict[str, TypeModel] = {}
        raw_types = data.get("types", {})
        if raw_types is not None:
            if not isinstance(raw_types, dict):
                raise SchemaValidationError(f"'types' must be a mapping in {origin}")
            for type_fqn, t_info in raw_types.items():
                if not isinstance(t_info, dict):
                    raise SchemaValidationError(f"Type specification for '{type_fqn}' must be a mapping in {origin}")
                attrs: Dict[str, AttributeSpec] = {}
                raw_attrs = t_info.get("attributes", {})
                if raw_attrs:
                    if not isinstance(raw_attrs, dict):
                        raise SchemaValidationError(f"'attributes' for type '{type_fqn}' must be a mapping in {origin}")
                    for attr_name, a_info in raw_attrs.items():
                        if isinstance(a_info, str):
                            attrs[attr_name] = AttributeSpec(attr_name=attr_name, result_type=a_info)
                        elif isinstance(a_info, dict):
                            caps = frozenset(a_info.get("proven_capabilities", ()) or a_info.get("capabilities", ()))
                            attrs[attr_name] = AttributeSpec(
                                attr_name=attr_name,
                                result_type=a_info.get("result_type") or a_info.get("type"),
                                source_kind=a_info.get("source_kind") or a_info.get("source"),
                                element_type=a_info.get("element_type"),
                                is_tainted=bool(a_info.get("is_tainted", False) or a_info.get("source")),
                                proven_capabilities=caps,
                            )
                        else:
                            raise SchemaValidationError(f"Attribute '{attr_name}' in '{type_fqn}' must be a string or mapping in {origin}")

                methods: Dict[str, MethodSpec] = {}
                raw_methods = t_info.get("methods", {})
                if raw_methods:
                    if not isinstance(raw_methods, dict):
                        raise SchemaValidationError(f"'methods' for type '{type_fqn}' must be a mapping in {origin}")
                    for meth_name, m_info in raw_methods.items():
                        if not isinstance(m_info, dict):
                            raise SchemaValidationError(f"Method '{meth_name}' in '{type_fqn}' must be a mapping in {origin}")
                        sink_cwe = m_info.get("cwe") or m_info.get("sink_cwe")
                        if sink_cwe:
                            sink_cwe = str(sink_cwe).strip()
                            if strict and not CWE_PATTERN.match(sink_cwe):
                                raise SchemaValidationError(f"Invalid CWE '{sink_cwe}' in method '{type_fqn}.{meth_name}' in {origin}")
                        d_args = tuple(int(i) for i in m_info.get("dangerous_args", ()))
                        if any(i < 0 for i in d_args):
                            raise SchemaValidationError(f"Dangerous argument indices cannot be negative in '{type_fqn}.{meth_name}' in {origin}")

                        methods[meth_name] = MethodSpec(
                            method_name=meth_name,
                            result_type=m_info.get("result_type") or m_info.get("type"),
                            source_kind=m_info.get("source_kind") or m_info.get("source"),
                            is_source=bool(m_info.get("is_source", False) or m_info.get("source")),
                            is_sink=bool(m_info.get("is_sink", False) or sink_cwe),
                            sink_cwe=sink_cwe,
                            category=str(m_info.get("category", "")),
                            severity=str(m_info.get("severity", "CRITICAL")),
                            dangerous_args=d_args,
                            dangerous_keywords=tuple(str(k) for k in m_info.get("dangerous_keywords", ())),
                            suppress_if_capabilities=tuple(str(c) for c in m_info.get("suppress_if_capabilities", ())),
                            requires_capabilities=tuple(str(c) for c in m_info.get("requires_capabilities", ())),
                            safe_keyword_values=_parse_keyword_value_map(
                                m_info.get("safe_keyword_values"), "safe_keyword_values", origin, strict),
                            unsafe_keyword_values=_parse_keyword_value_map(
                                m_info.get("unsafe_keyword_values"), "unsafe_keyword_values", origin, strict),
                        )
                caps = frozenset(t_info.get("proven_capabilities", ()) or t_info.get("capabilities", ()))
                elem_type = t_info.get("element_type")
                types_map[type_fqn] = TypeModel(
                    fqn=type_fqn,
                    attributes=attrs,
                    methods=methods,
                    element_type=elem_type,
                    proven_capabilities=caps,
                    doc=str(t_info.get("doc", ""))
                )

        # ------------------------------------------------------------- Sinks
        sinks_list: List[SinkModel] = []
        raw_sinks = data.get("sinks", [])
        if raw_sinks is not None:
            if not isinstance(raw_sinks, list):
                raise SchemaValidationError(f"'sinks' must be a list in {origin}")
            for s_info in raw_sinks:
                if not isinstance(s_info, dict):
                    raise SchemaValidationError(f"Sink entry must be a mapping in {origin}")
                cwe = str(s_info.get("cwe", "")).strip()
                if not cwe or (strict and not CWE_PATTERN.match(cwe)):
                    raise SchemaValidationError(f"Invalid or missing CWE '{cwe}' in sink definition in {origin}")
                severity = str(s_info.get("severity", "HIGH")).strip().upper()
                if strict and severity not in VALID_SEVERITIES:
                    raise SchemaValidationError(f"Invalid severity '{severity}' in sink definition in {origin}")
                fqns = tuple(str(f).strip() for f in (s_info.get("fqns") or [s_info.get("fqn")] if s_info.get("fqns") or s_info.get("fqn") else []))
                if not fqns:
                    raise SchemaValidationError(f"Sink definition must have non-empty 'fqns' or 'fqn' in {origin}")
                d_args = tuple(int(i) for i in s_info.get("dangerous_args", ()))
                if any(i < 0 for i in d_args):
                    raise SchemaValidationError(f"Dangerous argument indices cannot be negative in sink '{fqns[0]}' in {origin}")

                sinks_list.append(SinkModel(
                    cwe=cwe,
                    category=str(s_info.get("category", "")),
                    severity=severity,
                    fqns=fqns,
                    dangerous_args=d_args,
                    dangerous_keywords=tuple(str(k) for k in s_info.get("dangerous_keywords", ())),
                    receiver_dangerous=bool(s_info.get("receiver_dangerous", False)),
                    suppress_if_capabilities=tuple(str(c) for c in s_info.get("suppress_if_capabilities", ())),
                    requires_capabilities=tuple(str(c) for c in s_info.get("requires_capabilities", ())),
                    safe_keyword_values=_parse_keyword_value_map(
                        s_info.get("safe_keyword_values"), "safe_keyword_values", origin, strict),
                    unsafe_keyword_values=_parse_keyword_value_map(
                        s_info.get("unsafe_keyword_values"), "unsafe_keyword_values", origin, strict),
                    configuration_sink=bool(s_info.get("configuration_sink", False)),
                    requires_pinned_revision=bool(s_info.get("requires_pinned_revision", False)),
                    doc=str(s_info.get("doc", ""))
                ))

        # ------------------------------------------------------------- Sources
        sources_list: List[SourceModel] = []
        raw_sources = data.get("sources", [])
        if raw_sources is not None:
            if not isinstance(raw_sources, list):
                raise SchemaValidationError(f"'sources' must be a list in {origin}")
            for src_info in raw_sources:
                if not isinstance(src_info, dict):
                    raise SchemaValidationError(f"Source entry must be a mapping in {origin}")
                annotations = tuple(str(a).strip() for a in (src_info.get("entrypoint_annotations") or src_info.get("annotations") or ()))
                entrypoints = tuple(str(e).strip() for e in (src_info.get("entrypoint_names") or src_info.get("entrypoints") or ()))
                attr_sources = dict(src_info.get("attribute_sources") or src_info.get("attributes") or {})
                sources_list.append(SourceModel(
                    entrypoint_annotations=annotations,
                    entrypoint_names=entrypoints,
                    attribute_sources=attr_sources,
                    mark_kind=str(src_info.get("mark_kind", "")).strip(),
                    doc=str(src_info.get("doc", ""))
                ))

        # ------------------------------------------------------------- Sanitizers
        sanitizers_list: List[SanitizerModel] = []
        raw_sanitizers = data.get("sanitizers", [])
        if raw_sanitizers is not None:
            if not isinstance(raw_sanitizers, list):
                raise SchemaValidationError(f"'sanitizers' must be a list in {origin}")
            for san_info in raw_sanitizers:
                if not isinstance(san_info, dict):
                    raise SchemaValidationError(f"Sanitizer entry must be a mapping in {origin}")
                fqn = str(san_info.get("fqn", "")).strip()
                if not fqn:
                    raise SchemaValidationError(f"Sanitizer definition must have non-empty 'fqn' in {origin}")
                clears = tuple(str(c).strip() for c in san_info.get("clears_cwes", ()))
                target_arg = int(san_info.get("target_arg", 0))
                if target_arg < 0:
                    raise SchemaValidationError(f"Sanitizer target_arg cannot be negative in '{fqn}' in {origin}")
                sanitizers_list.append(SanitizerModel(
                    fqn=fqn,
                    clears_cwes=clears,
                    target_arg=target_arg,
                    doc=str(san_info.get("doc", ""))
                ))

        # ------------------------------------------------------------- Propagators
        prop_list: List[PropagatorModel] = []
        raw_props = data.get("propagators", [])
        if raw_props is not None:
            if not isinstance(raw_props, list):
                raise SchemaValidationError(f"'propagators' must be a list in {origin}")
            for p_info in raw_props:
                if not isinstance(p_info, dict):
                    raise SchemaValidationError(f"Propagator entry must be a mapping in {origin}")
                fqn = str(p_info.get("fqn", "")).strip()
                if not fqn:
                    raise SchemaValidationError(f"Propagator definition must have non-empty 'fqn' in {origin}")
                from_arg = int(p_info["from_arg"]) if "from_arg" in p_info and p_info["from_arg"] is not None else None
                if from_arg is not None and from_arg < 0:
                    raise SchemaValidationError(f"Propagator from_arg cannot be negative in '{fqn}' in {origin}")
                prop_list.append(PropagatorModel(
                    fqn=fqn,
                    from_arg=from_arg,
                    to_result=bool(p_info.get("to_result", True)),
                    wrapper_type=p_info.get("wrapper_type"),
                    doc=str(p_info.get("doc", ""))
                ))

        # ------------------------------------------------------------- Predicate Guards
        guards_list: List[PredicateGuardModel] = []
        raw_guards = data.get("predicate_guards", [])
        if raw_guards is not None:
            if not isinstance(raw_guards, list):
                raise SchemaValidationError(f"'predicate_guards' must be a list in {origin}")
            for g_info in raw_guards:
                if not isinstance(g_info, dict):
                    raise SchemaValidationError(f"Predicate guard entry must be a mapping in {origin}")
                fqn = str(g_info.get("fqn", "")).strip()
                constraint = str(g_info.get("constraint", "")).strip()
                if not fqn or not constraint:
                    raise SchemaValidationError(f"Predicate guard must specify both 'fqn' and 'constraint' in {origin}")
                guards_list.append(PredicateGuardModel(
                    fqn=fqn,
                    constraint=constraint,
                    target_arg_pos=int(g_info.get("target_arg_pos", 0)),
                    target_kwarg=str(g_info.get("target_kwarg", "url")).strip(),
                    allowlist_arg_pos=int(g_info["allowlist_arg_pos"]) if g_info.get("allowlist_arg_pos") is not None else None,
                    allowlist_kwarg=str(g_info.get("allowlist_kwarg", "allowed_hosts")).strip() if g_info.get("allowlist_kwarg") else None,
                    allows_ssrf_when_concrete=bool(g_info.get("allows_ssrf_when_concrete", True)),
                    doc=str(g_info.get("doc", ""))
                ))

        pack = ModelPack(
            name=name,
            version=version,
            framework=framework,
            description=description,
            types=types_map,
            sinks=tuple(sinks_list),
            sources=tuple(sources_list),
            sanitizers=tuple(sanitizers_list),
            propagators=tuple(prop_list),
            predicate_guards=tuple(guards_list),
        )
        self.register_pack(pack)
        return pack

    def register_pack(self, pack: ModelPack) -> None:
        """Register and index a parsed ModelPack, replacing any prior registration for this pack name."""
        # If pack name already registered, remove all old indexed mappings for this pack
        if pack.name in self.packs:
            old_pack = self.packs[pack.name]
            # 1. Clean old sinks
            # SinkModel contains mapping metadata, so it is intentionally not
            # hashable. Remove by equality rather than forcing it into a set.
            self.sinks = [s for s in self.sinks if s not in old_pack.sinks]
            for s in old_pack.sinks:
                for fqn in s.fqns:
                    if fqn in self.sinks_by_fqn:
                        self.sinks_by_fqn[fqn] = [x for x in self.sinks_by_fqn[fqn] if x != s]
                        if not self.sinks_by_fqn[fqn]:
                            self.sinks_by_fqn.pop(fqn, None)
                    tail = fqn.split(".")[-1]
                    if tail in self.sinks_by_tail:
                        self.sinks_by_tail[tail] = [x for x in self.sinks_by_tail[tail] if x != s]
                        if not self.sinks_by_tail[tail]:
                            self.sinks_by_tail.pop(tail, None)

            # 2. Clean old types
            for type_fqn, type_model in old_pack.types.items():
                self.types.pop(type_fqn, None)
                self.call_result_types.pop(type_fqn, None)
                for meth_name in type_model.methods:
                    self.method_result_types.pop((type_fqn, meth_name), None)

            # 3. Clean old sources
            for src in old_pack.sources:
                for annot in src.entrypoint_annotations:
                    self.sources_by_annotation.pop(annot, None)
                for ep in src.entrypoint_names:
                    if ep in self.sources_by_entrypoint:
                        self.sources_by_entrypoint[ep] = [s for s in self.sources_by_entrypoint[ep] if s != src]
                        if not self.sources_by_entrypoint[ep]:
                            self.sources_by_entrypoint.pop(ep, None)

            # 4. Clean old sanitizers
            for san in old_pack.sanitizers:
                self.sanitizers.pop(san.fqn, None)
                self.sanitizers.pop(san.fqn.split(".")[-1], None)

            # 5. Clean old predicate guards
            for guard in old_pack.predicate_guards:
                self.predicate_guards.pop(guard.fqn, None)
                self.predicate_guards.pop(guard.fqn.split(".")[-1], None)

            # 6. Clean old propagators
            for prop in old_pack.propagators:
                self.propagators.pop(prop.fqn, None)
                self.propagators.pop(prop.fqn.split(".")[-1], None)
                if prop.wrapper_type:
                    self.call_result_types.pop(prop.fqn, None)

        self.packs[pack.name] = pack

        # Index types
        for type_fqn, type_model in pack.types.items():
            self.types[type_fqn] = type_model
            # Auto-register constructor return type
            self.call_result_types[type_fqn] = type_fqn
            # Index method result types
            for meth_name, meth_spec in type_model.methods.items():
                if meth_spec.result_type:
                    self.method_result_types[(type_fqn, meth_name)] = meth_spec.result_type

        # Index sources
        for src in pack.sources:
            for annot in src.entrypoint_annotations:
                self.sources_by_annotation[annot] = src
            for ep in src.entrypoint_names:
                self.sources_by_entrypoint.setdefault(ep, []).append(src)

        # Index sinks
        for sink in pack.sinks:
            self.sinks.append(sink)
            for fqn in sink.fqns:
                self.sinks_by_fqn.setdefault(fqn, []).append(sink)
                tail = fqn.split(".")[-1]
                self.sinks_by_tail.setdefault(tail, []).append(sink)

        # Index sanitizers
        for san in pack.sanitizers:
            self.sanitizers[san.fqn] = san
            tail = san.fqn.split(".")[-1]
            self.sanitizers[tail] = san

        # Index predicate guards
        for guard in pack.predicate_guards:
            self.predicate_guards[guard.fqn] = guard
            tail = guard.fqn.split(".")[-1]
            self.predicate_guards[tail] = guard

        # Index propagators
        ambiguous_prop_tails = {"open", "get", "post", "put", "delete", "run", "read", "load", "loads"}
        for prop in pack.propagators:
            self.propagators[prop.fqn] = prop
            tail = prop.fqn.split(".")[-1]
            if tail not in ambiguous_prop_tails:
                self.propagators[tail] = prop
            if prop.wrapper_type:
                self.call_result_types[prop.fqn] = prop.wrapper_type

    def load_file(self, path: str, strict: bool = True) -> Optional[ModelPack]:
        """Load a YAML/JSON model pack file."""
        try:
            with open(path, "r", encoding="utf-8") as f:
                if path.endswith(".json"):
                    data = json.load(f)
                else:
                    data = yaml.safe_load(f)
            if data:
                return self.load_pack_dict(data, origin=path, strict=strict)
        except SchemaValidationError:
            raise
        except Exception as ex:
            raise SchemaValidationError(f"Failed to parse model file {path}: {ex}") from ex
        return None

    def load_directory(self, dir_path: str, strict: bool = True) -> List[ModelPack]:
        """Load all .yaml, .yml, and .json files from a directory."""
        if not os.path.isdir(dir_path):
            return []
        loaded: List[ModelPack] = []
        patterns = [os.path.join(dir_path, "*.yaml"), os.path.join(dir_path, "*.yml"), os.path.join(dir_path, "*.json")]
        files: List[str] = []
        for pat in patterns:
            files.extend(glob.glob(pat))
        for file_path in sorted(set(files)):
            try:
                pack = self.load_file(file_path, strict=strict)
            except SchemaValidationError as exc:
                # One third-party pack must not prevent the built-in registry
                # and all other valid packs from loading.
                self.load_errors.append(str(exc))
                continue
            if pack is not None:
                loaded.append(pack)
        return loaded

    # ------------------------------------------------------------- queries
    def get_type(self, fqn: str) -> Optional[TypeModel]:
        return self.types.get(fqn)

    @staticmethod
    def _sink_to_effect(s: SinkModel) -> SinkEffect:
        return SinkEffect(
            category=s.category,
            cwe=s.cwe,
            severity=s.severity,
            dangerous_args=s.dangerous_args,
            dangerous_keywords=s.dangerous_keywords,
            receiver_dangerous=s.receiver_dangerous,
            suppress_if_capabilities=s.suppress_if_capabilities,
            requires_capabilities=s.requires_capabilities,
            safe_keyword_values=s.safe_keyword_values,
            unsafe_keyword_values=s.unsafe_keyword_values,
            configuration_sink=s.configuration_sink,
            requires_pinned_revision=getattr(s, "requires_pinned_revision", False),
        )

    def match_sinks(self, fqn: str, receiver_types: Iterable[str] = (),
                    method: str = "") -> List[SinkEffect]:
        """Find matching sink effects for a call from loaded declarative models."""
        effects: List[SinkEffect] = []
        tail = fqn.split(".")[-1] if fqn else ""

        # Direct FQN match
        sinks_to_check = list(self.sinks_by_fqn.get(fqn, []))
        if not sinks_to_check and tail:
            sinks_to_check = [s for s in self.sinks_by_tail.get(tail, []) if any(f == tail or f == fqn for f in s.fqns)]
        if method:
            seen_sinks = set(id(s) for s in sinks_to_check)
            for r_type in receiver_types:
                for s in self.sinks_by_fqn.get(f"{r_type}.{method}", []):
                    if id(s) not in seen_sinks:
                        seen_sinks.add(id(s))
                        sinks_to_check.append(s)

        for s in sinks_to_check:
            effects.append(self._sink_to_effect(s))

        # Receiver type method match
        for r_type in receiver_types:
            t_model = self.types.get(r_type)
            if t_model and method in t_model.methods:
                m_spec = t_model.methods[method]
                if m_spec.is_sink and m_spec.sink_cwe:
                    effects.append(SinkEffect(
                        category=m_spec.category or m_spec.sink_cwe.lower(),
                        cwe=m_spec.sink_cwe,
                        severity=m_spec.severity or "CRITICAL",
                        dangerous_args=m_spec.dangerous_args,
                        dangerous_keywords=m_spec.dangerous_keywords,
                        suppress_if_capabilities=m_spec.suppress_if_capabilities,
                        requires_capabilities=m_spec.requires_capabilities,
                        safe_keyword_values=m_spec.safe_keyword_values,
                        unsafe_keyword_values=m_spec.unsafe_keyword_values,
                        configuration_sink=False,
                    ))
        return effects


def create_default_registry(models_dir: Optional[str] = None) -> ModelRegistry:
    """Instantiate an isolated ModelRegistry preloaded with built-in models and optional custom models."""
    reg = ModelRegistry()
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    builtin_models_dir = os.path.join(base_dir, "resources", "rules", "models")
    if os.path.isdir(builtin_models_dir):
        reg.load_directory(builtin_models_dir)
    if models_dir and os.path.isdir(models_dir):
        reg.load_directory(models_dir)
    return reg


_GLOBAL_DEFAULT_REGISTRY: Optional[ModelRegistry] = None


def get_default_registry() -> ModelRegistry:
    """Retrieve the cached default ModelRegistry (read-only reference)."""
    global _GLOBAL_DEFAULT_REGISTRY
    if _GLOBAL_DEFAULT_REGISTRY is None:
        _GLOBAL_DEFAULT_REGISTRY = create_default_registry()
    return _GLOBAL_DEFAULT_REGISTRY
