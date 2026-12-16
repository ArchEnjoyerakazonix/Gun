"""Lightweight, dependency-free type inference for Python call resolution.

This is intentionally not a full Python type checker.  It extracts the pieces
that improve security analysis precision: annotations, constructor/factory
returns, receiver types, unions, and framework route parameter semantics.
"""

from __future__ import annotations

import ast
import re
from typing import Dict, FrozenSet, Iterable, Optional, Set

from .frameworks import (DEFAULT_FRAMEWORKS, REQUEST_TYPES, SAFE_VALIDATED_TYPES,
                         FrameworkSummaryRegistry)
from .symbols import FunctionInfo, RepositoryIndex, dotted_name

_TYPE_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")

#: Conventionally-named FastAPI/Starlette handler params that carry a framework
#: object rather than user data -- but only when their type says so (or absent).
_INFRA_PARAM_NAMES: FrozenSet[str] = frozenset({
    "request", "response", "background_tasks", "websocket", "context",
})
#: Trailing type names that mark such a param as genuine infrastructure.
_INFRA_PARAM_TYPE_TAILS: FrozenSet[str] = frozenset({
    "Request", "Response", "BackgroundTasks", "BackgroundTask", "WebSocket", "Context",
})
_IGNORED_TYPING = frozenset({
    "Optional", "Union", "Annotated", "Literal", "List", "Dict", "Set", "Tuple",
    "Sequence", "Mapping", "Iterable", "typing.Optional", "typing.Union",
    "typing.Annotated", "typing.Literal", "None", "NoneType",
})
_BUILTIN_TYPES = frozenset({"str", "int", "float", "bool", "bytes", "list", "dict", "set", "tuple"})


class LightweightTypeInferencer:
    def __init__(self, index: RepositoryIndex,
                 frameworks: FrameworkSummaryRegistry = DEFAULT_FRAMEWORKS) -> None:
        self.index = index
        self.frameworks = frameworks

    def annotation_types(self, annotation: str, module: str) -> FrozenSet[str]:
        """Resolve useful members from ``T | None`` / ``Optional[T]`` annotations."""
        out: Set[str] = set()
        for token in _TYPE_TOKEN.findall(annotation or ""):
            if token in _IGNORED_TYPING or token.split(".")[-1] in _IGNORED_TYPING:
                continue
            if token in _BUILTIN_TYPES:
                out.add(f"builtins.{token}")
                continue
            canonical = self.index.canonicalize(token, module)
            out.add(self.frameworks.normalize_type(canonical))
        return frozenset(out)

    def aiohttp_annotation_counts(self) -> Dict[str, int]:
        """Measure request annotation coverage for module-level route tables."""
        counts = {"annotated": 0, "unannotated": 0}
        for module in self.index.modules.values():
            if not any(value.split(".")[0] == "aiohttp" for value in module.imports.values()):
                continue
            tables = set()
            for node in module.tree.body:
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    names = {target.id for target in targets if isinstance(target, ast.Name)}
                    tables.difference_update(names)
                    if isinstance(node.value, ast.Call):
                        constructor = dotted_name(node.value.func)
                        if self.index.canonicalize(constructor, module.name) == "aiohttp.web.RouteTableDef":
                            tables.update(names)
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                args = node.args.posonlyargs + node.args.args
                if not args:
                    continue
                for decorator in node.decorator_list:
                    if not isinstance(decorator, ast.Call):
                        continue
                    method = decorator.func
                    if (isinstance(method, ast.Attribute) and isinstance(method.value, ast.Name)
                            and method.value.id in tables and method.attr in {
                                "get", "post", "put", "patch", "delete", "head", "options", "route"}):
                        key = "annotated" if args[0].annotation is not None else "unannotated"
                        counts[key] += 1
                        break
        return counts

    def parameter_types(self, info: FunctionInfo, name: str) -> FrozenSet[str]:
        annotated = self.annotation_types(info.param_annotations.get(name, ""), info.module)
        if annotated:
            return annotated
        # A framework-specific route decorator disambiguates the request object
        # even when several frameworks are imported in the same module: a
        # ``@view_config`` view is pyramid, so ``request.params`` etc. are
        # recognised as sources regardless of a flask/django import. This must
        # run before the registry/import heuristics below, which would otherwise
        # bind a bare ``request`` to whichever framework was imported first.
        if name in ("request", "req") and "view_config" in {
                d.split(".")[-1] for d in info.decorators}:
            return frozenset({"pyramid.request.Request"})
        mod = self.index.modules.get(info.module)
        imports = tuple(mod.imports.values()) if mod else ()
        if hasattr(self.frameworks, "registry") and self.frameworks.registry:
            if name in self.frameworks.registry.sources_by_entrypoint:
                models = self.frameworks.registry.sources_by_entrypoint[name]
                # A framework import (or the django ``views`` convention)
                # disambiguates the request object to one framework.
                for src_model in models:
                    for annot in src_model.entrypoint_annotations:
                        fw_name = annot.split(".")[0].lower()
                        if any(fw_name in imp for imp in imports) or (fw_name == "django" and ("views" in info.module or "views" in info.file)):
                            return frozenset(src_model.entrypoint_annotations)
                # For a bare ``request``/``req`` with no disambiguating import,
                # fall through to the cross-framework union below (which now
                # includes pyramid) so framework-specific attributes such as
                # ``request.params`` are still recognised as sources. Other
                # registered entrypoints keep the single-model behaviour.
                if not (len(models) >= 1 and name in ("request", "req")):
                    return frozenset(models[0].entrypoint_annotations)
        if name in ("request", "req"):
            if any("django" in imp for imp in imports) or "views" in info.module or "views" in info.file:
                return frozenset({"django.http.HttpRequest"})
            if any("flask" in imp for imp in imports):
                return frozenset({"flask.wrappers.Request"})
            if any("fastapi" in imp or "starlette" in imp for imp in imports):
                return frozenset({"starlette.requests.Request"})
            if any("pyramid" in imp for imp in imports):
                return frozenset({"pyramid.request.Request"})
            return frozenset({"django.http.HttpRequest", "flask.wrappers.Request",
                              "starlette.requests.Request", "pyramid.request.Request"})
        return frozenset()

    def return_types(self, info: FunctionInfo) -> FrozenSet[str]:
        return self.annotation_types(info.return_annotation or "", info.module)

    def endpoint_sources(self, info: FunctionInfo) -> Dict[str, str]:
        """Return framework-provided parameters that should start tainted.

        Request/response infrastructure objects and dependency-injected values
        are excluded. Validated scalar types such as ``int`` and ``UUID`` are
        also excluded because they cannot carry injection metacharacters.
        """
        mod = self.index.modules.get(info.module)
        if mod is None:
            return {}
        imports = tuple(mod.imports.values())
        is_route = self.frameworks.is_framework_route(info.decorators, imports)

        # Django/DRF class-based handler methods are routes even without a
        # decorator at the method definition site.
        if not is_route and info.is_method and info.class_fqn and info.name.lower() in {
            "get", "post", "put", "patch", "delete", "list", "create", "retrieve",
            "update", "partial_update", "destroy",
        }:
            cls = self.index.lookup_class(info.class_fqn)
            if cls:
                bases = {self.index.canonicalize(base, info.module) for base in cls.bases}
                is_route = any(base.endswith(("View", "APIView", "ViewSet", "GenericViewSet"))
                               for base in bases)
        if not is_route and not info.is_method and info.name in {"handler", "lambda_handler"}:
            if len(info.all_param_names) == 2 and tuple(info.all_param_names) == ("event", "context"):
                is_route = True
        if not is_route:
            return {}

        out: Dict[str, str] = {}
        for name in info.all_param_names:
            if name == info.self_name:
                continue
            if name in info.dependency_params:
                continue
            types = self.parameter_types(info, name)
            # A conventionally-named infra param (request/response/...) is skipped
            # ONLY when it truly is the framework object: no annotation (the bare
            # convention) or an infrastructure type. A param named ``request``
            # typed as a Pydantic/custom model is a real request BODY -- e.g.
            # ``async def create_chat_completion(request: ChatCompletionRequest)``
            # -- and must flow as a source, not be dropped by its name.
            if name in _INFRA_PARAM_NAMES and (
                    not types
                    or any(t.rsplit(".", 1)[-1] in _INFRA_PARAM_TYPE_TAILS
                           for t in types)):
                continue
            if any(any(self.frameworks._type_matches(t, req) for req in REQUEST_TYPES)
                   for t in types):
                continue
            if types and all(t in SAFE_VALIDATED_TYPES for t in types):
                continue
            role = info.param_roles.get(name)
            if role:
                out[name] = f"fastapi.{role.lower()}:{name}"
            else:
                is_pydantic = False
                for t in types:
                    cls = self.index.lookup_class(t)
                    if cls and cls.is_pydantic:
                        is_pydantic = True
                        break
                if is_pydantic:
                    out[name] = f"fastapi.body:{name}"
                else:
                    out[name] = f"framework.endpoint_param:{name}"
        return out

    def receiver_method_targets(self, receiver_types: Iterable[str], method: str) -> FrozenSet[str]:
        targets: Set[str] = set()
        for receiver_type in self.frameworks.normalize_types(receiver_types):
            if self.index.lookup_class(receiver_type) is not None:
                targets.update(self.index.resolve_methods({receiver_type}, method))
        return frozenset(targets)

    def call_result_types(self, canon_names: Iterable[str], receiver_types: Iterable[str],
                          method: Optional[str], callable_types: Iterable[str] = ()) -> FrozenSet[str]:
        out = set(self.frameworks.call_result_types(canon_names, receiver_types,
                                                    method, callable_types))
        for name in canon_names:
            cls = self.index.lookup_class(name)
            if cls is not None:
                out.add(cls.fqn)
            fn = self.index.lookup_function(name)
            if fn is not None:
                out.update(self.return_types(fn))
        return frozenset(out)


def annotation_text(node: Optional[ast.AST]) -> str:
    if node is None:
        return ""
    try:
        return ast.unparse(node)
    except Exception:
        return dotted_name(node)


def dependency_parameter_names(node: ast.AST) -> FrozenSet[str]:
    """Find parameters whose defaults are FastAPI ``Depends``/``Security``."""
    args = getattr(node, "args", None)
    if args is None:
        return frozenset()
    positional = list(getattr(args, "posonlyargs", ())) + list(args.args)
    defaults = list(args.defaults)
    aligned = [None] * (len(positional) - len(defaults)) + defaults
    out: Set[str] = set()
    for arg, default in zip(positional, aligned):
        if isinstance(default, ast.Call) and dotted_name(default.func).split(".")[-1] in {"Depends", "Security"}:
            out.add(arg.arg)
    for arg, default in zip(args.kwonlyargs, args.kw_defaults):
        if isinstance(default, ast.Call) and dotted_name(default.func).split(".")[-1] in {"Depends", "Security"}:
            out.add(arg.arg)
    return frozenset(out)
