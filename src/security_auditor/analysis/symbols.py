"""Repository index, cross-file symbol resolution and call graph (T6.0).

T5.0 was strictly single-file: analyze_python_repository looped over files and
called analyze_source_code on each one independently, and func_definitions was
rebuilt (and thrown away) per file. A source in views.py reaching a sink in
helpers.py was therefore structurally invisible.

This module builds a whole-program index:

    RepositoryIndex
      modules   : module name -> ModuleInfo (AST, import map)
      functions : canonical FQN -> FunctionInfo
      classes   : canonical FQN -> ClassInfo (with CHA base chain)

Symbol resolution rules implemented here:

    import os                          -> os        => os
    import os as operating             -> operating => os
    import a.b.c                       -> a         => a  (plus a.b.c => a.b.c)
    from os import system as sys_exec  -> sys_exec  => os.system
    from .helpers import run_it        -> run_it    => pkg.helpers.run_it
    from ..pkg2 import mod             -> relative level walking
    module-local def f                 -> f         => pkg.mod.f
    builtins                           -> open      => builtins.open
"""

from __future__ import annotations

import ast
import builtins
import os
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

BUILTIN_NAMES: Set[str] = set(dir(builtins))

MODULE_FUNC_SUFFIX = "<module>"


@dataclass
class FunctionInfo:
    """An analyzable code unit: function, method, or module top level."""

    fqn: str
    module: str
    name: str
    node: ast.AST
    file: str
    lineno: int = 0
    class_fqn: Optional[str] = None
    is_method: bool = False
    is_static: bool = False
    is_classmethod: bool = False
    is_module: bool = False
    posonly: Tuple[str, ...] = ()
    params: Tuple[str, ...] = ()
    kwonly: Tuple[str, ...] = ()
    vararg: Optional[str] = None
    kwarg: Optional[str] = None
    decorators: Tuple[str, ...] = ()
    param_annotations: Dict[str, str] = field(default_factory=dict)
    return_annotation: str = ""
    dependency_params: FrozenSet[str] = frozenset()
    param_roles: Dict[str, str] = field(default_factory=dict)
    dependency_calls: Dict[str, str] = field(default_factory=dict)

    @property
    def positional(self) -> Tuple[str, ...]:
        """Positional parameter names with the receiver stripped for methods.

        The receiver is identified *structurally* -- the first positional
        parameter of a non-static method -- not by the name ``self``/``cls``.
        PEP 8 is a convention, not a rule: ``def get(s, k)`` binds the instance
        to ``s``, and treating ``s`` as a regular parameter shifted every
        subsequent index by one, so ``self.field`` reads and receiver mutations
        were silently attributed to the wrong argument.
        """
        names = self.posonly + self.params
        if self.is_method and not self.is_static and names:
            return names[1:]
        return names

    @property
    def all_param_names(self) -> Tuple[str, ...]:
        out = list(self.posonly + self.params + self.kwonly)
        if self.vararg:
            out.append(self.vararg)
        if self.kwarg:
            out.append(self.kwarg)
        return tuple(out)

    @property
    def caller_param_names(self) -> Tuple[str, ...]:
        """Parameter names in the *caller's* positional-argument convention.

        ``all_param_names`` includes the receiver for a bound method, but a caller
        writing ``obj.method(x)`` supplies ``x`` as argument 0. Mixing the two
        conventions is an off-by-one that silently drops taint: a summary said
        "the return value comes from parameter 1" while the caller only had
        ``positional[0]``, so the index was out of range and the fact vanished --
        no tainted method return value propagated at all.

        Every index compared against a caller-side positional list must use this
        ordering.
        """
        out = list(self.positional) + list(self.kwonly)
        if self.vararg:
            out.append(self.vararg)
        if self.kwarg:
            out.append(self.kwarg)
        return tuple(out)

    def caller_index(self, param_name: str) -> Optional[int]:
        """Index of *param_name* in the caller's positional convention."""
        names = self.caller_param_names
        return names.index(param_name) if param_name in names else None

    @property
    def self_name(self) -> Optional[str]:
        """Name bound to the receiver, whatever the author called it."""
        names = self.posonly + self.params
        if self.is_method and not self.is_static and names:
            return names[0]
        return None


def _annotated_fields(node: ast.ClassDef) -> Tuple[Tuple[str, ...], Dict[str, str]]:
    """Class-level ``name: T`` declarations in source order.

    ClassVar and private dunder declarations are excluded because neither
    becomes a generated ``__init__`` parameter.
    """
    out_names = []
    out_ann = {}
    for stmt in node.body:
        if not isinstance(stmt, ast.AnnAssign):
            continue
        if not isinstance(stmt.target, ast.Name):
            continue
        name = stmt.target.id
        if name.startswith("__"):
            continue
        text = _annotation_text(stmt.annotation) or ""
        if "ClassVar" in text:
            continue
        out_names.append(name)
        out_ann[name] = text
    return tuple(out_names), out_ann


def _match_args(node: ast.ClassDef) -> Tuple[str, ...]:
    """Literal string entries of an explicit ``__match_args__`` assignment."""
    for stmt in node.body:
        if not isinstance(stmt, ast.Assign):
            continue
        if not any(isinstance(t, ast.Name) and t.id == "__match_args__"
                   for t in stmt.targets):
            continue
        if isinstance(stmt.value, (ast.Tuple, ast.List)):
            return tuple(
                elt.value for elt in stmt.value.elts
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
            )
    return ()


@dataclass
class ClassInfo:
    fqn: str
    module: str
    name: str
    node: ast.ClassDef
    file: str
    bases: Tuple[str, ...] = ()
    methods: Dict[str, str] = field(default_factory=dict)
    class_attrs: Tuple[str, ...] = ()
    #: ``x: int`` class-level declarations, in source order. These are the
    #: implicit ``__init__`` parameters for dataclasses, pydantic models,
    #: attrs classes and NamedTuples.
    annotated_fields: Tuple[str, ...] = ()
    field_annotations: Dict[str, str] = field(default_factory=dict)
    #: Literal contents of an explicit ``__match_args__`` assignment, which
    #: defines the positional sub-pattern order for ``case Cls(a, b)``.
    match_args: Tuple[str, ...] = ()

    @property
    def constructor_fields(self) -> Tuple[str, ...]:
        """Positional field order used by an implicitly generated __init__."""
        return self.match_args or self.annotated_fields

    @property
    def is_pydantic(self) -> bool:
        """True if this class inherits from Pydantic BaseModel."""
        return any(b.split(".")[-1] in ("BaseModel", "GenericModel") for b in self.bases)


@dataclass
class ModuleInfo:
    name: str
    file: str
    tree: ast.Module
    source: str = ""
    imports: Dict[str, str] = field(default_factory=dict)
    star_imports: Tuple[str, ...] = ()
    functions: Dict[str, str] = field(default_factory=dict)
    classes: Dict[str, str] = field(default_factory=dict)


class RepositoryIndex:
    """Parses a set of Python sources and resolves symbols across them."""

    def __init__(self) -> None:
        self.modules: Dict[str, ModuleInfo] = {}
        self.functions: Dict[str, FunctionInfo] = {}
        self.classes: Dict[str, ClassInfo] = {}
        self.file_to_module: Dict[str, str] = {}
        self.parse_errors: Dict[str, str] = {}

    # ------------------------------------------------------------- ingestion
    @staticmethod
    def module_name_for(path: str, root: Optional[str]) -> str:
        norm = os.path.normpath(path)
        if root:
            try:
                rel = os.path.relpath(norm, os.path.normpath(root))
            except ValueError:
                rel = os.path.basename(norm)
        else:
            rel = norm if not os.path.isabs(norm) else os.path.basename(norm)
        rel = rel[:-3] if rel.endswith(".py") else rel
        parts = [p for p in rel.replace(os.sep, "/").split("/") if p not in ("", ".")]
        while parts and parts[0] == "..":
            parts.pop(0)
        if parts and parts[-1] == "__init__":
            parts.pop()
        return ".".join(parts) or "__main__"

    def add_source(self, path: str, code: str, root: Optional[str] = None,
                   module_name: Optional[str] = None) -> Optional[ModuleInfo]:
        try:
            tree = ast.parse(code)
        except (SyntaxError, RecursionError) as exc:
            self.parse_errors[path] = f"{type(exc).__name__}: {exc}"
            return None
        mod_name = module_name or self.module_name_for(path, root)
        info = ModuleInfo(name=mod_name, file=path, tree=tree, source=code)
        self.modules[mod_name] = info
        self.file_to_module[os.path.normpath(path)] = mod_name
        self._collect_imports(info)
        self._collect_definitions(info)
        return info

    def add_repository(self, repo_path: str,
                       skip_dirs: Sequence[str] = (".git", "__pycache__", ".venv",
                                                   "venv", "node_modules", ".tox"),
                       max_files: int = 20000,
                       max_file_bytes: Optional[int] = None) -> None:
        count = 0
        for dirpath, dirnames, filenames in os.walk(repo_path):
            dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
            for fname in sorted(filenames):
                if not fname.endswith(".py"):
                    continue
                full = os.path.join(dirpath, fname)
                if count >= max_files:
                    self.parse_errors[full] = "skipped: max_files reached"
                    continue
                try:
                    if max_file_bytes is not None and os.path.getsize(full) > max_file_bytes:
                        self.parse_errors[full] = "skipped: file exceeds max_file_bytes"
                        continue
                    with open(full, "r", encoding="utf-8", errors="replace") as fh:
                        code = fh.read()
                except OSError as exc:
                    self.parse_errors[full] = str(exc)
                    continue
                try:
                    from .v2 import HardenedASTTestClassifier
                    if HardenedASTTestClassifier().is_test(ast.parse(code, filename=full)):
                        continue
                except (SyntaxError, RecursionError):
                    pass
                self.add_source(full, code, root=repo_path)
                count += 1

    # ------------------------------------------------------------ collection
    def _collect_imports(self, mod: ModuleInfo) -> None:
        pkg_parts = mod.name.split(".")[:-1]
        for node in ast.walk(mod.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.asname:
                        mod.imports[alias.asname] = alias.name
                    else:
                        head = alias.name.split(".")[0]
                        mod.imports.setdefault(head, head)
                        mod.imports[alias.name] = alias.name
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    if node.level > 1:
                        anchor = pkg_parts[: max(0, len(pkg_parts) - (node.level - 1))]
                    else:
                        anchor = pkg_parts
                    pieces = [p for p in list(anchor) + ([base] if base else []) if p]
                    base = ".".join(pieces)
                for alias in node.names:
                    if alias.name == "*":
                        mod.star_imports = mod.star_imports + (base,)
                        continue
                    local = alias.asname or alias.name
                    mod.imports[local] = f"{base}.{alias.name}" if base else alias.name

    def _collect_definitions(self, mod: ModuleInfo) -> None:
        module_fqn = f"{mod.name}.{MODULE_FUNC_SUFFIX}"
        self.functions[module_fqn] = FunctionInfo(
            fqn=module_fqn, module=mod.name, name=MODULE_FUNC_SUFFIX,
            node=mod.tree, file=mod.file, is_module=True,
        )

        def walk_body(body: List[ast.stmt], prefix: str, class_fqn: Optional[str]) -> None:
            for stmt in body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fqn = f"{prefix}.{stmt.name}"
                    info = self._make_function_info(fqn, mod, stmt, class_fqn)
                    self.functions[fqn] = info
                    if class_fqn is None and prefix == mod.name:
                        mod.functions[stmt.name] = fqn
                    if class_fqn and class_fqn in self.classes:
                        self.classes[class_fqn].methods[stmt.name] = fqn
                    walk_body(stmt.body, fqn, None)
                elif isinstance(stmt, ast.ClassDef):
                    cls_fqn = f"{prefix}.{stmt.name}"
                    ann_fields, field_ann = _annotated_fields(stmt)
                    self.classes[cls_fqn] = ClassInfo(
                        fqn=cls_fqn, module=mod.name, name=stmt.name, node=stmt,
                        file=mod.file,
                        bases=tuple(d for d in (dotted_name(b) for b in stmt.bases) if d),
                        class_attrs=tuple(
                            t.id for s in stmt.body if isinstance(s, ast.Assign)
                            for t in s.targets if isinstance(t, ast.Name)
                        ),
                        annotated_fields=ann_fields,
                        field_annotations=field_ann,
                        match_args=_match_args(stmt),
                    )
                    if prefix == mod.name:
                        mod.classes[stmt.name] = cls_fqn
                    walk_body(stmt.body, cls_fqn, cls_fqn)
                elif isinstance(stmt, (ast.If, ast.Try, ast.With, ast.AsyncWith,
                                       ast.For, ast.AsyncFor, ast.While)):
                    for sub in sub_bodies(stmt):
                        walk_body(sub, prefix, class_fqn)

        walk_body(mod.tree.body, mod.name, None)

    def _make_function_info(self, fqn: str, mod: ModuleInfo, node: ast.AST,
                            class_fqn: Optional[str]) -> FunctionInfo:
        args = node.args
        raw_decorators = []
        for d in getattr(node, "decorator_list", []):
            name = dotted_name(d.func) if isinstance(d, ast.Call) else dotted_name(d)
            if name:
                raw_decorators.append(name)
        annotations: Dict[str, str] = {}
        param_roles: Dict[str, str] = {}
        dependency_calls: Dict[str, str] = {}
        dependency_params: Set[str] = set()

        positional_args = list(getattr(args, "posonlyargs", ())) + list(args.args)
        aligned_defaults = [None] * (len(positional_args) - len(args.defaults)) + list(args.defaults)
        for arg, default in zip(positional_args, aligned_defaults):
            t_text, role, dep = _extract_param_metadata(arg, default)
            if t_text:
                annotations[arg.arg] = t_text
            if role:
                param_roles[arg.arg] = role
            if dep:
                dependency_calls[arg.arg] = dep
            if role == "Depends":
                dependency_params.add(arg.arg)

        for arg, default in zip(args.kwonlyargs, args.kw_defaults):
            t_text, role, dep = _extract_param_metadata(arg, default)
            if t_text:
                annotations[arg.arg] = t_text
            if role:
                param_roles[arg.arg] = role
            if dep:
                dependency_calls[arg.arg] = dep
            if role == "Depends":
                dependency_params.add(arg.arg)

        if args.vararg and args.vararg.annotation is not None:
            annotations[args.vararg.arg] = _annotation_text(args.vararg.annotation)
        if args.kwarg and args.kwarg.annotation is not None:
            annotations[args.kwarg.arg] = _annotation_text(args.kwarg.annotation)
        return FunctionInfo(
            fqn=fqn, module=mod.name, name=getattr(node, "name", "?"), node=node,
            file=mod.file, lineno=getattr(node, "lineno", 0),
            class_fqn=class_fqn, is_method=class_fqn is not None,
            is_static="staticmethod" in raw_decorators,
            is_classmethod="classmethod" in raw_decorators,
            posonly=tuple(a.arg for a in getattr(args, "posonlyargs", [])),
            params=tuple(a.arg for a in args.args),
            kwonly=tuple(a.arg for a in args.kwonlyargs),
            vararg=args.vararg.arg if args.vararg else None,
            kwarg=args.kwarg.arg if args.kwarg else None,
            decorators=tuple(raw_decorators),
            param_annotations=annotations,
            return_annotation=_annotation_text(getattr(node, "returns", None)),
            dependency_params=frozenset(dependency_params),
            param_roles=param_roles,
            dependency_calls=dependency_calls,
        )

    # ------------------------------------------------------------ resolution
    def canonicalize(self, dotted: str, module: str) -> str:
        """Resolve a written dotted name to its canonical program-wide name."""
        if not dotted:
            return ""
        mod = self.modules.get(module)
        parts = dotted.split(".")
        head = parts[0]

        if mod is not None:
            if len(parts) == 1 and head in mod.functions:
                return mod.functions[head]
            if len(parts) == 1 and head in mod.classes:
                return mod.classes[head]
            if dotted in mod.imports:
                return mod.imports[dotted]
            if head in mod.imports:
                target = mod.imports[head]
                rest = parts[1:]
                return ".".join([target] + rest) if rest else target
            local_fqn = f"{module}.{dotted}"
            if local_fqn in self.functions or local_fqn in self.classes:
                return local_fqn
            if head in mod.functions:
                return ".".join([mod.functions[head]] + parts[1:])
            if head in mod.classes:
                return ".".join([mod.classes[head]] + parts[1:])
            for star_mod in mod.star_imports:
                cand = f"{star_mod}.{dotted}"
                if cand in self.functions or cand in self.classes:
                    return cand

        if len(parts) == 1 and head in BUILTIN_NAMES:
            return f"builtins.{head}"
        return dotted

    def lookup_function(self, fqn: str) -> Optional[FunctionInfo]:
        hit = self.functions.get(fqn)
        if hit is not None:
            return hit
        return self._lookup_by_package_suffix(self.functions, fqn)

    def lookup_class(self, fqn: str) -> Optional[ClassInfo]:
        hit = self.classes.get(fqn)
        if hit is not None:
            return hit
        return self._lookup_by_package_suffix(self.classes, fqn)

    @staticmethod
    def _lookup_by_package_suffix(table, fqn: str):
        """Resolve pkg.sub.mod.symbol when the scan root sits inside pkg.

        Repositories are routinely analyzed from a sub-directory (src layouts,
        monorepo packages, vendored trees), so a written import can carry more
        leading package components than the indexed module name. Leading
        components are stripped one at a time while always keeping at least
        module.symbol, so a match stays anchored to a module and cannot
        degenerate into a bare-name collision.
        """
        if not fqn or "." not in fqn:
            return None
        parts = fqn.split(".")
        for start in range(1, len(parts) - 1):
            hit = table.get(".".join(parts[start:]))
            if hit is not None:
                return hit
        return None

    def base_chain(self, class_fqn: str, _seen: Optional[Set[str]] = None) -> List[str]:
        """Linearized base chain (class hierarchy analysis); cycle safe."""
        seen = _seen if _seen is not None else set()
        if class_fqn in seen:
            return []
        seen.add(class_fqn)
        info = self.classes.get(class_fqn)
        if info is None:
            return [class_fqn]
        chain = [class_fqn]
        for base in info.bases:
            resolved = self.canonicalize(base, info.module)
            if resolved in self.classes:
                chain.extend(self.base_chain(resolved, seen))
            elif resolved:
                if resolved not in seen:
                    seen.add(resolved)
                    chain.append(resolved)
        return chain

    def resolve_method(self, class_fqn: str, method: str) -> Optional[str]:
        """Resolve one method using the class hierarchy's deterministic MRO."""
        resolved = self.canonicalize(class_fqn, self.classes.get(class_fqn).module) \
            if class_fqn in self.classes else class_fqn
        for cls in self.base_chain(resolved):
            info = self.classes.get(cls)
            if info and method in info.methods:
                return info.methods[method]
        return None

    def constructor_fields(self, class_fqn: str) -> Tuple[str, ...]:
        """Implicit ``__init__`` field order for *class_fqn*.

        Base-class fields precede subclass fields, matching the ordering that
        ``@dataclass`` inheritance produces. Duplicates keep their first
        (most-base) position, mirroring field overriding semantics.
        """
        ordered: List[str] = []
        for cls in reversed(self.base_chain(class_fqn)):
            info = self.classes.get(cls)
            if info is None:
                continue
            for name in info.constructor_fields:
                if name not in ordered:
                    ordered.append(name)
        return tuple(ordered)

    def match_arg_names(self, class_fqn: str) -> Tuple[str, ...]:
        """Positional sub-pattern field order for ``case Cls(a, b)``."""
        for cls in self.base_chain(class_fqn):
            info = self.classes.get(cls)
            if info is not None and info.match_args:
                return info.match_args
        return self.constructor_fields(class_fqn)

    def resolve_methods(self, class_fqns: Set[str], method: str) -> Set[str]:
        """Resolve all feasible targets for a union/points-to receiver.

        The previous singular API silently selected one class even when a
        value represented multiple runtime types. Returning the target set is
        still lightweight CHA, but removes both missed flows and arbitrary
        dispatch caused by set iteration order.
        """
        out: Set[str] = set()
        for class_fqn in sorted(class_fqns):
            hit = self.resolve_method(class_fqn, method)
            if hit:
                out.add(hit)
        return out

    def stats(self) -> Dict[str, int]:
        return {
            "modules": len(self.modules),
            "functions": len([f for f in self.functions.values() if not f.is_module]),
            "classes": len(self.classes),
            "parse_errors": len(self.parse_errors),
        }


def dotted_name(node: Optional[ast.AST]) -> str:
    """Best-effort dotted name of an expression."""
    if node is None:
        return ""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return dotted_name(node.func)
    if isinstance(node, ast.Subscript):
        return dotted_name(node.value)
    return ""


def _annotation_text(node: Optional[ast.AST]) -> str:
    if node is None:
        return ""
    if isinstance(node, ast.Subscript) and dotted_name(node.value).split(".")[-1] == "Annotated":
        slice_node = node.slice
        elts = slice_node.elts if isinstance(slice_node, ast.Tuple) else [slice_node]
        if elts:
            return _annotation_text(elts[0])
    try:
        return ast.unparse(node)
    except Exception:
        return dotted_name(node)


def _extract_param_metadata(arg: ast.arg, default: Optional[ast.AST]) -> Tuple[str, Optional[str], Optional[str]]:
    """Extract (type_text, source_role, dependency_call_target) from arg annotation and default."""
    type_text = ""
    role = None
    dep_target = None

    ann = arg.annotation
    if ann is not None:
        if isinstance(ann, ast.Subscript) and dotted_name(ann.value).split(".")[-1] == "Annotated":
            slice_node = ann.slice
            elts = slice_node.elts if isinstance(slice_node, ast.Tuple) else [slice_node]
            if elts:
                type_text = _annotation_text(elts[0])
                for marker in elts[1:]:
                    m_fn = dotted_name(marker.func).split(".")[-1] if isinstance(marker, ast.Call) else dotted_name(marker).split(".")[-1]
                    if m_fn in {"Query", "Path", "Header", "Cookie", "Body", "Form", "File", "UploadFile"}:
                        role = m_fn
                    elif m_fn in {"Depends", "Security"}:
                        role = "Depends"
                        if isinstance(marker, ast.Call) and marker.args:
                            dep_target = dotted_name(marker.args[0])
        else:
            type_text = _annotation_text(ann)

    if default is not None:
        d_fn = dotted_name(default.func).split(".")[-1] if isinstance(default, ast.Call) else dotted_name(default).split(".")[-1]
        if d_fn in {"Query", "Path", "Header", "Cookie", "Body", "Form", "File", "UploadFile"}:
            if not role:
                role = d_fn
        elif d_fn in {"Depends", "Security"}:
            role = "Depends"
            if isinstance(default, ast.Call) and default.args:
                dep_target = dotted_name(default.args[0])

    return type_text, role, dep_target


def _is_dependency_default(node: Optional[ast.AST]) -> bool:
    return (isinstance(node, ast.Call) and
            dotted_name(node.func).split(".")[-1] in {"Depends", "Security"})


def sub_bodies(stmt: ast.stmt) -> List[List[ast.stmt]]:
    out: List[List[ast.stmt]] = []
    for attr in ("body", "orelse", "finalbody"):
        val = getattr(stmt, attr, None)
        if isinstance(val, list):
            out.append(val)
    for handler in getattr(stmt, "handlers", []) or []:
        out.append(handler.body)
    return out


class CallGraph:
    """Directed call graph with SCC condensation for summary ordering."""

    def __init__(self) -> None:
        self.edges: Dict[str, Set[str]] = {}
        self.reverse: Dict[str, Set[str]] = {}

    def add_edge(self, caller: str, callee: str) -> None:
        self.edges.setdefault(caller, set()).add(callee)
        self.reverse.setdefault(callee, set()).add(caller)

    def nodes(self) -> Set[str]:
        return set(self.edges) | set(self.reverse)

    def sccs(self) -> List[List[str]]:
        """Iterative Tarjan SCCs in reverse topological order (callees first)."""
        from .v2 import IterativeTarjanSCCSolver
        return IterativeTarjanSCCSolver(self.edges).sccs
