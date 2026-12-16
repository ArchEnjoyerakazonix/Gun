"""Framework-specific high-precision AST checks (CSRF, debug mode, secret keys, PRNG)."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple


@dataclass(frozen=True)
class FrameworkFinding:
    """High-precision framework/configuration security finding."""

    cwe: str
    severity: str
    rule_id: str
    line: int
    col: int
    end_line: int
    end_col: int
    snippet: str


_DJANGO_SETTINGS_KEYS = frozenset({
    "INSTALLED_APPS",
    "ALLOWED_HOSTS",
    "ROOT_URLCONF",
    "MIDDLEWARE",
    "MIDDLEWARE_CLASSES",
    "DATABASES",
    "TEMPLATES",
})

_PRNG_FUNCS = frozenset({
    "random",
    "randint",
    "randrange",
    "uniform",
    "choice",
    "choices",
    "sample",
    "getrandbits",
})

_SECURITY_CONTEXT_TERMS = (
    "token",
    "secret",
    "password",
    "passwd",
    "otp",
    "nonce",
    "salt",
    "csrf",
    "session",
    "api_key",
    "apikey",
    "auth_code",
    "reset_code",
    "verification_code",
    "pin",
)


def _target_names(node: Optional[ast.expr]) -> Iterable[str]:
    if node is None:
        return ()
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, ast.Attribute):
        return (node.attr,)
    if isinstance(node, (ast.Tuple, ast.List)):
        out: List[str] = []
        for elt in node.elts:
            out.extend(_target_names(elt))
        return out
    return ()


def _is_nonempty_str_constant(node: Optional[ast.expr]) -> bool:
    if not isinstance(node, ast.Constant):
        return False
    if isinstance(node.value, str):
        return len(node.value.strip()) > 0
    if isinstance(node.value, bytes):
        return len(node.value.strip()) > 0
    return False


def _has_security_term(name: str) -> bool:
    lowered = name.lower()
    return any(term in lowered for term in _SECURITY_CONTEXT_TERMS)


def _node_span(node: ast.AST) -> Tuple[int, int, int, int]:
    line = int(getattr(node, "lineno", 1) or 1)
    col = int(getattr(node, "col_offset", 0) or 0)
    end_line = int(getattr(node, "end_lineno", line) or line)
    end_col = int(getattr(node, "end_col_offset", col) or col)
    return line, col, end_line, end_col


class _FrameworkScanner(ast.NodeVisitor):
    def __init__(self, tree: ast.Module) -> None:
        self.findings: List[FrameworkFinding] = []
        self.seen: Set[Tuple[int, int, str]] = set()
        self.csrf_aliases: Set[str] = set()
        self.has_django_csrf = False
        self.jwt_module_aliases: Set[str] = set()
        self.jwt_encode_aliases: Set[str] = set()
        self.random_module_aliases: Set[str] = set()
        self.random_func_aliases: Dict[str, str] = {}
        self.is_django_settings = False
        self._fn_stack: List[str] = []
        self._assign_stack: List[Tuple[str, ...]] = []

        self._collect_module_context(tree)

    def _collect_module_context(self, tree: ast.Module) -> None:
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name) and target.id in _DJANGO_SETTINGS_KEYS:
                        self.is_django_settings = True
            elif isinstance(stmt, ast.AnnAssign):
                if isinstance(stmt.target, ast.Name) and stmt.target.id in _DJANGO_SETTINGS_KEYS:
                    self.is_django_settings = True
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    asname = alias.asname or alias.name.split(".")[0]
                    if alias.name == "django" or alias.name.startswith("django.views.decorators.csrf"):
                        self.has_django_csrf = True
                    elif alias.name == "jwt":
                        self.jwt_module_aliases.add(asname)
                    elif alias.name == "random":
                        self.random_module_aliases.add(asname)
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod == "django.views.decorators.csrf" or mod.startswith("django.views.decorators"):
                    for alias in node.names:
                        if alias.name == "csrf_exempt":
                            self.has_django_csrf = True
                            self.csrf_aliases.add(alias.asname or alias.name)
                elif mod == "jwt":
                    for alias in node.names:
                        if alias.name == "encode":
                            self.jwt_encode_aliases.add(alias.asname or alias.name)
                elif mod == "random":
                    for alias in node.names:
                        if alias.name in _PRNG_FUNCS:
                            self.random_func_aliases[alias.asname or alias.name] = alias.name

    def _emit(self, node: ast.AST, cwe: str, severity: str, rule_id: str, snippet: str) -> None:
        line, col, end_line, end_col = _node_span(node)
        key = (line, col, cwe)
        if key in self.seen:
            return
        self.seen.add(key)
        self.findings.append(FrameworkFinding(
            cwe=cwe, severity=severity, rule_id=rule_id,
            line=line, col=col, end_line=end_line, end_col=end_col,
            snippet=snippet,
        ))

    @staticmethod
    def _has_csrf_preconditions(node: ast.AST, other_dec_names: List[str]) -> bool:
        """True if handler uses ambient browser auth and mutates state or carries an auth decorator."""
        has_auth_decorator = any(
            any(k in dn.lower() for k in ("login_required", "permission_required", "user_passes_test", "auth"))
            for dn in other_dec_names
        )
        has_ambient_auth = has_auth_decorator
        has_mutation = has_auth_decorator
        for stmt in getattr(node, "body", ()):
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) and sub.value.id == "request":
                    if sub.attr in ("user", "COOKIES", "session"):
                        has_ambient_auth = True
                    elif sub.attr in ("POST", "body"):
                        has_mutation = True
                elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                    if sub.value in ("POST", "PUT", "DELETE", "PATCH"):
                        has_mutation = True
                elif isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute):
                    if sub.func.attr in ("save", "create", "update", "delete"):
                        has_mutation = True
                if has_ambient_auth and has_mutation:
                    return True
        return has_ambient_auth and has_mutation

    def _visit_func(self, node: ast.AST) -> None:
        fn_name = getattr(node, "name", "")
        decs = getattr(node, "decorator_list", ())
        csrf_dec_name: Optional[str] = None
        other_dec_names: List[str] = []
        for dec in decs:
            dec_name = ast.unparse(dec) if hasattr(ast, "unparse") else ""
            if (dec_name in self.csrf_aliases
                    or (self.has_django_csrf and (dec_name == "csrf_exempt" or dec_name.endswith(".csrf_exempt")))):
                csrf_dec_name = dec_name
            elif dec_name:
                other_dec_names.append(dec_name)
        if csrf_dec_name and self._has_csrf_preconditions(node, other_dec_names):
            self._emit(node, "CWE-352", "MEDIUM", "django-csrf-exempt", f"@{csrf_dec_name} def {fn_name}(...)")
        self._fn_stack.append(fn_name)
        self.generic_visit(node)
        self._fn_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func(node)

    def visit_Module(self, node: ast.Module) -> None:
        for stmt in node.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                tgt = stmt.targets[0]
                if isinstance(tgt, ast.Name):
                    if self.is_django_settings and tgt.id == "DEBUG" and isinstance(stmt.value, ast.Constant) and stmt.value.value is True:
                        self._emit(stmt, "CWE-489", "MEDIUM", "django-debug-true", "DEBUG = True")
                    elif self.is_django_settings and tgt.id in ("SECRET_KEY", "SECRET_COOKIE_KEY") and _is_nonempty_str_constant(stmt.value):
                        self._emit(stmt, "CWE-798", "HIGH", "django-hardcoded-secret-key", f"{tgt.id} = [REDACTED]")
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
                tgt = stmt.target
                if self.is_django_settings and tgt.id == "DEBUG" and isinstance(stmt.value, ast.Constant) and stmt.value.value is True:
                    self._emit(stmt, "CWE-489", "MEDIUM", "django-debug-true", "DEBUG = True")
                elif self.is_django_settings and tgt.id in ("SECRET_KEY", "SECRET_COOKIE_KEY") and _is_nonempty_str_constant(stmt.value):
                    self._emit(stmt, "CWE-798", "HIGH", "django-hardcoded-secret-key", f"{tgt.id} = [REDACTED]")
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if _is_nonempty_str_constant(node.value):
            for tgt in node.targets:
                if isinstance(tgt, ast.Attribute) and tgt.attr == "secret_key":
                    self._emit(node, "CWE-798", "HIGH", "flask-hardcoded-secret-key", "*.secret_key = [REDACTED]")
                elif (isinstance(tgt, ast.Subscript)
                        and isinstance(tgt.value, ast.Attribute)
                        and tgt.value.attr == "config"
                        and isinstance(tgt.slice, ast.Constant)
                        and tgt.slice.value in ("SECRET_KEY", "JWT_SECRET_KEY")):
                    self._emit(node, "CWE-798", "HIGH", "flask-config-hardcoded-secret-key", f"*.config[{tgt.slice.value!r}] = [REDACTED]")
        names: List[str] = []
        for tgt in node.targets:
            names.extend(_target_names(tgt))
        self._assign_stack.append(tuple(names))
        self.visit(node.value)
        self._assign_stack.pop()

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is None:
            return
        if _is_nonempty_str_constant(node.value) and isinstance(node.target, ast.Attribute) and node.target.attr == "secret_key":
            self._emit(node, "CWE-798", "HIGH", "flask-hardcoded-secret-key", "*.secret_key = [REDACTED]")
        self._assign_stack.append(tuple(_target_names(node.target)))
        self.visit(node.value)
        self._assign_stack.pop()

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        # Hardcoded JWT signing secret
        is_jwt_encode = (
            (isinstance(func, ast.Name) and func.id in self.jwt_encode_aliases)
            or (isinstance(func, ast.Attribute) and func.attr == "encode"
                and isinstance(func.value, ast.Name) and func.value.id in self.jwt_module_aliases)
        )
        if is_jwt_encode:
            key_arg = node.args[1] if len(node.args) > 1 else next((kw.value for kw in node.keywords if kw.arg == "key"), None)
            if _is_nonempty_str_constant(key_arg):
                self._emit(node, "CWE-798", "HIGH", "jwt-hardcoded-secret", "jwt.encode(..., [REDACTED])")

        # Security-context insecure PRNG
        prng_func: Optional[str] = None
        if isinstance(func, ast.Name) and func.id in self.random_func_aliases:
            prng_func = self.random_func_aliases[func.id]
        elif (isinstance(func, ast.Attribute) and func.attr in _PRNG_FUNCS
                and isinstance(func.value, ast.Name) and func.value.id in self.random_module_aliases):
            prng_func = func.attr

        if prng_func is not None:
            assigned_names = self._assign_stack[-1] if self._assign_stack else ()
            enclosing_fn = self._fn_stack[-1] if self._fn_stack else ""
            if any(_has_security_term(n) for n in assigned_names) or _has_security_term(enclosing_fn):
                self._emit(node, "CWE-330", "MEDIUM", f"insecure-random:{prng_func}", f"random.{prng_func}(...)")

        self.generic_visit(node)


def scan_module_framework_checks(tree: ast.Module) -> List[FrameworkFinding]:
    """Run high-precision framework AST security checks across a parsed module."""
    scanner = _FrameworkScanner(tree)
    scanner.visit(tree)
    scanner.findings.sort(key=lambda f: (f.line, f.col, f.cwe))
    return scanner.findings
