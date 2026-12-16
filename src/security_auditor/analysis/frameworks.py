"""Declarative framework and library summaries for the T6 analysis engine.

The registry deliberately models *semantic effects* instead of importing or
executing application dependencies.  Every lookup is performed on canonical
names and inferred receiver types, which makes the models deterministic,
version-tolerant, and safe to use on untrusted repositories.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, Mapping, Optional, Set, Tuple


@dataclass(frozen=True)
class SinkEffect:
    """Security-relevant effect of a framework call."""

    category: str
    cwe: str
    severity: str
    dangerous_args: Tuple[int, ...] = (0,)
    dangerous_keywords: Tuple[str, ...] = ()
    receiver_dangerous: bool = False
    suppress_if_capabilities: Tuple[str, ...] = ()
    requires_capabilities: Tuple[str, ...] = ()
    safe_keyword_values: Mapping[str, Tuple[str, ...]] = ()
    unsafe_keyword_values: Mapping[str, Tuple[str, ...]] = ()
    configuration_sink: bool = False
    requires_pinned_revision: bool = False


# Canonical aliases keep annotations and constructor returns in one namespace.
TYPE_ALIASES: Mapping[str, str] = {
    "fastapi.Request": "starlette.requests.Request",
    "fastapi.responses.RedirectResponse": "starlette.responses.RedirectResponse",
    "fastapi.responses.FileResponse": "starlette.responses.FileResponse",
    "fastapi.responses.HTMLResponse": "starlette.responses.HTMLResponse",
    "flask.Request": "flask.wrappers.Request",
    "flask.app.Flask": "flask.Flask",
    "django.http.request.HttpRequest": "django.http.HttpRequest",
    "sqlalchemy.engine.base.Connection": "sqlalchemy.engine.Connection",
    "sqlalchemy.engine.base.Engine": "sqlalchemy.engine.Engine",
    "sqlalchemy.orm.session.Session": "sqlalchemy.orm.Session",
}

# Constructors/factories whose return type is stable enough for static use.
CALL_RESULT_TYPES: Mapping[str, Tuple[str, ...]] = {
    "pathlib.Path": ("pathlib.Path",),
    "pathlib.PurePath": ("pathlib.PurePath",),
    "sqlite3.connect": ("sqlite3.Connection",),
    "sqlalchemy.create_engine": ("sqlalchemy.engine.Engine",),
    "sqlalchemy.engine.create.create_engine": ("sqlalchemy.engine.Engine",),
    "sqlalchemy.orm.Session": ("sqlalchemy.orm.Session",),
    "sqlalchemy.orm.sessionmaker": ("sqlalchemy.orm.sessionmaker",),
    "django.http.HttpRequest": ("django.http.HttpRequest",),
    "starlette.requests.Request": ("starlette.requests.Request",),
    "fastapi.Request": ("starlette.requests.Request",),
    "flask.Request": ("flask.wrappers.Request",),
    "flask.Flask": ("flask.Flask",),
    "flask.app.Flask": ("flask.Flask",),
    "connexion.App": ("flask.Flask",),
    "connexion.FlaskApp": ("flask.Flask",),
    "re.compile": ("re.Pattern",),
    "xml.etree.ElementTree.fromstring": ("xml.etree.ElementTree.Element",),
    "xml.etree.ElementTree.XML": ("xml.etree.ElementTree.Element",),
    "xml.etree.ElementTree.parse": ("xml.etree.ElementTree.ElementTree",),
}

# HTTP clients (SSRF surface) and cache/queue infrastructure factories.
CALL_RESULT_TYPES = dict(CALL_RESULT_TYPES, **{
    "requests.Session": ("requests.sessions.Session",),
    "httpx.Client": ("httpx.Client",),
    "httpx.AsyncClient": ("httpx.AsyncClient",),
    "aiohttp.ClientSession": ("aiohttp.ClientSession",),
    "redis.Redis": ("redis.client.Redis",),
    "redis.StrictRedis": ("redis.client.Redis",),
    "celery.Celery": ("celery.app.base.Celery",),
    "celery.current_app": ("celery.app.base.Celery",),
    "io.BytesIO": ("io.BytesIO",),
    "_io.BytesIO": ("io.BytesIO",),
    "io.StringIO": ("io.StringIO",),
    "_io.StringIO": ("io.StringIO",),
    "tempfile.SpooledTemporaryFile": ("tempfile.SpooledTemporaryFile",),
    "tempfile.NamedTemporaryFile": ("tempfile._TemporaryFileWrapper",),
    "tempfile.TemporaryFile": ("tempfile._TemporaryFileWrapper",),
    "tarfile.open": ("tarfile.TarFile",),
    "tarfile.TarFile.open": ("tarfile.TarFile",),
    "tarfile.TarFile": ("tarfile.TarFile",),
    "zipfile.ZipFile": ("zipfile.ZipFile",),
    "zipfile.ZipFile.open": ("zipfile.ZipFile",),
    "lxml.etree.parse": ("lxml.etree._ElementTree",),
    "lxml.etree.fromstring": ("lxml.etree._Element",),
    "lxml.etree.XML": ("lxml.etree._Element",),
})

# Calling an object with one of these inferred types returns the mapped type.
CALLABLE_TYPE_RESULTS: Mapping[str, Tuple[str, ...]] = {
    "sqlalchemy.orm.sessionmaker": ("sqlalchemy.orm.Session",),
}

METHOD_RESULT_TYPES: Mapping[Tuple[str, str], Tuple[str, ...]] = {
    ("sqlite3.Connection", "cursor"): ("sqlite3.Cursor",),
    ("sqlalchemy.engine.Engine", "connect"): ("sqlalchemy.engine.Connection",),
    ("sqlalchemy.engine.Engine", "begin"): ("sqlalchemy.engine.Connection",),
    ("sqlalchemy.engine.Connection", "execution_options"): ("sqlalchemy.engine.Connection",),
    ("sqlalchemy.orm.Session", "connection"): ("sqlalchemy.engine.Connection",),
    ("django.http.HttpRequest", "GET"): ("django.http.QueryDict",),
    ("django.http.HttpRequest", "POST"): ("django.http.QueryDict",),
    ("django.http.HttpRequest", "FILES"): ("django.utils.datastructures.MultiValueDict",),
    ("django.utils.datastructures.MultiValueDict", "get"): ("django.core.files.uploadedfile.UploadedFile",),
    ("django.utils.datastructures.MultiValueDict", "getlist"): ("django.core.files.uploadedfile.UploadedFile",),
    ("starlette.requests.Request", "query_params"): ("starlette.datastructures.QueryParams",),
    ("starlette.requests.Request", "path_params"): ("builtins.dict",),
    ("starlette.requests.Request", "headers"): ("starlette.datastructures.Headers",),
    ("flask.wrappers.Request", "args"): ("werkzeug.datastructures.MultiDict",),
    ("flask.wrappers.Request", "form"): ("werkzeug.datastructures.MultiDict",),
    ("flask.wrappers.Request", "values"): ("werkzeug.datastructures.CombinedMultiDict",),
    ("flask.wrappers.Request", "files"): ("werkzeug.datastructures.ImmutableMultiDict",),
    ("werkzeug.datastructures.ImmutableMultiDict", "get"): ("werkzeug.datastructures.FileStorage",),
    ("lxml.etree._ElementTree", "getroot"): ("lxml.etree._Element",),
    ("xml.etree.ElementTree.ElementTree", "getroot"): ("xml.etree.ElementTree.Element",),
}

# Accessing these attributes yields attacker-controlled request data.
SOURCE_ATTRIBUTES: Mapping[str, Mapping[str, str]] = {
    "django.http.HttpRequest": {
        "GET": "django.request.GET", "POST": "django.request.POST",
        "body": "django.request.body", "headers": "django.request.headers",
        "COOKIES": "django.request.COOKIES", "FILES": "django.request.FILES",
        "META": "django.request.META",
    },
    "starlette.requests.Request": {
        "query_params": "starlette.request.query_params",
        "path_params": "starlette.request.path_params",
        "headers": "starlette.request.headers", "cookies": "starlette.request.cookies",
        "url": "starlette.request.url",
    },
    "flask.wrappers.Request": {
        "args": "flask.request.args", "form": "flask.request.form",
        "values": "flask.request.values", "json": "flask.request.json",
        "data": "flask.request.data", "headers": "flask.request.headers",
        "cookies": "flask.request.cookies", "files": "flask.request.files",
    },
    "pyramid.request.Request": {
        "params": "pyramid.request.params", "GET": "pyramid.request.GET",
        "POST": "pyramid.request.POST", "matchdict": "pyramid.request.matchdict",
        "json_body": "pyramid.request.json_body", "body": "pyramid.request.body",
        "text": "pyramid.request.text", "cookies": "pyramid.request.cookies",
        "headers": "pyramid.request.headers",
    },
    "aiohttp.web.Request": {
        "query": "aiohttp.request.query",
        "query_string": "aiohttp.request.query_string",
        "match_info": "aiohttp.request.match_info",
        "headers": "aiohttp.request.headers",
        "cookies": "aiohttp.request.cookies",
        "rel_url": "aiohttp.request.rel_url",
        "url": "aiohttp.request.url",
        "path": "aiohttp.request.path",
        "path_qs": "aiohttp.request.path_qs",
        "raw_path": "aiohttp.request.raw_path",
        "content": "aiohttp.request.content",
    },
    "multidict.MultiDictProxy": {"*": "aiohttp.request.parameter"},
    "multidict.MultiDict": {"*": "aiohttp.request.parameter"},
    "django.http.QueryDict": {"*": "django.request.parameter"},
    "starlette.datastructures.QueryParams": {"*": "starlette.request.parameter"},
    "starlette.datastructures.Headers": {"*": "starlette.request.header"},
    "werkzeug.datastructures.MultiDict": {"*": "flask.request.parameter"},
    "werkzeug.datastructures.CombinedMultiDict": {"*": "flask.request.parameter"},
}

SOURCE_METHODS: Mapping[Tuple[str, str], str] = {
    ("starlette.requests.Request", "body"): "starlette.request.body",
    ("starlette.requests.Request", "json"): "starlette.request.json",
    ("starlette.requests.Request", "form"): "starlette.request.form",
    ("starlette.requests.Request", "stream"): "starlette.request.stream",
    ("aiohttp.web.Request", "json"): "aiohttp.request.json",
    ("aiohttp.web.Request", "text"): "aiohttp.request.text",
    ("aiohttp.web.Request", "read"): "aiohttp.request.read",
    ("aiohttp.web.Request", "post"): "aiohttp.request.post",
    ("aiohttp.web.Request", "multipart"): "aiohttp.request.multipart",
    ("flask.wrappers.Request", "get_json"): "flask.request.get_json",
    ("flask.wrappers.Request", "get_data"): "flask.request.get_data",
}

# Exact call sinks.  Method sinks are keyed separately and require a receiver
# type, eliminating the classic ``worker.execute(...)`` SQL false positive.
EXACT_SINKS: Mapping[str, Tuple[SinkEffect, ...]] = {
    "django.shortcuts.redirect": (SinkEffect("open_redirect", "CWE-601", "MEDIUM", (0,), ("to",)),),
    "django.http.HttpResponseRedirect": (SinkEffect("open_redirect", "CWE-601", "MEDIUM", (0,)),),
    "django.http.HttpResponsePermanentRedirect": (SinkEffect("open_redirect", "CWE-601", "MEDIUM", (0,)),),
    "django.utils.safestring.mark_safe": (SinkEffect("cross_site_scripting", "CWE-79", "HIGH", (0,)),),
    "django.db.models.expressions.RawSQL": (SinkEffect("sql_injection", "CWE-89", "HIGH", (0,), ("sql",)),),
    # Compiled XPath expressions parse the expression argument as code; XPath
    # variables supplied later are data and must not be treated as expressions.
    "lxml.etree.XPath": (SinkEffect("xpath_injection", "CWE-643", "HIGH", (0,), ("path",)),),
    "lxml.etree.ETXPath": (SinkEffect("xpath_injection", "CWE-643", "HIGH", (0,), ("path",)),),
    "flask.redirect": (SinkEffect("open_redirect", "CWE-601", "MEDIUM", (0,), ("location",)),),
    "flask.render_template_string": (SinkEffect("cross_site_scripting", "CWE-79", "HIGH", (0,), ("source",)),),
    "flask.send_file": (SinkEffect("path_traversal", "CWE-22", "HIGH", (0,), ("path_or_file",)),),
    "flask.send_from_directory": (SinkEffect("path_traversal", "CWE-22", "HIGH", (1,), ("path",)),),
    "starlette.responses.RedirectResponse": (SinkEffect("open_redirect", "CWE-601", "MEDIUM", (0,), ("url",)),),
    "fastapi.responses.RedirectResponse": (SinkEffect("open_redirect", "CWE-601", "MEDIUM", (0,), ("url",)),),
    "starlette.responses.FileResponse": (SinkEffect("path_traversal", "CWE-22", "HIGH", (0,), ("path",)),),
    "fastapi.responses.FileResponse": (SinkEffect("path_traversal", "CWE-22", "HIGH", (0,), ("path",)),),
    "starlette.responses.HTMLResponse": (SinkEffect("cross_site_scripting", "CWE-79", "HIGH", (0,), ("content",)),),
    "fastapi.responses.HTMLResponse": (SinkEffect("cross_site_scripting", "CWE-79", "HIGH", (0,), ("content",)),),
    # SSRF exact sinks with centralized destination argument roles
    "requests.request": (SinkEffect("ssrf", "CWE-918", "HIGH", (1,), ("url", "uri")),),
    "httpx.request": (SinkEffect("ssrf", "CWE-918", "HIGH", (1,), ("url", "uri")),),
    "requests.get": (SinkEffect("ssrf", "CWE-918", "HIGH", (0,), ("url", "uri")),),
    "requests.post": (SinkEffect("ssrf", "CWE-918", "HIGH", (0,), ("url", "uri")),),
    "requests.put": (SinkEffect("ssrf", "CWE-918", "HIGH", (0,), ("url", "uri")),),
    "requests.patch": (SinkEffect("ssrf", "CWE-918", "HIGH", (0,), ("url", "uri")),),
    "requests.delete": (SinkEffect("ssrf", "CWE-918", "HIGH", (0,), ("url", "uri")),),
    "requests.head": (SinkEffect("ssrf", "CWE-918", "HIGH", (0,), ("url", "uri")),),
    "requests.options": (SinkEffect("ssrf", "CWE-918", "HIGH", (0,), ("url", "uri")),),
    "urllib.request.urlopen": (SinkEffect("ssrf", "CWE-918", "HIGH", (0,), ("url", "uri")),),
    "urllib.request.urlretrieve": (SinkEffect("ssrf", "CWE-918", "HIGH", (0,), ("url", "uri")),),
    "urllib.request.Request": (SinkEffect("ssrf", "CWE-918", "HIGH", (0,), ("url", "uri")),),
    # Explicit file/image sinks
    "PIL.Image.open": (SinkEffect("path_traversal", "CWE-22", "HIGH", (0,), ("fp", "file", "path_or_file")),),
    "PIL.ImageFile.open": (SinkEffect("path_traversal", "CWE-22", "HIGH", (0,), ("fp", "file", "path_or_file")),),
}

METHOD_SINKS: Mapping[Tuple[str, str], Tuple[SinkEffect, ...]] = {
    ("sqlite3.Cursor", "execute"): (SinkEffect("sql_injection", "CWE-89", "HIGH", (0,), ("sql",)),),
    ("sqlite3.Cursor", "executemany"): (SinkEffect("sql_injection", "CWE-89", "HIGH", (0,), ("sql",)),),
    ("sqlite3.Cursor", "executescript"): (SinkEffect("sql_injection", "CWE-89", "HIGH", (0,), ("sql",)),),
    ("sqlite3.Connection", "execute"): (SinkEffect("sql_injection", "CWE-89", "HIGH", (0,), ("sql",)),),
    ("sqlalchemy.orm.Session", "execute"): (SinkEffect("sql_injection", "CWE-89", "HIGH", (0,), ("statement",)),),
    ("sqlalchemy.orm.Session", "scalars"): (SinkEffect("sql_injection", "CWE-89", "HIGH", (0,), ("statement",)),),
    ("sqlalchemy.engine.Connection", "execute"): (SinkEffect("sql_injection", "CWE-89", "HIGH", (0,), ("statement",)),),
    ("sqlalchemy.engine.Connection", "exec_driver_sql"): (SinkEffect("sql_injection", "CWE-89", "HIGH", (0,), ("statement",)),),
    ("django.db.backends.base.base.BaseDatabaseWrapper", "execute"): (SinkEffect("sql_injection", "CWE-89", "HIGH", (0,), ("sql",)),),
    ("django.db.models.Manager", "raw"): (SinkEffect("sql_injection", "CWE-89", "HIGH", (0,), ("raw_query",)),),
    ("django.db.models.QuerySet", "extra"): (SinkEffect("sql_injection", "CWE-89", "HIGH", (), ("select", "where", "tables", "order_by")),),
    ("pathlib.Path", "open"): (SinkEffect("path_traversal", "CWE-22", "HIGH", (), (), True),),
    ("pathlib.Path", "read_text"): (SinkEffect("path_traversal", "CWE-22", "HIGH", (), (), True),),
    ("pathlib.Path", "read_bytes"): (SinkEffect("path_traversal", "CWE-22", "HIGH", (), (), True),),
}

HTTP_CLIENT_METHODS: FrozenSet[str] = frozenset({
    "get", "post", "put", "patch", "delete", "head", "options", "request",
})

# Typed method sinks for SSRF (CWE-918): request -> arg 1; others -> arg 0.
_ssrf_method_sinks: Dict[Tuple[str, str], Tuple[SinkEffect, ...]] = {}
for _client in ("requests.sessions.Session", "httpx.Client", "httpx.AsyncClient",
                "aiohttp.ClientSession"):
    for _method in sorted(HTTP_CLIENT_METHODS):
        if _method == "request":
            _ssrf_method_sinks[(_client, _method)] = (
                SinkEffect("ssrf", "CWE-918", "HIGH", (1,), ("url", "uri")),)
        else:
            _ssrf_method_sinks[(_client, _method)] = (
                SinkEffect("ssrf", "CWE-918", "HIGH", (0,), ("url", "uri")),)
METHOD_SINKS = {**METHOD_SINKS, **_ssrf_method_sinks}

# --------------------------------------------------- persistent storage taint
# Store identifiers are deterministic: orm:<class_fqn>, redis:<key|*>,
# celery:<task_fqn>. Reads join everything ever written to the same store,
# which is the sound whole-program approximation of a durable backend.

DJANGO_MANAGER_METHODS: FrozenSet[str] = frozenset({
    "create", "update", "get_or_create", "update_or_create", "bulk_create",
})
DJANGO_QUERY_METHODS: FrozenSet[str] = frozenset({
    "get", "filter", "all", "first", "last", "exclude", "values", "values_list",
})
SQLALCHEMY_WRITE_METHODS: FrozenSet[str] = frozenset({"add", "add_all", "merge"})
SQLALCHEMY_QUERY_TERMINALS: FrozenSet[str] = frozenset({
    "first", "all", "one", "one_or_none", "scalar", "scalars",
})
REDIS_WRITE_METHODS: FrozenSet[str] = frozenset({
    "set", "setex", "setnx", "psetex", "hset", "mset", "lpush", "rpush", "sadd",
})
REDIS_READ_METHODS: FrozenSet[str] = frozenset({
    "get", "getset", "hget", "hgetall", "mget", "lpop", "rpop", "lrange", "smembers",
})
CELERY_DISPATCH_ATTRS: FrozenSet[str] = frozenset({"delay", "apply_async", "apply"})
CELERY_TASK_DECORATORS: FrozenSet[str] = frozenset({"task", "shared_task"})

# Django cache framework (django.core.cache.cache): second-order taint store.
# ``cache.set('k', user_data)`` persists, ``cache.get('k')`` reads it back --
# often in a different request/handler, which is exactly the stored-injection
# surface a per-unit heap cannot see.
DJANGO_CACHE_WRITE_METHODS: FrozenSet[str] = frozenset({
    "set", "add", "set_many", "get_or_set",
})
DJANGO_CACHE_READ_METHODS: FrozenSet[str] = frozenset({
    "get", "get_many", "get_or_set",
})

# HTTP session mapping (request.session[...] / .get / .setdefault). Modelled as a
# per-key persistent store so a value stashed in one request is tainted when
# read in another.
SESSION_WRITE_METHODS: FrozenSet[str] = frozenset({"setdefault", "update"})
SESSION_READ_METHODS: FrozenSet[str] = frozenset({"get", "pop", "setdefault"})

ROUTE_DECORATOR_TAILS: FrozenSet[str] = frozenset({
    "get", "post", "put", "patch", "delete", "options", "head",
    "route", "api_route", "websocket",
    # pyramid: @view_config(...) marks a view callable whose ``request`` param
    # is attacker-controlled.
    "view_config",
})
SAFE_VALIDATED_TYPES: FrozenSet[str] = frozenset({
    "builtins.int", "builtins.float", "builtins.bool", "uuid.UUID",
    "datetime.date", "datetime.datetime", "decimal.Decimal",
})
REQUEST_TYPES: FrozenSet[str] = frozenset({
    "django.http.HttpRequest", "starlette.requests.Request", "flask.wrappers.Request",
    # aiohttp server handlers receive the request as their first parameter
    # rather than importing a thread-local proxy, so the annotated type is
    # the only static signal that the value is attacker-controlled.
    "aiohttp.web.Request", "aiohttp.web_request.Request",
    "pyramid.request.Request",
})


class FrameworkSummaryRegistry:
    """Semantic model registry used by policy and type inference.

    Supports Hybrid Mode (declarative YAML models + compiled Python tables)
    and Registry-Only Mode (when disable_legacy_tables=True).
    """

    def __init__(self, registry: Optional[Any] = None,
                 disable_legacy_tables: bool = False) -> None:
        self.disable_legacy_tables = disable_legacy_tables
        if registry is None:
            try:
                from security_auditor.analysis.models_loader import create_default_registry
                self._registry = create_default_registry()
            except Exception:
                self._registry = None
        else:
            self._registry = registry

    @property
    def registry(self):
        return self._registry

    @registry.setter
    def registry(self, value):
        self._registry = value

    def normalize_type(self, name: str) -> str:
        if not name:
            return name
        return TYPE_ALIASES.get(name, name)

    def normalize_types(self, names: Iterable[str]) -> FrozenSet[str]:
        return frozenset(self.normalize_type(n) for n in names if n)

    @staticmethod
    def _type_matches(actual: str, expected: str) -> bool:
        return actual == expected or actual.endswith("." + expected) or expected.endswith("." + actual)

    def source_attribute(self, receiver_types: Iterable[str], attr: str) -> Optional[str]:
        for actual in self.normalize_types(receiver_types):
            if not self.disable_legacy_tables:
                for expected, attrs in SOURCE_ATTRIBUTES.items():
                    if self._type_matches(actual, expected):
                        # keep searching other matching types: an attribute may
                        # live on a later type in the set (e.g. a bare ``request``
                        # typed as several frameworks, ``params`` only on pyramid).
                        kind = attrs.get(attr) or attrs.get("*")
                        if kind:
                            return kind
            if self.registry:
                t_model = self.registry.types.get(actual)
                if t_model and attr in t_model.attributes:
                    return t_model.attributes[attr].source_kind
        return None

    def source_method(self, receiver_types: Iterable[str], method: str) -> Optional[str]:
        for actual in self.normalize_types(receiver_types):
            if not self.disable_legacy_tables:
                for (expected, expected_method), kind in SOURCE_METHODS.items():
                    if method == expected_method and self._type_matches(actual, expected):
                        return kind
            if self.registry:
                t_model = self.registry.types.get(actual)
                if t_model and method in t_model.methods:
                    return t_model.methods[method].source_kind
        return None

    def call_result_types(self, canon_names: Iterable[str], receiver_types: Iterable[str],
                          method: Optional[str], callable_types: Iterable[str] = ()) -> FrozenSet[str]:
        out: Set[str] = set()
        for name in canon_names:
            if not self.disable_legacy_tables:
                out.update(CALL_RESULT_TYPES.get(name, ()))
            if self.registry and name in self.registry.call_result_types:
                out.add(self.registry.call_result_types[name])
        for callable_type in self.normalize_types(callable_types):
            if not self.disable_legacy_tables:
                out.update(CALLABLE_TYPE_RESULTS.get(callable_type, ()))
        if method:
            for actual in self.normalize_types(receiver_types):
                if not self.disable_legacy_tables:
                    for (expected, expected_method), result in METHOD_RESULT_TYPES.items():
                        if method == expected_method and self._type_matches(actual, expected):
                            out.update(result)
                if self.registry:
                    t_model = self.registry.types.get(actual)
                    if t_model and method in t_model.methods and t_model.methods[method].result_type:
                        out.add(t_model.methods[method].result_type)
        return self.normalize_types(out)

    def attribute_result_types(self, receiver_types: Iterable[str], attr: str) -> FrozenSet[str]:
        out: Set[str] = set()
        for actual in self.normalize_types(receiver_types):
            if not self.disable_legacy_tables:
                for (expected, expected_attr), result in METHOD_RESULT_TYPES.items():
                    if attr == expected_attr and self._type_matches(actual, expected):
                        out.update(result)
            if self.registry:
                t_model = self.registry.types.get(actual)
                if t_model and attr in t_model.attributes and t_model.attributes[attr].result_type:
                    out.add(t_model.attributes[attr].result_type)
        return self.normalize_types(out)

    def sink_effects(self, canon_names: Iterable[str], receiver_types: Iterable[str],
                     method: Optional[str]) -> Tuple[SinkEffect, ...]:
        out = []
        seen = set()
        for name in canon_names:
            if not self.disable_legacy_tables:
                for effect in EXACT_SINKS.get(name, ()):
                    key = (effect.cwe, effect.category)
                    if key not in seen:
                        seen.add(key)
                        out.append(effect)
            if self.registry:
                for effect in self.registry.match_sinks(name, receiver_types=receiver_types, method=method or ""):
                    key = (effect.cwe, effect.category)
                    if key not in seen:
                        seen.add(key)
                        out.append(effect)
        if method and not self.disable_legacy_tables:
            for actual in self.normalize_types(receiver_types):
                for (expected, expected_method), effects in METHOD_SINKS.items():
                    if method == expected_method and self._type_matches(actual, expected):
                        for effect in effects:
                            key = (effect.cwe, effect.category)
                            if key not in seen:
                                seen.add(key)
                                out.append(effect)
        return tuple(out)

    def is_framework_route(self, decorators: Iterable[str], imports: Iterable[str]) -> bool:
        imported = tuple(imports)
        has_web_framework = any(x.startswith(("fastapi", "flask", "django", "starlette"))
                                for x in imported)
        if not has_web_framework:
            return False
        for decorator in decorators:
            if decorator.split(".")[-1] in ROUTE_DECORATOR_TAILS:
                return True
        return False


DEFAULT_FRAMEWORKS = FrameworkSummaryRegistry()
