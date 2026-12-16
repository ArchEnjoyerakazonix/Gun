"""T6.0 abstract domain for cross-module taint analysis.

The T5.0 engine stored one ``VariableState`` per *variable name* with a single
shared ``sanitized_for_cwes`` set. That conflates independent taint sources and
loses the association between a specific source and the sanitizer that was
applied to it.

T6.0 replaces it with a *fact set* lattice:

    Value = P(TaintFact) x P(HeapObj) x P(CallableFQN)

where every :class:`TaintFact` carries **its own** sanitizer set and its own
propagation trace.  Consequences:

* ``x = shlex.quote(a) + b``  ->  {(a, {CWE-78}), (b, {})}  -> still reported.
* ``if p: x = quote(a) else: x = a`` -> {(a,{78}), (a,{})} -> still reported,
  which is the sound join, obtained *without* the ad-hoc "intersect sanitizers"
  rule of T5.0.
* Join is a plain set union, so the lattice is a finite powerset lattice and the
  fixpoint terminates by monotonicity (with fact-count widening as a safety net).

The ``objs`` component is the points-to set (allocation-site / class-summary heap
objects) and ``callables`` is the function-pointer set that enables indirect
call resolution (``fn = os.system; fn(x)``).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, replace
from typing import Dict, FrozenSet, Iterable, Optional, Tuple

# Widening bound: max distinct facts kept per value. Prevents pathological
# blow-up on wide join points while remaining sound for reporting (we keep the
# least-sanitized facts, i.e. the ones that can still produce findings).
MAX_FACTS_PER_VALUE = 16

# Max recorded propagation hops per fact (report readability + state bounding).
MAX_HOPS = 8

# Maximum heap objects tracked per function before widening to TOP.
MAX_HEAP_OBJECTS_PER_FUNCTION = 500

# Field name used when a container is indexed by a non-constant key.
UNKNOWN_FIELD = "*"


@dataclass(frozen=True, order=True)
class TaintMark:
    """Immutable identity of a taint *source* occurrence."""

    kind: str          # e.g. "request.args", "input()", "param:cmd"
    file: str
    line: int
    snippet: str = ""

    def describe(self) -> str:
        return f"{self.kind} @ {self.file}:{self.line}"


@dataclass(frozen=True, order=True)
class TaintFact:
    """A single source occurrence together with per-fact sanitization state.

    ``sanitized`` holds the CWE ids this particular fact has been neutralized
    for (``CWE-78`` after ``shlex.quote``, ...).  ``hops`` is the ordered
    propagation trace used to render cross-file taint paths.
    """

    mark: TaintMark
    sanitized: FrozenSet[str] = frozenset()
    hops: Tuple[str, ...] = ()

    def live_for(self, cwe: str) -> bool:
        return cwe not in self.sanitized

    def sanitize(self, cwes: Iterable[str]) -> "TaintFact":
        extra = frozenset(cwes)
        if not extra or extra <= self.sanitized:
            return self
        return replace(self, sanitized=self.sanitized | extra)

    def add_hop(self, location: str) -> "TaintFact":
        if location in self.hops:
            return self
        hops = (self.hops + (location,))[-MAX_HOPS:]
        return replace(self, hops=hops)


# ------------------------------------------------------------- URL domain

HOST_CONST, HOST_TAINTED, HOST_UNKNOWN, HOST_VALIDATED = "const", "tainted", "unknown", "validated"


def canonicalize_host_or_ip(host: str) -> str:
    """Canonicalize hostname or IP address representation for SSRF reasoning.

    Normalizes decimal IP (e.g. 2130706433 -> 127.0.0.1, 0 -> 0.0.0.0),
    hex IP (e.g. 0x7f000001 -> 127.0.0.1, 0x7f.0.0.1 -> 127.0.0.1),
    octal IP (e.g. 0177.0.0.1 -> 127.0.0.1, 017700000001 -> 127.0.0.1),
    0.0.0.0 loopback bypasses, credentials/userinfo (user:pass@127.0.0.1),
    IPv6 bracket port stripping ([::1]:8080 -> ::1), IPv4-mapped IPv6
    (::ffff:127.0.0.1 -> 127.0.0.1, [::ffff:7f00:1] -> 127.0.0.1),
    IPv4-compatible IPv6 (::127.0.0.1 -> 127.0.0.1), and standard IPv4/IPv6 addresses.
    """
    if not host:
        return host
    clean_host = host.strip().lower()
    # Strip URL scheme prefix if present
    if "://" in clean_host:
        clean_host = clean_host.split("://", 1)[1]
    # Strip path / query / fragment
    for sep in ("/", "?", "#"):
        if sep in clean_host:
            clean_host = clean_host.split(sep, 1)[0]
    # Strip credentials / userinfo before host (e.g. user:pass@host -> host)
    if "@" in clean_host:
        clean_host = clean_host.rsplit("@", 1)[-1]

    # Strip brackets for IPv6 and handle trailing port e.g. [::1]:8080 -> ::1, [fe80::1%eth0]:8080 -> fe80::1
    if clean_host.startswith("["):
        if "]" in clean_host:
            end_idx = clean_host.find("]")
            clean_host = clean_host[1:end_idx]
    else:
        # Strip port if present in IPv4/hostname e.g. localhost:8080 -> localhost, 127.0.0.1:8000 -> 127.0.0.1
        if ":" in clean_host and clean_host.count(":") == 1 and not clean_host.startswith(":"):
            clean_host = clean_host.split(":", 1)[0]

    # Strip IPv6 zone index / scope ID if present (e.g. fe80::1%eth0 -> fe80::1, ::1%lo -> ::1)
    if "%" in clean_host:
        clean_host = clean_host.split("%", 1)[0]

    # Special well-known names
    if clean_host in ("localhost", "0.0.0.0", "0", "127.0.0.1", "::1", "::"):
        if clean_host == "0":
            return "0.0.0.0"
        return clean_host

    # Single integer (Hex e.g. 0x7f000001)
    if clean_host.startswith("0x") or clean_host.startswith("0X"):
        try:
            val = int(clean_host, 16)
            if 0 <= val <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(val))
        except (ValueError, OverflowError):
            pass

    # Single integer (Octal e.g. 017700000001) or Decimal (e.g. 2130706433)
    if clean_host.isdigit():
        try:
            # If leading zero and length > 1, try octal first (BSD socket behavior)
            if clean_host.startswith("0") and len(clean_host) > 1 and all(c in "01234567" for c in clean_host):
                val = int(clean_host, 8)
            else:
                val = int(clean_host, 10)
            if 0 <= val <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(val))
        except (ValueError, OverflowError):
            pass

    # Dotted notation: can have 2, 3, or 4 parts with decimal, hex, or octal elements
    parts = clean_host.split(".")
    if 1 < len(parts) <= 4:
        parsed_parts = []
        valid = True
        for p in parts:
            p_strip = p.strip()
            if not p_strip:
                valid = False
                break
            try:
                if p_strip.startswith("0x") or p_strip.startswith("0X"):
                    parsed_parts.append(int(p_strip, 16))
                elif p_strip.startswith("0") and len(p_strip) > 1 and all(c in "01234567" for c in p_strip):
                    parsed_parts.append(int(p_strip, 8))
                elif p_strip.isdigit():
                    parsed_parts.append(int(p_strip, 10))
                else:
                    valid = False
                    break
            except (ValueError, OverflowError):
                valid = False
                break
        if valid:
            try:
                if len(parsed_parts) == 4:
                    if all(0 <= x <= 255 for x in parsed_parts):
                        return ".".join(str(x) for x in parsed_parts)
                elif len(parsed_parts) == 2:
                    if 0 <= parsed_parts[0] <= 255 and 0 <= parsed_parts[1] <= 0xFFFFFF:
                        val = (parsed_parts[0] << 24) | parsed_parts[1]
                        return str(ipaddress.IPv4Address(val))
                elif len(parsed_parts) == 3:
                    if 0 <= parsed_parts[0] <= 255 and 0 <= parsed_parts[1] <= 255 and 0 <= parsed_parts[2] <= 0xFFFF:
                        val = (parsed_parts[0] << 24) | (parsed_parts[1] << 16) | parsed_parts[2]
                        return str(ipaddress.IPv4Address(val))
            except Exception:
                pass

    # Standard IP address parsing (including IPv4-mapped and IPv4-compatible IPv6)
    try:
        ip_obj = ipaddress.ip_address(clean_host)
        if ip_obj.version == 6:
            if ip_obj.ipv4_mapped:
                return str(ip_obj.ipv4_mapped)
            # IPv4-compatible IPv6 (::a.b.c.d where prefix is ::/96 and not loopback ::1 or ::)
            int_val = int(ip_obj)
            if int_val <= 0xFFFFFFFF and int_val not in (0, 1):
                return str(ipaddress.IPv4Address(int_val))
        return str(ip_obj)
    except ValueError:
        pass

    return clean_host


def is_loopback_or_internal_ip(host: str) -> bool:
    """True if the host resolves or canonicalizes to a loopback/private/internal IP."""
    canon = canonicalize_host_or_ip(host)
    if canon in ("localhost", "0.0.0.0", "127.0.0.1", "::1", "::", "0") or canon.startswith("127."):
        return True
    try:
        ip = ipaddress.ip_address(canon)
        if ip.version == 6:
            if ip.ipv4_mapped:
                mapped = ip.ipv4_mapped
                return (mapped.is_loopback or mapped.is_private or mapped.is_unspecified or
                        mapped.is_reserved or mapped.is_link_local or str(mapped).startswith("127."))
            int_val = int(ip)
            if int_val <= 0xFFFFFFFF:
                mapped = ipaddress.IPv4Address(int_val)
                return (mapped.is_loopback or mapped.is_private or mapped.is_unspecified or
                        mapped.is_reserved or mapped.is_link_local or str(mapped).startswith("127."))
        return ip.is_loopback or ip.is_private or ip.is_unspecified or ip.is_reserved or ip.is_link_local
    except ValueError:
        return False


@dataclass(frozen=True, order=True)
class UrlShape:
    """Abstract URL shape: which components attacker-controlled data can reach.

    ``host`` is "const" when the authority component is a literal,
    "tainted" when tainted data lands inside the authority component, and
    "unknown" when the value is tainted without a recognizable URL literal
    (recall-safe default). ``path_tainted`` tracks taint strictly after the
    first path separator, which is NOT server-side request forgery by itself.
    """

    scheme: str = ""
    host: str = HOST_UNKNOWN
    path_tainted: bool = False
    raw_host: str = ""

    @property
    def ssrf_relevant(self) -> bool:
        if self.host in (HOST_TAINTED, HOST_UNKNOWN):
            return True
        if self.raw_host and is_loopback_or_internal_ip(self.raw_host):
            return True
        return False


def _widen(facts: FrozenSet[TaintFact]) -> FrozenSet[TaintFact]:
    """Bound the fact-set size, preferring facts with fewer sanitizers.

    Canonicalizes facts by (mark, sanitized) pair, retaining the shortest hop path
    to ensure monotonic convergence and eliminate sliding-window cyclic oscillations.
    """
    by_mark: Dict[Tuple[TaintMark, FrozenSet[str]], TaintFact] = {}
    for f in facts:
        key = (f.mark, f.sanitized)
        existing = by_mark.get(key)
        if existing is None or len(f.hops) < len(existing.hops):
            by_mark[key] = f

    deduped = list(by_mark.values())
    if len(deduped) <= MAX_FACTS_PER_VALUE:
        return frozenset(deduped)
    ordered = sorted(deduped, key=lambda f: (len(f.sanitized), len(f.hops), f.mark))
    return frozenset(ordered[:MAX_FACTS_PER_VALUE])

MAX_CONSTANTS_PER_VALUE = 5
MAX_CONSTANT_LENGTH = 8192


# Constraint tokens remain strings for cache/model compatibility while carrying
# exact bounded values for allowlist reasoning.
VALUE_IN_CONST_ALLOWLIST = "VALUE_IN_CONST_ALLOWLIST"
PATH_IN_ALLOWLIST = "PATH_IN_ALLOWLIST"
KEY_IN_ALLOWLIST = "KEY_IN_ALLOWLIST"
URL_HOST_IN_ALLOWLIST = "URL_HOST_IN_ALLOWLIST"


def constraint_token(kind: str, values: Iterable[str] = ()) -> str:
    if kind == URL_HOST_IN_ALLOWLIST:
        canon_values = {canonicalize_host_or_ip(str(v)) for v in values}
        members = ",".join(sorted(canon_values))
    else:
        members = ",".join(sorted({str(value) for value in values}))
    return f"{kind}:{members}" if members else kind


#: Ceiling on the ``callables`` component of a single abstract value.
#:
#: ``callables`` holds candidate call targets, and attribute access *synthesizes*
#: names ("<fqn>.<attr>") speculatively. A recursive function that walks an
#: object graph therefore grows the set by a factor per round -- text-generation-
#: webui's ``calculate.py`` walks ``node.left`` / ``node.right`` / ``node.operand``
#: and tripled it every round, to 7.2 million names and 6 GB of process memory.
#: A value pointing at thousands of candidate targets has no resolving power
#: left, so the ceiling costs nothing that was still being used. The shortest
#: names are kept: a real fully-qualified symbol is short, the synthesized
#: chains are long.
MAX_CALLABLES = 512


def _bound_callables(callables: FrozenSet[str]) -> FrozenSet[str]:
    if len(callables) <= MAX_CALLABLES:
        return callables
    return frozenset(sorted(callables, key=lambda n: (n.count("."), len(n), n))
                     [:MAX_CALLABLES])


@dataclass(frozen=True)
class Value:
    """Abstract value: taint x points-to x callables x types x URL shapes x constraints x constants."""

    facts: FrozenSet[TaintFact] = frozenset()
    objs: FrozenSet[str] = frozenset()
    callables: FrozenSet[str] = frozenset()
    types: FrozenSet[str] = frozenset()
    urls: FrozenSet[UrlShape] = frozenset()
    constraints: FrozenSet[str] = frozenset()
    constants: FrozenSet[str] = frozenset()

    # No literals observed is bottom. Overflow is absorbing under joins,
    # otherwise recursive concatenation cycles between zero and five literals.
    constants_widened: bool = False

    def __post_init__(self):
        if self.constants and (self.constants_widened
                               or len(self.constants) > MAX_CONSTANTS_PER_VALUE
                               or any(len(c) > MAX_CONSTANT_LENGTH for c in self.constants)):
            object.__setattr__(self, "constants", frozenset())
            object.__setattr__(self, "constants_widened", True)

    # ------------------------------------------------------------ predicates
    @property
    def is_tainted(self) -> bool:
        return bool(self.facts)

    def live_facts(self, cwe: str) -> Tuple[TaintFact, ...]:
        return tuple(f for f in self.facts if f.live_for(cwe))

    def live_for(self, cwe: str) -> bool:
        return any(f.live_for(cwe) for f in self.facts)

    def has_constraint(self, name: str) -> bool:
        return name in self.constraints or any(c.startswith(name + ":") for c in self.constraints)

    def constraints_of(self, kind: str) -> FrozenSet[str]:
        out = set()
        for token in self.constraints:
            if token.startswith(kind + ":"):
                out.update(v for v in token[len(kind) + 1:].split(",") if v)
        return frozenset(out)

    # ----------------------------------------------------------- combinators
    def join(self, other: Optional["Value"]) -> "Value":
        """Lattice join (control-flow merge *and* data combination)."""
        if other is None or other is self:
            return self          # join is idempotent; most merged cells are untouched
        if not other.facts and not other.objs and not other.callables \
                and not other.types and not other.urls and not other.constraints \
                and not other.constants and not other.constants_widened:
            return self
        if not self.facts and not self.objs and not self.callables \
                and not self.types and not self.urls and not self.constraints \
                and not self.constants and not self.constants_widened:
            return other

        if self.facts and other.facts:
            merged_constraints = self.constraints & other.constraints
        elif self.facts:
            merged_constraints = self.constraints
        elif other.facts:
            merged_constraints = other.constraints
        else:
            merged_constraints = self.constraints & other.constraints

        return Value(
            facts=_widen(self.facts | other.facts),
            objs=self.objs | other.objs,
            callables=_bound_callables(self.callables | other.callables),
            types=self.types | other.types,
            urls=self.urls | other.urls,
            constraints=merged_constraints,
            constants=self.constants | other.constants,
            constants_widened=self.constants_widened or other.constants_widened,
        )

    def sanitize(self, cwes: Iterable[str]) -> "Value":
        cwes = frozenset(cwes)
        if not cwes or (not self.facts and not self.urls):
            return self
        urls = self.urls
        if "CWE-918" in cwes or "CWE-601" in cwes:
            urls = frozenset()
        return replace(self,
                       facts=frozenset(f.sanitize(cwes) for f in self.facts),
                       urls=urls)

    def add_hop(self, location: str) -> "Value":
        if not self.facts:
            return self
        return replace(self, facts=frozenset(f.add_hop(location) for f in self.facts))

    def taint_only(self) -> "Value":
        """Strip points-to/callable components (used when data is derived)."""
        return Value(facts=self.facts, urls=self.urls, constraints=self.constraints,
                     constants=self.constants, constants_widened=self.constants_widened)

    def with_objs(self, objs: Iterable[str]) -> "Value":
        return replace(self, objs=self.objs | frozenset(objs))

    def with_callables(self, fqns: Iterable[str]) -> "Value":
        return replace(self, callables=_bound_callables(self.callables | frozenset(fqns)))

    def with_types(self, type_names: Iterable[str]) -> "Value":
        """Attach conservative runtime type candidates to this value."""
        return replace(self, types=self.types | frozenset(type_names))

    def with_urls(self, shapes: Iterable[UrlShape]) -> "Value":
        return replace(self, urls=self.urls | frozenset(shapes))

    def with_constraint(self, constraint: str) -> "Value":
        return replace(self, constraints=self.constraints | frozenset([constraint]))

    def with_constraints(self, constraints: Iterable[str]) -> "Value":
        return replace(self, constraints=self.constraints | frozenset(constraints))

    def with_allowlist(self, kind: str, values: Iterable[str]) -> "Value":
        return self.with_constraint(constraint_token(kind, values))

    def with_constants(self, constants: Iterable[str]) -> "Value":
        return replace(self, constants=self.constants | frozenset(constants))

    def set_constants(self, constants: Iterable[str]) -> "Value":
        return replace(self, constants=frozenset(constants), constants_widened=False)

    def concatenate(self, parts: Iterable["Value"]) -> "Value":
        """Bound work before materializing the Cartesian product of literals."""
        import itertools
        pools = []
        count, length = 1, 0
        for part in parts:
            if not part.constants:
                return self
            count *= len(part.constants)
            length += max(map(len, part.constants))
            if count > MAX_CONSTANTS_PER_VALUE or length > MAX_CONSTANT_LENGTH:
                return replace(self, constants=frozenset(), constants_widened=True)
            pools.append(part.constants)
        return self.set_constants("".join(row) for row in itertools.product(*pools))

    def is_proven_file_like(self) -> bool:
        """Returns True if value has proven file-like/stream types and no path-like types."""
        if not self.types:
            return False
        file_like_names = (
            "UploadedFile", "InMemoryUploadedFile", "TemporaryUploadedFile", "File",
            "BytesIO", "StringIO", "SpooledTemporaryFile", "FileStorage", "IOBase",
            "RawIOBase", "BufferedIOBase", "TextIOBase", "BufferedReader", "BinaryIO", "TextIO", "IO",
        )
        path_like_names = ("str", "builtins.str", "Path", "PurePath", "PosixPath", "WindowsPath", "PathLike")
        has_file_like = any(any(k in t for k in file_like_names) for t in self.types)
        has_path_like = any(any(k == t or t.endswith(f".{k}") for k in path_like_names) for t in self.types)
        return has_file_like and not has_path_like

    def is_proven_path_like(self) -> bool:
        """Returns True if value has proven path-like types."""
        if not self.types:
            return False
        path_like_names = ("str", "builtins.str", "Path", "PurePath", "PosixPath", "WindowsPath", "PathLike")
        return any(any(k == t or t.endswith(f".{k}") for k in path_like_names) for t in self.types)

    def has_capability(self, cap: str, registry: Optional[Any] = None) -> bool:
        """Check if value has a proven capability (FILE_LIKE, PATH_LIKE, etc.)."""
        if cap == "FILE_LIKE" and self.is_proven_file_like():
            return True
        if cap == "PATH_LIKE" and self.is_proven_path_like():
            return True
        if registry is not None and hasattr(registry, "types"):
            for t in self.types:
                t_model = registry.types.get(t)
                if t_model and cap in t_model.proven_capabilities:
                    return True
        return False


BOTTOM = Value()

TOP_MARK = TaintMark(kind="TOP", file="", line=0, snippet="<top>")
TOP = Value(facts=frozenset({TaintFact(mark=TOP_MARK)}))


def tainted(mark: TaintMark) -> Value:
    return Value(facts=frozenset({TaintFact(mark=mark)}))


def join_all(values: Iterable[Optional[Value]]) -> Value:
    out = BOTTOM
    for v in values:
        if v is not None:
            out = out.join(v)
    return out


# --------------------------------------------------------------------- heap

HeapKey = Tuple[str, str]        # (object id, field name)
Env = Dict[str, Value]


def obj_alloc(file: str, line: int, col: int = 0) -> str:
    """Allocation-site heap object (dict/list/set literal, unknown ctor)."""
    return f"alloc:{file}:{line}:{col}"


def obj_class(class_fqn: str) -> str:
    """Class-summary heap object.

    Field-based (a.k.a. type-based) heap abstraction: every instance of class C
    shares one abstract object.  This is what makes ``self.payload`` written in
    ``H.load`` visible to ``H.dispatch`` without needing an instance-sensitive
    (and exponential) analysis.  It is deliberately over-approximate.
    """
    return f"cls:{class_fqn}"


def obj_named(scope: str, path: str) -> str:
    """Fallback object for field stores onto an unresolved base (``x.f = t``)."""
    return f"named:{scope}:{path}"


def merge_env(a: Env, b: Env) -> Env:
    """Join two environments (branch merge)."""
    out: Env = {}
    for name in set(a) | set(b):
        va, vb = a.get(name), b.get(name)
        if va is None:
            out[name] = vb  # type: ignore[assignment]
        elif vb is None:
            out[name] = va
        else:
            out[name] = va.join(vb)
    return out


def copy_env(env: Env) -> Env:
    return dict(env)
