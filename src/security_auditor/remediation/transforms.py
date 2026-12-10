"""AST-level remediation transforms (T3.5).

Replaces the regex patcher with three semantics-aware transforms:

  CWE-89  SqlParameterization    concatenation / % / .format / f-string  ->
                                 parameterized query + params tuple
  CWE-78  ShlexQuote             quote *interpolated argument segments only*,
                                 never constants, never double-quoting
  CWE-22  PathNormalization      os.path.basename on the tainted segment,
                                 optional confinement to an allowlisted root

The shared machinery is segment decomposition: any string-building expression is
flattened into an ordered list of constant and expression segments. Every
transform then operates on that segment list, which is what makes the rewrites
correct for all four interpolation forms instead of just the one shape a regex
can match.

Critical correctness rules encoded here:

1. Quote de-duplication. In "cat '" + name + "'" the surrounding literal quotes
   must be removed when shlex.quote is applied, otherwise the result is
   double-quoted and semantically wrong. The transform detects literal quote
   wrapping and rebuilds the argument instead of splicing.
2. SQL literal quotes. "... WHERE id='" + uid + "'" must become
   "... WHERE id=?" - keeping the quotes would produce the literal string '?'.
3. Idempotency. Already-quoted or already-normalized arguments are left alone,
   so re-running the patcher is a no-op.
4. Non-constant program name. If the command has no constant prefix (the callee
   itself is attacker controlled), quoting cannot make it safe; the transform
   refuses and escalates to manual review rather than emitting a fake fix.
"""

from __future__ import annotations

import ast
import string
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .backend import (SourceEdit, SpliceBackend, SurgeryError, get_backend,
                      node_source, render)

QMARK = "?"
PYFORMAT = "%s"

PYFORMAT_DRIVERS = {"psycopg2", "psycopg", "pymysql", "MySQLdb", "mysql",
                    "mariadb", "snowflake"}

SQL_SINK_NAMES = {"execute", "executemany", "executescript", "raw",
                  "execute_sql", "executescript"}
SHELL_SINK_NAMES = {"system", "popen", "run", "call", "check_call",
                    "check_output", "Popen", "getoutput", "getstatusoutput"}
PATH_SINK_NAMES = {"open", "send_file", "send_from_directory", "FileResponse",
                   "copyfile", "copy", "extractall", "extract", "remove",
                   "unlink", "read_text", "read_bytes", "join"}

QUOTE_WRAPPERS = {"shlex.quote", "quote", "pipes.quote"}
PATH_WRAPPERS = {"os.path.basename", "basename", "secure_filename",
                 "werkzeug.utils.secure_filename", "posixpath.basename"}

STRATEGY_SQL = "SQL_PARAMETERIZATION"
STRATEGY_SHELL = "SHLEX_ARGUMENT_QUOTING"
STRATEGY_PATH = "PATH_BASENAME_NORMALIZATION"
STRATEGY_NONE = "NO_PATCH"


# --------------------------------------------------------------------- results
@dataclass
class PatchProposal:
    strategy: str
    cwe: str
    target_file: str
    target_line: int
    edits: List[SourceEdit] = field(default_factory=list)
    imports: List[str] = field(default_factory=list)
    rationale: str = ""
    notes: List[str] = field(default_factory=list)
    manual_review: bool = False
    params_added: int = 0

    @property
    def is_actionable(self) -> bool:
        return bool(self.edits) and not self.manual_review

    def to_dict(self) -> Dict[str, object]:
        return {
            "strategy": self.strategy,
            "cwe": self.cwe,
            "target_file": self.target_file,
            "target_line": self.target_line,
            "edit_count": len(self.edits),
            "imports": list(self.imports),
            "rationale": self.rationale,
            "notes": list(self.notes),
            "manual_review": self.manual_review,
            "params_added": self.params_added,
            "actionable": self.is_actionable,
        }


@dataclass
class Segment:
    kind: str  # "const" or "expr"
    text: str = ""
    node: Optional[ast.expr] = None


# ------------------------------------------------------------------ utilities
def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return (base + "." + node.attr) if base else node.attr
    return ""


def is_const_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def already_wrapped(node: ast.AST, wrappers: Set[str]) -> bool:
    if isinstance(node, ast.Call):
        name = dotted(node.func)
        if name in wrappers or name.split(".")[-1] in {w.split(".")[-1] for w in wrappers}:
            return True
    return False


def _split_printf(fmt: str) -> Optional[List[Segment]]:
    """Split a printf-style format string into const/placeholder segments."""
    segments: List[Segment] = []
    buffer: List[str] = []
    index = 0
    length = len(fmt)
    while index < length:
        char = fmt[index]
        if char != "%":
            buffer.append(char)
            index += 1
            continue
        if index + 1 >= length:
            return None
        nxt = fmt[index + 1]
        if nxt == "%":
            buffer.append("%")
            index += 2
            continue
        if nxt in "sdrifgxeu":
            segments.append(Segment("const", "".join(buffer)))
            buffer = []
            segments.append(Segment("expr"))
            index += 2
            continue
        if nxt == "(":
            return None  # named printf mapping: not supported, stay honest
        return None
    segments.append(Segment("const", "".join(buffer)))
    return segments


def decompose(node: ast.expr) -> Optional[List[Segment]]:
    """Flatten a string-building expression into ordered segments."""
    if is_const_str(node):
        return [Segment("const", node.value)]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = decompose(node.left)
        right = decompose(node.right)
        if left is None or right is None:
            return None
        return left + right
    if isinstance(node, ast.JoinedStr):
        segments: List[Segment] = []
        for value in node.values:
            if is_const_str(value):
                segments.append(Segment("const", value.value))
            elif isinstance(value, ast.FormattedValue):
                if value.format_spec is not None or value.conversion not in (-1, None):
                    return None
                segments.append(Segment("expr", node=value.value))
            else:
                return None
        return segments
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and is_const_str(node.left):
        skeleton = _split_printf(node.left.value)
        if skeleton is None:
            return None
        if isinstance(node.right, ast.Tuple):
            operands = list(node.right.elts)
        else:
            operands = [node.right]
        holes = [seg for seg in skeleton if seg.kind == "expr"]
        if len(holes) != len(operands):
            return None
        for hole, operand in zip(holes, operands):
            hole.node = operand
        return skeleton
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
            and node.func.attr == "format" and is_const_str(node.func.value):
        return _decompose_format(node)
    return [Segment("expr", node=node)]


def _decompose_format(call: ast.Call) -> Optional[List[Segment]]:
    fmt = call.func.value.value  # type: ignore[union-attr]
    keywords = {kw.arg: kw.value for kw in call.keywords if kw.arg}
    if any(kw.arg is None for kw in call.keywords):
        return None
    segments: List[Segment] = []
    auto_index = 0
    try:
        parsed = list(string.Formatter().parse(fmt))
    except ValueError:
        return None
    for literal, field_name, format_spec, conversion in parsed:
        if literal:
            segments.append(Segment("const", literal))
        if field_name is None:
            continue
        if format_spec or conversion:
            return None
        if field_name == "":
            if auto_index >= len(call.args):
                return None
            segments.append(Segment("expr", node=call.args[auto_index]))
            auto_index += 1
        elif field_name.isdigit():
            position = int(field_name)
            if position >= len(call.args):
                return None
            segments.append(Segment("expr", node=call.args[position]))
        elif field_name in keywords:
            segments.append(Segment("expr", node=keywords[field_name]))
        else:
            return None  # attribute/index access inside the field: bail out
    return segments


def find_sink_call(tree: ast.AST, line: int, names: Set[str]) -> Optional[ast.Call]:
    """Smallest Call spanning `line` whose callee tail is in `names`."""
    best: Optional[ast.Call] = None
    best_span = None
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        start = getattr(node, "lineno", None)
        end = getattr(node, "end_lineno", None)
        if start is None or end is None or not (start <= line <= end):
            continue
        tail = dotted(node.func).split(".")[-1]
        if tail not in names:
            continue
        span = (end - start, start != line)
        if best is None or span < best_span:  # type: ignore[operator]
            best, best_span = node, span
    return best


def enclosing_function(tree: ast.AST, line: int) -> Optional[ast.AST]:
    match = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = node.lineno
            end = node.end_lineno or start
            if start <= line <= end:
                if match is None or start > match.lineno:
                    match = node
    return match


# ------------------------------------------------------------------ transforms
class AstSurgeryPatcher:
    """Produces verified-shape patch proposals for taint findings."""

    def __init__(self, backend=None, placeholder: Optional[str] = None,
                 confine_to: Optional[str] = None) -> None:
        self.backend = backend or get_backend()
        self.placeholder_override = placeholder
        self.confine_to = confine_to

    # -------------------------------------------------------------- public API
    def propose(self, source: str, cwe: str, line: int,
                file_path: str = "<memory>") -> PatchProposal:
        try:
            tree = ast.parse(source)
        except SyntaxError as exc:
            return PatchProposal(STRATEGY_NONE, cwe, file_path, line,
                                 rationale="source does not parse: %s" % exc,
                                 manual_review=True)
        cwe = cwe.upper()
        if cwe == "CWE-89":
            return self._sql(source, tree, cwe, line, file_path)
        if cwe in ("CWE-78", "CWE-94"):
            return self._shell(source, tree, cwe, line, file_path)
        if cwe == "CWE-22":
            return self._path(source, tree, cwe, line, file_path)
        return PatchProposal(STRATEGY_NONE, cwe, file_path, line,
                             rationale="no transform registered for %s" % cwe,
                             manual_review=True)

    def apply(self, source: str, proposal: PatchProposal) -> str:
        if not proposal.is_actionable:
            raise SurgeryError("proposal is not actionable")
        return self.backend.apply(source, proposal.edits, proposal.imports)

    # ------------------------------------------------------------------ CWE-89
    def _placeholder(self, tree: ast.AST) -> str:
        if self.placeholder_override:
            return self.placeholder_override
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in PYFORMAT_DRIVERS:
                        return PYFORMAT
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in PYFORMAT_DRIVERS:
                    return PYFORMAT
        return QMARK

    def _sql(self, source: str, tree: ast.AST, cwe: str, line: int,
             file_path: str) -> PatchProposal:
        proposal = PatchProposal(STRATEGY_SQL, cwe, file_path, line)
        call = find_sink_call(tree, line, SQL_SINK_NAMES)
        if call is None or not call.args:
            proposal.strategy = STRATEGY_NONE
            proposal.manual_review = True
            proposal.rationale = "no SQL execute call located at line %d" % line
            return proposal
        if len(call.args) >= 2:
            proposal.strategy = STRATEGY_NONE
            proposal.rationale = "call already passes a parameter sequence"
            proposal.notes.append("idempotent: nothing to do")
            return proposal
        query_arg = call.args[0]
        build_node, indirect = self._resolve_definition(tree, line, query_arg)
        segments = decompose(build_node)
        if segments is None:
            proposal.strategy = STRATEGY_NONE
            proposal.manual_review = True
            proposal.rationale = "unsupported query construction shape"
            return proposal
        holes = [seg for seg in segments if seg.kind == "expr"]
        if not holes:
            proposal.strategy = STRATEGY_NONE
            proposal.rationale = "query is fully constant"
            return proposal
        if any(seg.node is None for seg in holes):
            proposal.strategy = STRATEGY_NONE
            proposal.manual_review = True
            proposal.rationale = "placeholder/operand mismatch"
            return proposal
        # Identifier-position interpolation (table/column names) cannot be
        # parameterized by any DB-API driver: refuse rather than emit a
        # syntactically valid but broken query.
        placeholder = self._placeholder(tree)
        rendered: List[str] = []
        stripped_quotes = 0
        for index, segment in enumerate(segments):
            if segment.kind == "const":
                text = segment.text
                if index + 1 < len(segments) and segments[index + 1].kind == "expr" \
                        and text.endswith(("'", '"')):
                    text = text[:-1]
                    stripped_quotes += 1
                if index > 0 and segments[index - 1].kind == "expr" \
                        and text.startswith(("'", '"')):
                    text = text[1:]
                    stripped_quotes += 1
                rendered.append(text)
            else:
                rendered.append(placeholder)
        query_text = "".join(rendered)
        if not self._identifier_safe(query_text, placeholder):
            proposal.strategy = STRATEGY_NONE
            proposal.manual_review = True
            proposal.rationale = ("interpolation occurs in an identifier position "
                                  "(table/column); parameter binding is not "
                                  "applicable - use an allowlist")
            return proposal
        params = [node_source(source, seg.node) for seg in holes]  # type: ignore[arg-type]
        params_text = "(" + ", ".join(params) + (",)" if len(params) == 1 else ")")
        literal = render(ast.Constant(value=query_text))
        if indirect:
            # rewrite the query at its construction site, bind params at the sink
            proposal.edits.append(SourceEdit.for_node(
                build_node, literal, label="sql-parameterize-definition"))
            proposal.edits.append(SourceEdit.for_node(
                query_arg, node_source(source, query_arg) + ", " + params_text,
                label="sql-bind-parameters"))
            proposal.notes.append(
                "query rewritten at its construction site to preserve the "
                "original statement structure")
        else:
            proposal.edits.append(SourceEdit.for_node(
                query_arg, literal + ", " + params_text, label="sql-parameterize"))
        proposal.params_added = len(params)
        proposal.rationale = ("replaced %d interpolated segment(s) with '%s' "
                              "placeholders and a bound parameter tuple"
                              % (len(params), placeholder))
        if stripped_quotes:
            proposal.notes.append(
                "removed %d literal quote character(s) around placeholders"
                % stripped_quotes)
        return proposal

    @staticmethod
    def _identifier_safe(query_text: str, placeholder: str) -> bool:
        """Reject placeholders that landed in FROM/JOIN/identifier positions."""
        lowered = query_text.lower()
        position = 0
        while True:
            position = lowered.find(placeholder.lower(), position)
            if position < 0:
                return True
            prefix = lowered[:position].rstrip()
            for keyword in ("from", "join", "into", "update", "table", "order by",
                            "group by"):
                if prefix.endswith(keyword):
                    return False
            position += len(placeholder)

    # ------------------------------------------------------------------ CWE-78
    def _shell(self, source: str, tree: ast.AST, cwe: str, line: int,
               file_path: str) -> PatchProposal:
        proposal = PatchProposal(STRATEGY_SHELL, cwe, file_path, line)
        call = find_sink_call(tree, line, SHELL_SINK_NAMES)
        if call is None or not call.args:
            proposal.strategy = STRATEGY_NONE
            proposal.manual_review = True
            proposal.rationale = "no shell sink call located at line %d" % line
            return proposal
        shell_kw = None
        for keyword in call.keywords:
            if keyword.arg == "shell":
                shell_kw = keyword.value
        command, _indirect_cmd = self._resolve_definition(tree, line, call.args[0])
        if isinstance(command, (ast.List, ast.Tuple)):
            proposal.strategy = STRATEGY_NONE
            proposal.rationale = "argv form already avoids the shell"
            proposal.notes.append("idempotent: nothing to do")
            return proposal
        if shell_kw is not None and isinstance(shell_kw, ast.Constant) \
                and shell_kw.value is False:
            proposal.notes.append("shell=False; quoting applied defensively")
        segments = decompose(command)
        if segments is None:
            proposal.strategy = STRATEGY_NONE
            proposal.manual_review = True
            proposal.rationale = "unsupported command construction shape"
            return proposal
        holes = [seg for seg in segments if seg.kind == "expr"]
        if not holes:
            proposal.strategy = STRATEGY_NONE
            proposal.rationale = "command is fully constant"
            return proposal
        leading_const = segments[0].kind == "const" and segments[0].text.strip() != ""
        if not leading_const:
            proposal.strategy = STRATEGY_NONE
            proposal.manual_review = True
            proposal.rationale = ("the program name itself is attacker "
                                  "controlled; shlex.quote cannot make this "
                                  "safe - require an executable allowlist")
            return proposal
        pending = [seg for seg in holes
                   if not already_wrapped(seg.node, QUOTE_WRAPPERS)]
        if not pending:
            proposal.strategy = STRATEGY_NONE
            proposal.rationale = "every interpolated segment is already quoted"
            proposal.notes.append("idempotent: nothing to do")
            return proposal
        proposal.imports.append("shlex")
        if self._has_quote_wrapping(segments):
            proposal.edits.append(self._rebuild_argument(
                source, command, segments, "shlex.quote", QUOTE_WRAPPERS,
                label="shlex-rebuild"))
            proposal.notes.append(
                "argument rebuilt to drop literal quotes around interpolations "
                "and avoid double-escaping")
        else:
            for segment in pending:
                proposal.edits.append(self._wrap_in_place(
                    source, segment.node, "shlex.quote", label="shlex-quote"))
        proposal.rationale = ("applied shlex.quote to %d interpolated argument "
                              "segment(s); constant program text untouched"
                              % len(pending))
        return proposal

    # ------------------------------------------------------------------ CWE-22
    def _path(self, source: str, tree: ast.AST, cwe: str, line: int,
              file_path: str) -> PatchProposal:
        proposal = PatchProposal(STRATEGY_PATH, cwe, file_path, line)
        call = find_sink_call(tree, line, PATH_SINK_NAMES)
        if call is None or not call.args:
            proposal.strategy = STRATEGY_NONE
            proposal.manual_review = True
            proposal.rationale = "no filesystem sink call located at line %d" % line
            return proposal
        tail = dotted(call.func).split(".")[-1]
        if tail == "send_from_directory" and len(call.args) >= 2:
            targets = [call.args[1]]
        elif tail in ("join",):
            targets = list(call.args[1:])
        else:
            targets = [call.args[0]]
        edits: List[SourceEdit] = []
        wrapped = 0
        worklist: List[ast.expr] = []
        for raw_target in targets:
            resolved, _indirect_path = self._resolve_definition(tree, line, raw_target)
            worklist.append(resolved)
        expanded: List[ast.expr] = []
        while worklist:
            node = worklist.pop(0)
            # os.path.join(root, tainted) must be normalized on the *tainted*
            # component only. Wrapping the whole join in basename() would
            # discard the root directory and change behavior.
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                    and node.func.attr == "join":
                worklist.extend(node.args[1:] if len(node.args) > 1 else node.args)
                continue
            expanded.append(node)
        for target in expanded:
            if is_const_str(target):
                continue
            segments = decompose(target)
            if segments is None:
                proposal.strategy = STRATEGY_NONE
                proposal.manual_review = True
                proposal.rationale = "unsupported path construction shape"
                return proposal
            holes = [seg for seg in segments if seg.kind == "expr"]
            pending = [seg for seg in holes
                       if not already_wrapped(seg.node, PATH_WRAPPERS)]
            if not holes:
                continue
            if not pending:
                proposal.notes.append("path already normalized")
                continue
            for segment in pending:
                inner = node_source(source, segment.node)
                replacement = "os.path.basename(" + inner + ")"
                if self.confine_to:
                    replacement = ("os.path.join(" + self.confine_to + ", "
                                   + replacement + ")")
                edits.append(SourceEdit.for_node(
                    segment.node, replacement, label="path-normalize"))
                wrapped += 1
        if not edits:
            proposal.strategy = STRATEGY_NONE
            proposal.rationale = "path argument is constant or already normalized"
            proposal.notes.append("idempotent: nothing to do")
            return proposal
        proposal.edits.extend(edits)
        proposal.imports.append("os")
        proposal.rationale = ("normalized %d tainted path segment(s) with "
                              "os.path.basename" % wrapped)
        if self.confine_to:
            proposal.rationale += " confined to " + self.confine_to
        return proposal

    # ------------------------------------------------------------------ shared
    @staticmethod
    def _resolve_definition(tree: ast.AST, line: int,
                           node: ast.expr) -> Tuple[ast.expr, bool]:
        """Follow a bare Name back to the expression that built it.

        Patching `open(path)` directly would emit `open(basename(path))`, which
        silently drops the intended directory and changes behavior. Rewriting at
        the *construction* site instead keeps the semantics intact:

            path = os.path.join(ROOT, name)   ->  os.path.join(ROOT, basename(name))
            open(path)                        ->  unchanged

        Returns (node_to_transform, is_indirect).
        """
        if not isinstance(node, ast.Name):
            return node, False
        function = enclosing_function(tree, line)
        scope: ast.AST = function if function is not None else tree
        best: Optional[ast.Assign] = None
        for stmt in ast.walk(scope):
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 \
                    and isinstance(stmt.targets[0], ast.Name) \
                    and stmt.targets[0].id == node.id \
                    and stmt.lineno < line:
                if best is None or stmt.lineno > best.lineno:
                    best = stmt
        if best is None:
            return node, False
        value = best.value
        if isinstance(value, (ast.BinOp, ast.JoinedStr)) or is_const_str(value):
            return value, True
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) \
                and value.func.attr in ("format", "join"):
            return value, True
        return node, False

    @staticmethod
    def _has_quote_wrapping(segments: Sequence[Segment]) -> bool:
        for index, segment in enumerate(segments):
            if segment.kind != "expr":
                continue
            before = segments[index - 1] if index > 0 else None
            after = segments[index + 1] if index + 1 < len(segments) else None
            if before is not None and before.kind == "const" \
                    and before.text.endswith(("'", '"')):
                return True
            if after is not None and after.kind == "const" \
                    and after.text.startswith(("'", '"')):
                return True
        return False

    @staticmethod
    def _wrap_in_place(source: str, node: ast.expr, wrapper: str,
                       label: str) -> SourceEdit:
        inner = node_source(source, node)
        try:
            ast.parse(inner, mode="eval")
        except SyntaxError:
            raise SurgeryError("unreliable position information for %s" % label)
        return SourceEdit.for_node(node, wrapper + "(" + inner + ")", label=label)

    @staticmethod
    def _rebuild_argument(source: str, argument: ast.expr,
                          segments: Sequence[Segment], wrapper: str,
                          wrappers: Set[str], label: str) -> SourceEdit:
        """Rebuild the whole argument as a concat chain, dropping stray quotes."""
        parts: List[str] = []
        count = len(segments)
        for index, segment in enumerate(segments):
            if segment.kind == "const":
                text = segment.text
                if index + 1 < count and segments[index + 1].kind == "expr" \
                        and text.endswith(("'", '"')):
                    text = text[:-1]
                if index > 0 and segments[index - 1].kind == "expr" \
                        and text.startswith(("'", '"')):
                    text = text[1:]
                if text:
                    parts.append(render(ast.Constant(value=text)))
            else:
                inner = node_source(source, segment.node)
                if already_wrapped(segment.node, wrappers):
                    parts.append(inner)
                else:
                    parts.append(wrapper + "(" + inner + ")")
        if not parts:
            raise SurgeryError("nothing to rebuild")
        return SourceEdit.for_node(argument, " + ".join(parts), label=label)
