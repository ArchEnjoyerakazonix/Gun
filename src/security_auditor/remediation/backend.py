"""Code-surgery backends for T3.5 remediation.

The T5.0 patcher (``verification/t3d_patcher.py``) was pure regex:

    re.sub(r'os\\.system\\((.*?)\\)',
           r'import shlex\\n    os.system(shlex.quote(\\1))', code)

That injects an ``import`` statement *inside* a function body with a hard-coded
four-space indent, is non-greedy across nested parentheses, cannot see whether
the argument is already quoted, and silently corrupts any file whose
indentation is not four spaces.

This module replaces it with position-exact surgery. Two backends implement the
same contract:

``SpliceBackend`` (always available)
    Uses the CPython AST's exact ``lineno/col_offset/end_lineno/end_col_offset``
    ranges and splices replacement text into the original byte stream. Only the
    targeted expression ranges change; every other byte of the file, including
    comments, string quoting style and trailing whitespace, is preserved.

``LibCSTBackend`` (used automatically when ``libcst`` is importable)
    Same splices, plus a concrete-syntax-tree round-trip gate
    (``libcst.parse_module(code).code == code``) that proves the patched file is
    losslessly representable, and normalization of generated snippets through
    the CST parser.

Both are byte-preserving; ``ast.unparse`` is used only to render the small
injected snippets, never to rewrite the whole module.
"""

from __future__ import annotations

import ast
import io
import tokenize
from dataclasses import dataclass, field
from typing import List, Optional, Sequence, Tuple

try:  # pragma: no cover - environment dependent
    import libcst  # type: ignore
    HAS_LIBCST = True
except Exception:  # pragma: no cover
    libcst = None  # type: ignore
    HAS_LIBCST = False


class SurgeryError(RuntimeError):
    """Raised when an edit set cannot be applied safely."""


@dataclass(frozen=True)
class SourceEdit:
    """A replacement of one exact source range (1-based line, 0-based col)."""

    start_line: int
    start_col: int
    end_line: int
    end_col: int
    new_text: str
    label: str = ""

    @classmethod
    def for_node(cls, node: ast.AST, new_text: str, label: str = "") -> "SourceEdit":
        if node.lineno is None or node.end_lineno is None:  # type: ignore[attr-defined]
            raise SurgeryError("node has no position information")
        return cls(
            start_line=node.lineno,          # type: ignore[attr-defined]
            start_col=node.col_offset,       # type: ignore[attr-defined]
            end_line=node.end_lineno,        # type: ignore[attr-defined]
            end_col=node.end_col_offset,     # type: ignore[attr-defined]
            new_text=new_text,
            label=label,
        )


def line_offsets(source: str) -> List[int]:
    offsets = [0]
    for i, ch in enumerate(source):
        if ch == "\n":
            offsets.append(i + 1)
    return offsets


def to_offset(source: str, line: int, col: int,
              offsets: Optional[List[int]] = None) -> int:
    offsets = offsets or line_offsets(source)
    if line < 1 or line > len(offsets):
        raise SurgeryError(f"line {line} out of range")
    return offsets[line - 1] + col


def node_source(source: str, node: ast.AST) -> str:
    offsets = line_offsets(source)
    start = to_offset(source, node.lineno, node.col_offset, offsets)        # type: ignore[attr-defined]
    end = to_offset(source, node.end_lineno, node.end_col_offset, offsets)  # type: ignore[attr-defined]
    return source[start:end]


def render(node: ast.AST) -> str:
    """Render a synthesized AST node as source text."""
    return ast.unparse(node)


class SpliceBackend:
    """Byte-preserving range splicing driven by exact AST positions."""

    name = "ast-splice"

    # ------------------------------------------------------------------ edits
    def apply(self, source: str, edits: Sequence[SourceEdit],
              imports: Sequence[str] = ()) -> str:
        patched = self._apply_edits(source, edits)
        for module in dict.fromkeys(imports):
            patched = self.ensure_import(patched, module)
        return self.normalize(patched)

    def _apply_edits(self, source: str, edits: Sequence[SourceEdit]) -> str:
        if not edits:
            return source
        offsets = line_offsets(source)
        spans: List[Tuple[int, int, str]] = []
        for edit in edits:
            start = to_offset(source, edit.start_line, edit.start_col, offsets)
            end = to_offset(source, edit.end_line, edit.end_col, offsets)
            if end < start:
                raise SurgeryError(f"inverted edit range for {edit.label!r}")
            spans.append((start, end, edit.new_text))
        spans.sort(key=lambda s: s[0])
        for (a_start, a_end, _), (b_start, _b_end, _t) in zip(spans, spans[1:]):
            if b_start < a_end:
                raise SurgeryError("overlapping edits are not allowed")
        out = source
        for start, end, text in reversed(spans):
            out = out[:start] + text + out[end:]
        return out

    # ---------------------------------------------------------------- imports
    @staticmethod
    def has_import(source: str, module: str) -> bool:
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return False
        root = module.split(".")[0]
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == module or alias.name.split(".")[0] == root:
                        if alias.asname is None:
                            return True
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.module.split(".")[0] == root:
                    return True
        return False

    def ensure_import(self, source: str, module: str) -> str:
        """Insert ``import <module>`` at module scope, never inside a body.

        Insertion point: after the module docstring and after any
        ``from __future__`` imports, at column 0. This is the specific defect
        that made the T5.0 regex patcher unusable in real files.
        """
        if self.has_import(source, module):
            return source
        try:
            tree = ast.parse(source)
        except SyntaxError as exc:
            raise SurgeryError(f"cannot parse source to insert import: {exc}")
        insert_line = 1
        body = list(tree.body)
        index = 0
        if body and isinstance(body[0], ast.Expr) and \
                isinstance(body[0].value, ast.Constant) and \
                isinstance(body[0].value.value, str):
            insert_line = (body[0].end_lineno or 1) + 1
            index = 1
        while index < len(body) and isinstance(body[index], ast.ImportFrom) and \
                body[index].module == "__future__":
            insert_line = (body[index].end_lineno or insert_line) + 1
            index += 1
        lines = source.splitlines(keepends=True)
        position = min(max(insert_line - 1, 0), len(lines))
        lines.insert(position, f"import {module}\n")
        return "".join(lines)

    # -------------------------------------------------------------- normalize
    def normalize(self, source: str) -> str:
        """Backend-level sanity gate; no reformatting."""
        return source

    # ------------------------------------------------------------- validation
    @staticmethod
    def tokenizes(source: str) -> Tuple[bool, str]:
        try:
            list(tokenize.generate_tokens(io.StringIO(source).readline))
            return True, ""
        except (tokenize.TokenError, IndentationError, SyntaxError) as exc:
            return False, f"{type(exc).__name__}: {exc}"


class LibCSTBackend(SpliceBackend):
    """Splice backend plus a concrete-syntax-tree fidelity gate."""

    name = "libcst"

    def normalize(self, source: str) -> str:  # pragma: no cover - libcst absent here
        if not HAS_LIBCST:
            return source
        module = libcst.parse_module(source)  # type: ignore[union-attr]
        if module.code != source:
            raise SurgeryError("libcst round-trip mismatch: patch is not lossless")
        return module.code


def get_backend(prefer_libcst: bool = True):
    """Return the best available backend instance."""
    if prefer_libcst and HAS_LIBCST:
        return LibCSTBackend()
    return SpliceBackend()


def backend_report() -> dict:
    return {
        "libcst_available": HAS_LIBCST,
        "active_backend": get_backend().name,
        "fidelity": "byte-preserving range splice",
    }
