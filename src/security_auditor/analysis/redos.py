"""Static catastrophic-backtracking (ReDoS) detector for regex literals (CWE-1333)."""

from __future__ import annotations

from typing import Optional

_MAX_REGEX_LENGTH = 2000


def _read_brace_quantifier(pattern: str, idx: int) -> Optional[tuple[int, bool, bool]]:
    """Parse ``{m}``, ``{m,}``, or ``{m,n}`` at *idx*.

    Returns ``(next_idx, is_unbounded, is_multi)`` or ``None`` if not a valid quantifier.
    """
    n = len(pattern)
    if idx >= n or pattern[idx] != "{":
        return None
    j = idx + 1
    while j < n and pattern[j].isdigit():
        j += 1
    if j == idx + 1 or j >= n:
        return None
    if pattern[j] == "}":
        val = int(pattern[idx + 1 : j])
        return j + 1, False, val >= 2
    if pattern[j] != ",":
        return None
    comma_idx = j
    j += 1
    while j < n and pattern[j].isdigit():
        j += 1
    if j >= n or pattern[j] != "}":
        return None
    if j == comma_idx + 1:
        return j + 1, True, True
    upper = int(pattern[comma_idx + 1 : j])
    return j + 1, False, upper >= 2


def _read_quantifier(pattern: str, idx: int) -> tuple[int, bool, bool]:
    """Consume an optional regex quantifier starting at *idx*.

    Returns ``(next_idx, is_unbounded, is_multi)``.
    """
    n = len(pattern)
    if idx >= n:
        return idx, False, False
    ch = pattern[idx]
    if ch in ("*", "+"):
        nxt = idx + 1
        if nxt < n and pattern[nxt] in ("?", "+"):
            nxt += 1
        return nxt, True, True
    if ch == "?":
        nxt = idx + 1
        if nxt < n and pattern[nxt] in ("?", "+"):
            nxt += 1
        return nxt, False, False
    if ch == "{":
        brace = _read_brace_quantifier(pattern, idx)
        if brace is not None:
            nxt, is_unbounded, is_multi = brace
            if nxt < n and pattern[nxt] in ("?", "+"):
                nxt += 1
            return nxt, is_unbounded, is_multi
    return idx, False, False


def is_catastrophic_regex(pattern: str) -> bool:
    """Return True if *pattern* exhibits star-height >= 2 (nested quantifiers)."""
    if not isinstance(pattern, str) or not pattern or len(pattern) > _MAX_REGEX_LENGTH:
        return False

    stack: list[bool] = [False]
    i = 0
    n = len(pattern)

    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            nxt, is_unbounded, _ = _read_quantifier(pattern, i)
            if is_unbounded:
                stack[-1] = True
            i = nxt
            continue

        if ch == "[":
            i += 1
            if i < n and pattern[i] == "^":
                i += 1
            if i < n and pattern[i] == "]":
                i += 1
            while i < n and pattern[i] != "]":
                if pattern[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    i += 1
            if i < n:
                i += 1
            nxt, is_unbounded, _ = _read_quantifier(pattern, i)
            if is_unbounded:
                stack[-1] = True
            i = nxt
            continue

        if ch == "(":
            stack.append(False)
            i += 1
            continue

        if ch == ")":
            inner_unbounded = stack.pop() if len(stack) > 1 else False
            i += 1
            nxt, outer_unbounded, outer_multi = _read_quantifier(pattern, i)
            if inner_unbounded and (outer_unbounded or outer_multi):
                return True
            if inner_unbounded or outer_unbounded:
                stack[-1] = True
            i = nxt
            continue

        i += 1
        nxt, is_unbounded, _ = _read_quantifier(pattern, i)
        if is_unbounded:
            stack[-1] = True
        i = nxt

    return False
