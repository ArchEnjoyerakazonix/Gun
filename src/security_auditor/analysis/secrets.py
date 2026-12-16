"""AST-based hardcoded secret detection using high-confidence Gitleaks patterns.

Inspects ``ast.Constant`` string and bytes literals in parsed Python modules,
combining exact provider prefix/structure patterns with placeholder allowlists
and Shannon entropy gating for CWE-798 detection with minimal false positives.
"""

from __future__ import annotations

import ast
import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import List, Optional, Set, Tuple


@dataclass(frozen=True)
class SecretRule:
    """Declarative pattern and entropy gate for a hardcoded credential family."""

    rule_id: str
    pattern: re.Pattern[str]
    min_entropy: float = 3.0
    severity: str = "HIGH"


@dataclass(frozen=True)
class SecretMatch:
    """Redacted secret finding emitted by AST literal scanning."""

    rule_id: str
    severity: str
    line: int
    col: int
    end_line: int
    end_col: int
    snippet: str
    offset: int = 0
    token_digest: str = ""


_PLACEHOLDER_SUBSTRINGS: Tuple[str, ...] = (
    "example",
    "sample",
    "dummy",
    "placeholder",
    "your_",
    "your-",
    "changeme",
    "replace_me",
    "xxxxxxx",
    "00000000",
    "11111111",
    "12345678",
    "abcdefgh",
    "fake",
    "test_key",
    "testkey",
    "redacted",
    "insert_",
)

_PRIVATE_KEY_HEADER_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
)
_PRIVATE_KEY_FOOTER_RE = re.compile(
    r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
)

SECRET_RULES: Tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="aws-access-token",
        pattern=re.compile(r"\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b"),
        min_entropy=3.0,
    ),
    SecretRule(
        rule_id="github-pat",
        pattern=re.compile(r"\b(ghp_[0-9a-zA-Z]{36})\b"),
        min_entropy=3.0,
    ),
    SecretRule(
        rule_id="github-fine-grained-pat",
        pattern=re.compile(r"\b(github_pat_[0-9a-zA-Z_]{82})\b"),
        min_entropy=3.0,
    ),
    SecretRule(
        rule_id="gitlab-pat",
        pattern=re.compile(r"\b(glpat-[0-9a-zA-Z_\-]{20})\b"),
        min_entropy=3.0,
    ),
    SecretRule(
        rule_id="anthropic-api-key",
        pattern=re.compile(r"\b(sk-ant-api03-[a-zA-Z0-9_\-]{93}AA)\b"),
        min_entropy=3.0,
    ),
    SecretRule(
        rule_id="openai-api-key",
        pattern=re.compile(
            r"\b(sk-(?:proj|svcacct|admin)-(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})T3BlbkFJ(?:[A-Za-z0-9_-]{74}|[A-Za-z0-9_-]{58})|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})\b"
        ),
        min_entropy=3.0,
    ),
    SecretRule(
        rule_id="slack-bot-token",
        pattern=re.compile(r"\b(xox[bp]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24})\b"),
        min_entropy=3.0,
    ),
    SecretRule(
        rule_id="stripe-live-key",
        pattern=re.compile(r"\b((?:sk|rk)_live_[a-zA-Z0-9]{24,99})\b"),
        min_entropy=3.0,
    ),
    SecretRule(
        rule_id="gcp-api-key",
        pattern=re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
        min_entropy=3.5,
    ),
    SecretRule(
        rule_id="private-key",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]{64,}?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
        min_entropy=3.5,
    ),
)


def shannon_entropy(s: str) -> float:
    """Compute base-2 Shannon entropy in bits per character."""
    if not s:
        return 0.0
    length = len(s)
    counts = Counter(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_placeholder(token: str) -> bool:
    lowered = token.lower()
    return any(sub in lowered for sub in _PLACEHOLDER_SUBSTRINGS)


def _redact_secret(rule_id: str, token: str) -> str:
    if rule_id == "private-key":
        return "PRIVATE KEY [REDACTED]"
    if len(token) <= 10:
        return "[REDACTED]"
    return f"{token[:6]}...{token[-4:]}"


def _entropy_target(rule_id: str, token: str) -> str:
    if rule_id != "private-key":
        return token
    body = _PRIVATE_KEY_HEADER_RE.sub("", token, count=1)
    body = _PRIVATE_KEY_FOOTER_RE.sub("", body, count=1)
    return "".join(body.split())


_UNCLOSED_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[^\n'\"]*(?:\\n|[\r\n])?[^'\"]*"
)


def redact_secrets_in_text(text: str) -> str:
    """Mask any high-confidence hardcoded secrets inside an arbitrary code or report string."""
    if not text or len(text) < 16:
        return text
    out = text
    for rule in SECRET_RULES:
        def _repl(match: re.Match[str], r: SecretRule = rule) -> str:
            token = match.group(1) if match.lastindex else match.group(0)
            if _is_placeholder(token):
                return match.group(0)
            if shannon_entropy(_entropy_target(r.rule_id, token)) < r.min_entropy:
                return match.group(0)
            return match.group(0).replace(token, _redact_secret(r.rule_id, token), 1)

        out = rule.pattern.sub(_repl, out)
    if "PRIVATE KEY-----" in out:
        out = _UNCLOSED_PRIVATE_KEY_RE.sub(
            lambda m: m.group(0) if "[REDACTED]" in m.group(0) else "PRIVATE KEY [REDACTED]",
            out,
        )
    return out


def _resolve_match_line(node: ast.Constant, text: str, match_start: int,
                        token: str, source: Optional[str]) -> int:
    """Resolve physical source line for a regex match inside an ast.Constant."""
    line = int(getattr(node, "lineno", 1) or 1)
    end_line = int(getattr(node, "end_lineno", line) or line)
    if end_line <= line:
        return line
    if source:
        raw = ast.get_source_segment(source, node)
        if raw:
            needle = token.splitlines()[0] if "\n" in token else token
            if needle:
                occ_idx = text[:match_start].count(needle)
                pos = -1
                search_from = 0
                for _ in range(occ_idx + 1):
                    pos = raw.find(needle, search_from)
                    if pos < 0:
                        break
                    search_from = pos + len(needle)
                if pos >= 0:
                    return min(end_line, line + raw[:pos].count("\n"))
    return min(end_line, line + text[:match_start].count("\n"))


def scan_module_secrets(tree: ast.Module, source: Optional[str] = None) -> List[SecretMatch]:
    """Scan string and bytes constants in an AST module for high-confidence secrets."""
    matches: List[SecretMatch] = []
    seen: Set[Tuple[int, int, int, str]] = set()

    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant):
            continue
        val = node.value
        if isinstance(val, bytes):
            text = val.decode("utf-8", errors="ignore")
        elif isinstance(val, str):
            text = val
        else:
            continue
        if len(text) < 16:
            continue

        line = int(getattr(node, "lineno", 1) or 1)
        col = int(getattr(node, "col_offset", 0) or 0)
        end_line = int(getattr(node, "end_lineno", line) or line)
        end_col = int(getattr(node, "end_col_offset", col) or col)

        for rule in SECRET_RULES:
            for m in rule.pattern.finditer(text):
                token = m.group(1) if m.lastindex else m.group(0)
                if _is_placeholder(token):
                    continue
                if shannon_entropy(_entropy_target(rule.rule_id, token)) < rule.min_entropy:
                    continue
                match_line = _resolve_match_line(node, text, m.start(), token, source)
                dedup_key = (match_line, col, m.start(), rule.rule_id)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                token_digest = hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]
                matches.append(
                    SecretMatch(
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        line=match_line,
                        col=col,
                        end_line=end_line,
                        end_col=end_col,
                        snippet=_redact_secret(rule.rule_id, token),
                        offset=m.start(),
                        token_digest=token_digest,
                    )
                )

    matches.sort(key=lambda item: (item.line, item.col, item.offset, item.rule_id))
    return matches
