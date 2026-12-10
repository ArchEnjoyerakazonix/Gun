#!/usr/bin/env python3
"""
lint_walkthrough.py (v2 — Proximity + Entity-Bound Evidence Gate)

Fixes over v1
--------------
v1 bugs this version closes:

1. TOKEN SOURCE POLLUTION
   v1 collected trigger tokens from *every* fenced code block in the
   document, including pasted source code (```python). A string literal
   like `"PATCH_REJECTED"` inside a `return {...}` statement silently
   "unlocked" that word for the entire rest of the document — no real
   execution required anywhere.
   FIX: only fenced blocks tagged as an output/evidence language
   (```text, ```output, ```bash-result, ```console) are scanned for
   evidence tokens. Source-code blocks (```python, ```cpp, ```json, ```bash
   as a command-only block, etc.) are never treated as evidence, no matter
   what strings they contain.

2. NO ENTITY BINDING (bag-of-tokens)
   v1 asked "does MISMATCH appear ANYWHERE in ANY code block in the whole
   file?" — so evidence for CVE-A could silently justify a claim about
   CVE-B. FIX: if the claim line carries an identifier (CVE-YYYY-NNNNN or
   ADV-NN), the matching evidence block must (a) be within a configurable
   line-distance window of the claim, AND (b) itself contain that same
   identifier, not just the bare trigger word.

3. BLANKET STATUS: EXEMPTION
   v1 exempted any line containing the substring "STATUS:" from checking,
   regardless of what came after it — so "STATUS: VERIFIED, all good" was
   a free pass for the word VERIFIED. FIX: STATUS: is only a valid
   exemption when followed by one of a fixed, closed set of phrases. Any
   other use of "STATUS:" does NOT exempt the line — trigger words on it
   are checked normally.

Usage
-----
    python3 lint_walkthrough.py walkthrough.md
    python3 lint_walkthrough.py walkthrough.md --window 15
"""

import argparse
import re
import sys
from dataclasses import dataclass, field

TRIGGER_PATTERN = re.compile(
    r'\b(VERIFIED|DETECTED|CONFIRMED|PASSED|MISMATCH|BLOCKED[A-Z_]*|'
    r'REJECTED|PATCH_REJECTED|PATCH_ACCEPTED|FULLY_VERIFIED)\b'
)

# Language tags that count as EVIDENCE (real captured output).
# Everything else (python, cpp, json, yaml, a bare ``` with no tag, etc.)
# is treated as source/other and is NEVER scanned for evidence tokens.
EVIDENCE_LANGS = {"text", "output", "bash-result", "console"}

IDENTIFIER_PATTERN = re.compile(r'\b(CVE-\d{4}-\d{4,7}|ADV-\d+)\b')

# The ONLY strings allowed to follow "STATUS:" and still count as an
# exemption. Match is case-sensitive and must be the whole remainder of
# the line after optional whitespace.
ALLOWED_STATUS_VALUES = {
    "PENDING INPUT",
    "NOT YET RUN",
    "CLAIMED, UNVERIFIED",
}

# STATUS: <value>   — optionally followed by " — free text" / " (free text)"
STATUS_LINE_PATTERN = re.compile(
    r'STATUS:\s*([A-Z][A-Z ,]*?)(?:\s*[—\-–(].*)?\s*$'
)


@dataclass
class CodeBlock:
    start_line: int          # line number of opening ```
    end_line: int             # line number of closing ```
    lang: str                 # language tag, "" if untagged
    content: str               # raw text inside the block
    tokens: set = field(default_factory=set)
    identifiers: set = field(default_factory=set)
    is_evidence: bool = False


def parse_blocks(lines: list[str]) -> list[CodeBlock]:
    blocks = []
    in_block = False
    start = None
    lang = ""
    buf = []
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("```"):
            if not in_block:
                in_block = True
                start = i
                lang = stripped[3:].strip().lower()
                buf = []
            else:
                content = "\n".join(buf)
                blocks.append(CodeBlock(start_line=start, end_line=i, lang=lang, content=content))
                in_block = False
        elif in_block:
            buf.append(line)
    return blocks


def annotate_blocks(blocks: list[CodeBlock]) -> None:
    for b in blocks:
        b.is_evidence = b.lang in EVIDENCE_LANGS
        if not b.is_evidence:
            continue  # never index tokens/identifiers from non-evidence blocks
        for tok in TRIGGER_PATTERN.findall(b.content):
            b.tokens.add(tok)
        for ident in IDENTIFIER_PATTERN.findall(b.content):
            b.identifiers.add(ident)


def check_status_line(line: str) -> tuple[bool, bool]:
    """
    Returns (has_status_tag, is_valid_exemption).
    has_status_tag: line contains "STATUS:" at all.
    is_valid_exemption: it's STATUS: followed by one of the allowed values.
    """
    if "STATUS:" not in line:
        return False, False
    m = STATUS_LINE_PATTERN.search(line)
    if not m:
        return True, False
    value = m.group(1).strip()
    return True, value in ALLOWED_STATUS_VALUES


def line_in_window(target_line: int, block: CodeBlock, window: int) -> bool:
    if block.start_line <= target_line <= block.end_line:
        return True
    dist = min(abs(target_line - block.start_line), abs(target_line - block.end_line))
    return dist <= window


def lint_walkthrough(filepath: str, window: int = 15) -> bool:
    with open(filepath, "r") as f:
        content = f.read()
    lines = content.split("\n")

    blocks = parse_blocks(lines)
    annotate_blocks(blocks)
    evidence_blocks = [b for b in blocks if b.is_evidence]

    fenced_line_ranges = [(b.start_line, b.end_line) for b in blocks]

    def inside_any_block(line_no: int) -> bool:
        return any(s <= line_no <= e for s, e in fenced_line_ranges)

    violations = []
    invalid_status_uses = []

    for i, line in enumerate(lines, 1):
        if inside_any_block(i):
            continue

        has_status, valid_exemption = check_status_line(line)

        matches = list(TRIGGER_PATTERN.finditer(line))
        if not matches:
            if has_status and not valid_exemption:
                invalid_status_uses.append((i, line))
            continue

        if has_status and valid_exemption:
            continue

        if has_status and not valid_exemption:
            invalid_status_uses.append((i, line))

        claim_identifiers = set(IDENTIFIER_PATTERN.findall(line))

        for m in matches:
            token = m.group(1)
            satisfied = False
            for b in evidence_blocks:
                if not line_in_window(i, b, window):
                    continue
                if token not in b.tokens:
                    continue
                if claim_identifiers and not (claim_identifiers & b.identifiers):
                    continue
                satisfied = True
                break
            if not satisfied:
                reason = (
                    "no matching identifier in nearby evidence block"
                    if claim_identifiers else
                    "no evidence block with this token within window"
                )
                violations.append((i, token, line.strip(), reason))

    ok = not violations and not invalid_status_uses

    if invalid_status_uses:
        print(f"⚠️  INVALID STATUS USAGE ({len(invalid_status_uses)}) — "
              f"'STATUS:' must be followed by exactly one of {sorted(ALLOWED_STATUS_VALUES)}:")
        for line_no, line in invalid_status_uses:
            print(f"  Line {line_no}: {line.strip()}")
        print()

    if violations:
        print(f"❌ LINT FAILURE: {filepath} contains {len(violations)} unbacked assertion(s):")
        for line_no, token, line, reason in violations:
            print(f"  Line {line_no} [Token '{token}': {reason}]: {line}")
        return False

    if invalid_status_uses:
        return False

    print(f"✅ LINT SUCCESS: {filepath} satisfies Proximity + Entity-Bound Evidence Gate!")
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("filepath")
    parser.add_argument("--window", type=int, default=15,
                         help="Max line distance between a claim and its backing evidence block")
    args = parser.parse_args()
    sys.exit(0 if lint_walkthrough(args.filepath, args.window) else 1)


if __name__ == "__main__":
    main()
