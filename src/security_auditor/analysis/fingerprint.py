"""Complete cache key over *every* semantic input to an analysis run.

The incremental cache used to be keyed by a hard-coded list of engine source
files plus ``policies/rules.yaml``.  Model packs -- which supply sinks, sources,
sanitizers, propagators and predicate guards through ``rules/models/`` and any
``--models-dir`` overlay -- were **not** part of the key, so editing a pack left
the cache valid and the analysis silently served stale results in both
directions:

* deleting a sink rule kept reporting the finding (false positive), and
* adding a sink rule did not produce the finding (false negative).

That is the worst possible defect class for a scanner: adding a detection rule
in CI appears to do nothing.  ``AnalysisFingerprint`` fixes it structurally by
enumerating the inputs as data instead of as a literal in one method, so a new
input is added in exactly one place and cannot be forgotten by a caller.

Design notes:

* Tree digests hash the *relative path* alongside the content, so renaming a
  pack invalidates even when the bytes are unchanged.
* A missing file contributes its own marker rather than being skipped, so
  "pack deleted" and "pack never existed" are distinguishable.
* ``models_schema.py`` and ``models_loader.py`` are included because they define
  how a pack is interpreted; a loader change alters analysis semantics exactly
  like an engine change does.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional, Sequence, Tuple

#: Engine sources whose content changes analysis semantics.
ENGINE_SOURCES: Tuple[str, ...] = (
    "engine.py",
    "values.py",
    "symbols.py",
    "policy.py",
    "frameworks.py",
    "types.py",
    "supplychain.py",
    # Interpretation layer for model packs: a loader/schema change re-reads
    # every pack differently even when no pack byte changed.
    "models_loader.py",
    "models_schema.py",
    "summaries.py",
)

#: Glob patterns for declarative model packs (kept in sync with
#: ``ModelRegistry.load_directory``, which accepts these three extensions).
MODEL_PATTERNS: Tuple[str, ...] = ("*.yaml", "*.yml", "*.json")

_MISSING = b"\x00<missing>\x00"


def _digest_bytes(data: bytes) -> str:
    return hashlib.blake2b(data, digest_size=20).hexdigest()


def _digest_files(paths: Iterable[Path]) -> str:
    """Digest an ordered sequence of files, recording absence explicitly."""
    h = hashlib.blake2b(digest_size=20)
    for path in paths:
        h.update(path.name.encode("utf-8"))
        h.update(b"\x00")
        try:
            h.update(path.read_bytes())
        except OSError:
            h.update(_MISSING)
        h.update(b"\x01")
    return h.hexdigest()


def _digest_tree(root: Optional[str],
                 patterns: Sequence[str] = MODEL_PATTERNS) -> str:
    """Digest every matching file under *root*, path-sensitively and sorted.

    Returns a stable marker when *root* is unset or absent so that "no models
    directory" is a distinct, reproducible state rather than an empty digest
    colliding with "directory present but empty".
    """
    if not root:
        return "unset"
    base = Path(root)
    if not base.is_dir():
        return "absent"
    collected = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for filename in sorted(filenames):
            if not any(Path(filename).match(pat) for pat in patterns):
                continue
            full = Path(dirpath) / filename
            try:
                rel = full.relative_to(base).as_posix()
            except ValueError:  # pragma: no cover - defensive
                rel = filename
            collected.append((rel, full))
    if not collected:
        return "empty"
    h = hashlib.blake2b(digest_size=20)
    for rel, full in sorted(collected):
        # Path participates in the digest so a rename invalidates the cache.
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        try:
            h.update(full.read_bytes())
        except OSError:
            h.update(_MISSING)
        h.update(b"\x01")
    return h.hexdigest()


def builtin_models_dir() -> str:
    """Absolute path of the built-in ``rules/models`` pack directory."""
    package_root = Path(__file__).resolve().parent.parent
    return str(package_root / "resources" / "rules" / "models")


def recipes_dir() -> str:
    """Absolute path of the library-recipe overlay directory."""
    package_root = Path(__file__).resolve().parent.parent
    return str(package_root / "resources" / "recipes")


def default_policy_path() -> str:
    package_root = Path(__file__).resolve().parent.parent
    return str(package_root / "resources" / "policies" / "rules.yaml")


@dataclass(frozen=True)
class AnalysisFingerprint:
    """Content digest of every input that can change an analysis verdict."""

    schema_version: int
    python_abi: Tuple[int, int]
    engine_digest: str
    policy_digest: str
    builtin_models_digest: str
    overlay_models_digest: str
    recipes_digest: str
    #: Flags that alter semantics without touching any file on disk.
    options_digest: str

    @classmethod
    def compute(cls, *,
                schema_version: int,
                policy_path: Optional[str] = None,
                models_dir: Optional[str] = None,
                assume_params_tainted: bool = False,
                disable_legacy_tables: bool = False,
                extra_options: Optional[dict] = None) -> "AnalysisFingerprint":
        analysis_root = Path(__file__).resolve().parent
        options = {
            "assume_params_tainted": bool(assume_params_tainted),
            "disable_legacy_tables": bool(disable_legacy_tables),
        }
        if extra_options:
            options.update({str(k): v for k, v in extra_options.items()})
        return cls(
            schema_version=int(schema_version),
            python_abi=(sys.version_info[0], sys.version_info[1]),
            engine_digest=_digest_files(
                analysis_root / name for name in ENGINE_SOURCES),
            policy_digest=_digest_files(
                [Path(policy_path or default_policy_path())]),
            builtin_models_digest=_digest_tree(builtin_models_dir()),
            overlay_models_digest=_digest_tree(models_dir),
            recipes_digest=_digest_tree(recipes_dir()),
            options_digest=_digest_bytes(
                json.dumps(options, sort_keys=True,
                           separators=(",", ":")).encode("utf-8")),
        )

    def cache_key(self) -> str:
        """Single opaque key suitable for storing next to cached results."""
        payload = json.dumps(dataclasses.asdict(self), sort_keys=True,
                             separators=(",", ":"), default=list)
        return _digest_bytes(payload.encode("utf-8"))

    def explain(self) -> dict:
        """Human-readable component breakdown, for cache-miss diagnostics."""
        return dict(dataclasses.asdict(self), cache_key=self.cache_key())
