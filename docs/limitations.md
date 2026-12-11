# Limitations

- Python reflection, dynamic imports, framework conventions, native extensions,
  and incomplete type information limit static coverage.
- Strict findings, conditional findings, and audit candidates represent different
  evidence strengths. None is a substitute for validating the threat boundary.
- The legacy reference-engine corpus score does not measure the current engine
  on arbitrary real applications. The compact corpora were used during development;
  their historical holdout names do not establish an untouched independent test set.
- CVE-labeled snippets are simplified examples. This distribution excludes raw
  verified-source snapshots, so it does not claim verified historical CVE line accuracy.
- Supply-chain checks require a configured database. An absent database does not
  mean dependencies are free of known vulnerabilities.
- LLM triage is optional, nondeterministic, and transmits source context externally.
- Patch verification is bounded and may skip layers when isolation prerequisites
  are absent. Passing checks does not prove semantic equivalence or complete safety.
- Dynamic proof execution is opt-in. Container isolation depends on runtime and
  policy; do not equate a generated proof with safe host execution.
- Linux has been checked locally with Python 3.10, 3.12, and 3.14. Windows static
  scanning has a separate smoke test; terminal behavior and the full test suite
  still require validation on a native Windows machine. Dynamic patch verification
  and proof execution are unavailable without POSIX sandbox limits and fail closed.
- Source syntax must be supported by the running interpreter. Python 3.10 cannot
  parse Python 3.11 exception-group syntax or Python 3.12 type-parameter syntax.
- If bubblewrap/prlimit are unavailable, the legacy execution profile uses only
  resource limits and does not confine filesystem or network access. Do not use
  that reduced profile to execute untrusted source; ordinary static scanning
  remains available.

## Existing expected failures

Four inherited tests explicitly track unresolved analysis limitations: branch
joins involving aliased dictionary stores can lose taint or combine mutually
exclusive effects (three tests in test_audit_patch_stage1.py), and the conservative
NoPruneTBAA mode retains a parameter-join false positive (test_t03_param_join_fp.py).
These expected failures remain visible; they have not been removed or presented
as fixed by the packaging work.
