# Benchmarks

The compact corpora comprise v1 (50), v2 (30), v21 (20), v22 (100), and cve (10):
210 cases total. Positive and negative labels are evaluated separately. The T60
polygon is an additional fixture set and is not part of that denominator.

Run from the checkout after installation:

```bash
python -m benchmarks.runners.evaluate --output benchmarks/results/reference.json
```

The default is the legacy reference engine, matching the historical compact
corpus comparison. Use `--engine cross-module` to evaluate the current engine.
The report records per-corpus confusion matrices, metrics, Python version,
engine identity, and a digest of the corpus. Historical scores are not a claim
about unseen applications. The CVE fixtures are simplified and do not prove
upstream line accuracy. Historical holdout names are retained for continuity.

The optional real-world runner can run synthetic framework fixtures offline:

```bash
python -m benchmarks.runners.real_world --offline --quiet
```

External comparisons require `--external-baselines`, separately installed tools, and explicit inputs.
No copied Semgrep rule snapshot or raw scanner baseline is bundled. Use
SEMGREP_RULESET, BANDIT_BIN, SEMGREP_BIN, CODEQL_SUITE, and CODEQL_SEARCH_PATH
for local configuration. Synthetic-fixture results are not findings about the
referenced upstream projects.
