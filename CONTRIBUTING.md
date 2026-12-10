# Contributing

Use Python 3.10+ and an isolated virtual environment:

```bash
python -m pip install -e '.[dev]'
python -m pytest
python -m benchmarks.runners.evaluate --output benchmarks/results/reference.json
python -m build
python -m twine check dist/*
```

Tests analyze intentionally vulnerable snippets as data. Do not execute fixture
programs directly. Keep regression tests under tests/regression, core checks
under tests/unit, and end-to-end checks under tests/integration. Packaging checks
must also run against an installed wheel from outside the checkout.

For model changes, add positive and negative fixtures, explain the trust
boundary, and report false positives and false negatives separately. Preserve
strict, conditional, and audit evidence tiers. Do not describe a heuristic as a
confirmed exploit. Record which engine produced a benchmark result.

Do not commit credentials, research reports about third parties, raw downloaded
source, agent handoffs, large data snapshots, or generated scan output. Benchmark
results may be committed only with their command, environment, and source digest.
All contributed material needs an identified origin and compatible license.

External scanner and network-backed comparisons are developer utilities and are
not prerequisites for the offline core test suite. Explicitly enable them with
GUN_RUN_EXTERNAL_TESTS=1 and provide SEMGREP_RULESET when required. The offline
suite does not launch locally installed external SAST tools automatically.
