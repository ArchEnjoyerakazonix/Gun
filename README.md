# GUN

**Security analysis for Python repositories and AI libraries.**

GUN follows source-to-sink data flow across Python modules, applies declarative
framework models, and produces text, JSON, or SARIF reports. Findings distinguish
observed taint flow, conditional assumptions, and heuristic candidates. They
require review; a finding is not automatically a confirmed vulnerability.
It is designed to help developers find security-sensitive flows in application
and library code, including AI and machine-learning workflows such as model
loading and deserialization. It also models common Python web frameworks and
exports findings for local review or CI.

## Benchmarks and comparison

On OWASP BenchmarkPython, GUN found **189 of 452** labeled vulnerabilities.
Bandit found 108 and Semgrep CE found 71. The trade-off was review volume.
GUN flagged 102 safe examples, compared with 25 for Bandit and 73 for Semgrep.

### F1 by benchmark

F1 is the harmonic mean of precision and recall. Each row uses the pooled
counts for that benchmark. Compare tools within a row because the datasets
use different matching rules.

| Benchmark and GUN configuration | GUN | Bandit | Semgrep CE |
| --- | ---: | ---: | ---: |
| [OWASP BenchmarkPython](#owasp-benchmarkpython), all tiers | 50.87% | 36.92% | 23.83% |
| [RealVuln](#realvuln), default inputs, all tiers | 39.65% | 20.48% | 30.63% |
| [RealVuln](#realvuln), assumed inputs, all tiers | 64.21% | 20.48% | 30.63% |
| [Compact](#reproducible-compact-corpus), cross-module | 94.89% | 54.43% | 60.56% |

All comparisons use Bandit 1.9.4. Semgrep CE ran with the Python community
rules on 1.189.0 for OWASP and RealVuln and 1.174.0 for Compact. We used
examples from all three sets during development. These results measure
progress on known cases. They cannot establish performance on unseen
repositories or AI libraries.

### OWASP BenchmarkPython

On **2026-12-16**, all three tools scanned all 1,230 generated Flask cases
in [OWASP BenchmarkPython](https://github.com/OWASP-Benchmark/BenchmarkPython).
GUN completed the full-directory analysis with caching and SCA disabled.
The scorer excluded no cases.

| Tool and configuration | TP | FP | TN | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| GUN, all tiers | 189 | 102 | 676 | 263 | 64.95% | 41.81% | 50.87% |
| GUN, strict | 116 | 102 | 676 | 336 | 53.21% | 25.66% | 34.63% |
| Bandit | 108 | 25 | 753 | 344 | 81.20% | 23.89% | 36.92% |
| Semgrep CE | 71 | 73 | 705 | 381 | 49.31% | 15.71% | 23.83% |

We counted a file once if a warning matched its exact CWE label. Warnings
with missing or different CWE metadata did not count. This project-specific
method differs from the official OWASP scorecard.

Compared with the [December 14 run](benchmarks/results/owasp-python-configparser-2026-12-14.json),
GUN's all-tier F1 rose from **29.09% to 50.87%**. Weak hashing accounted for
71 of the 101 additional true positives. XPath accounted for 27 of the 37
additional false positives. Bandit retained the highest precision.

[Full results, tool versions and source hashes](benchmarks/results/owasp-python-2026-12-16.json)
· [Scoring and reproduction instructions](docs/owasp-python-comparison.md)

### RealVuln

[RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark) covers 173 labeled
vulnerabilities and 30 labeled safe cases across vulnpy, VAmPI and PyGoat.
The two GUN input modes use the same labels. The optional
`--assume-params-tainted` flag treats function parameters as potentially
untrusted. It raised recall from **26.01% to 50.29%** across all tiers.

| Tool and configuration | TP | FP | TN | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| GUN, default inputs, all tiers | 45 | 9 | 30 | 128 | 83.33% | 26.01% | 39.65% |
| GUN, assumed inputs, all tiers | 87 | 11 | 29 | 86 | 88.78% | 50.29% | 64.21% |
| GUN, strict, either input mode | 16 | 1 | 30 | 157 | 94.12% | 9.25% | 16.84% |
| Bandit | 34 | 125 | 30 | 139 | 21.38% | 19.65% | 20.48% |
| Semgrep CE | 49 | 98 | 29 | 124 | 33.33% | 28.32% | 30.63% |

The matcher accepts specified CWE and file combinations within ±10 lines.
It counts both warnings on labeled safe cases and unmatched findings as FP.
Of GUN's 11 FP with assumed inputs, one matched a safe case and ten were
unmatched. Incomplete labels can therefore affect measured precision.

GUN counts come from the Stage B run summary. The raw Stage B reports are
unavailable. Bandit and Semgrep counts come from the archived December 14
comparison. The linked reports document earlier GUN revisions.

[Matching method and historical results](docs/realvuln-comparison.md)
· [Earlier paired run](benchmarks/results/realvuln-parameter-assumption-2026-12-14.json)
· [Convergence fix](benchmarks/results/realvuln-python-after-convergence-2026-12-14.json)
· [Original run](benchmarks/results/realvuln-python-2026-12-14.json)

### Reproducible compact corpus

The source distribution includes five compact corpora with **210 cases**. The
current cross-module engine is evaluated against each case's expected outcome;
the results below are from the checked-in [cross-module report](benchmarks/results/cross-module.json).

| Corpus | Cases | True positives | False positives | True negatives | False negatives |
| --- | ---: | ---: | ---: | ---: | ---: |
| v1 | 50 | 27 | 3 | 20 | 0 |
| v2 | 30 | 13 | 3 | 14 | 0 |
| v21 | 20 | 10 | 1 | 9 | 0 |
| v22 | 100 | 10 | 0 | 90 | 0 |
| CVE-inspired examples | 10 | 5 | 0 | 5 | 0 |
| **Total** | **210** | **65** | **7** | **138** | **0** |

That is **90.3% precision** (65/72 reported positives) and **100% recall**
(65/65 labeled positives) on this corpus. These fixtures were used during GUN's
development; the CVE-inspired examples are simplified and are not verified
upstream vulnerability snapshots. These numbers do **not** establish real-world
recall or precision on unseen code.

To reproduce the current-engine results from a source checkout:

```bash
python -m pip install -e .
python -m benchmarks.runners.evaluate --engine cross-module --output /tmp/gun-benchmark.json
```

The report includes the engine, Python version, corpus digest, confusion matrix,
and per-corpus metrics. Without `--engine cross-module`, the evaluator uses the
legacy reference engine. See [benchmark methodology](docs/benchmarks.md) and
[data provenance](docs/data-provenance.md).

#### Exact CWE comparison on the compact fixtures

On 2026-12-14 we reran all three tools on the same 210 snippets. A file counts
as flagged only when at least one finding reports its labeled CWE. Multiple
matches count once. This differs from the evaluator above, which counts any
warning on a negative fixture. The GUN totals happen to agree under both rules.

| Tool and configuration | TP | FP | TN | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| GUN cross-module | 65 | 7 | 138 | 0 | 90.28% | 100.00% | 94.89% |
| Bandit 1.9.4 | 43 | 50 | 95 | 22 | 46.24% | 66.15% | 54.43% |
| Semgrep CE 1.174.0 | 43 | 34 | 111 | 22 | 55.84% | 66.15% | 60.56% |

These are development fixtures. GUN treats parameters as inputs for the ten
CVE-inspired snippets. All seven GUN false positives involve undefined custom
helpers. Semgrep reported 65 of 174 findings without CWE metadata, so those
could not match. See the [raw counts](benchmarks/results/compact-comparison.json).
The conditional assignment fix changed none of these totals. Its six separate
[regression cases](tests/regression/test_conditional_binding.py) covered three
misses and three false alarms before the fix.

With Bandit and Semgrep on PATH, point the runner at the Python directory of
[the pinned rules checkout](https://github.com/semgrep/semgrep-rules/tree/42b26ef1bb1f6335270e25cc27133deb16edd416/python).

```bash
python -m benchmarks.runners.compact_compare /path/to/semgrep-rules/python
```

### Historical comparison with other scanners

A project-run comparison dated **2026-09-05** evaluated GUN v2 at development
commit `230aaf6`, Semgrep 1.174.0, Bandit 1.9.4, and CodeQL 2.26.4 against a
24-case corpus based on published Python CVEs. Under its strict scoring rule,
a finding counted when it matched the labeled function and CWE family:

| Tool and configuration | Matched labeled cases |
| --- | ---: |
| GUN v2, historical development build | 6 / 24 |
| Semgrep, `p/python` + `p/security-audit` | 3 / 24 |
| Bandit 1.9.4 | 2 / 24 |
| CodeQL, `python-security-extended.qls` | 1 / 23 analyzed |

The CodeQL database build failed for one of the 24 cases. CodeQL analyzed each
available repository and results were filtered to the labeled file; the GUN
harness analyzed single files. These differences matter when interpreting the
comparison. All tools missed cases, including GUN: **6/24 is 25% recall on this
historical set**.

This is **historical project-run evidence, not an independent head-to-head
validation of the current release**. GUN was adjusted using cases from this
corpus, the original raw source snapshots and scanner outputs are not included
in this public repository, and the experiment has not been reproduced from this
checkout. It cannot establish that GUN is generally better than these tools or
represent every configuration of them. The repository includes runners for
new comparisons; see [how to configure external baselines](docs/benchmarks.md).
The original raw outputs are needed to independently reproduce that historical
experiment. The newer external comparison above uses a separate public corpus;
it is not established to be held out from earlier development.

### Why consider GUN?

GUN focuses on tracing data across Python modules and modeling security-relevant
framework and AI-library operations. Its evidence tiers separate traced flows,
conditional findings, and audit candidates, while JSON and SARIF make findings
available to existing review workflows. Those are reasons to **try it on your
own code and compare its findings**, including alongside other scanners; the
benchmarks above are not a reason to assume one tool catches everything.

## Install

Requires Python 3.10 or later. Linux is the primary development platform.
Install from the public repository (no PyPI release is implied):

```bash
git clone https://github.com/ArchEnjoyerakazonix/Gun.git
cd Gun
python -m venv .venv
source .venv/bin/activate
python -m pip install .
gun --help
```

On Windows, use PowerShell with a standard Python installation (WSL is not
required):

```powershell
git clone https://github.com/ArchEnjoyerakazonix/Gun.git
cd Gun
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\gun.exe --help
.\.venv\Scripts\gun.exe examples\vulnerable_app.py --no-sca --no-cache
```

Windows static scanning is covered by a dedicated smoke test, but the isolated
dynamic verification and proof execution features require POSIX sandbox limits
and refuse to run on Windows. See [limitations](docs/limitations.md).

For the optional terminal interface:

```bash
python -m pip install '.[tui]'
gun-tui
```

## Web dashboard

The dashboard is included in the same installation. Start it with:

```bash
gun-dashboard
```

Open http://127.0.0.1:8765/ and choose a Python file or project folder.
The server only listens on this computer. Scans run locally without dependency
checks or cache; the interface supports cancellation and JSON/SARIF export.
The folder chooser uses `zenity` on Linux and Windows PowerShell on Windows;
if unavailable, enter an absolute path instead. Use `gun-dashboard --port 8766`
to select another port. Windows static scanning and the dashboard server have
CI smoke coverage; the Windows file dialogs still need a manual test.

In the Windows virtual environment created above, start it with
`.\.venv\Scripts\gun-dashboard.exe`.

## Scan

Start with the included illustrative example:

```bash
gun examples/vulnerable_app.py --no-sca --no-cache
```

The example should report a CWE-78 command-injection finding and exit with
status 1. Then scan your own project, or save a machine-readable report:

```bash
gun path/to/project --no-sca --no-cache
gun path/to/project --no-sca --json -o findings.json
gun path/to/project --no-sca --sarif -o findings.sarif
python -m security_auditor path/to/project --no-sca
```

Exit codes: **0** no reported findings, **1** findings, **2** incomplete analysis
or a usage error. A zero exit code is not proof that a project is secure.
A standard scan reads source; it does not import the scanned application.
Patch verification and dynamic proof execution have separate execution
boundaries; see [limitations](docs/limitations.md).
`gun-cli` is an alias for `gun`. `gun-benchmark` is the source-corpus evaluator.

## Development and benchmarks

```bash
python -m pip install -e '.[dev]'
python -m pytest
python -m benchmarks.runners.evaluate --output benchmarks/results/reference.json
python -m build
python -m twine check dist/*
```

Run development and benchmark commands from the repository root. The evaluator
defaults to the legacy reference engine; add `--engine cross-module` to use
the current cross-module engine. The five compact corpora contain **210 cases**. See [benchmark methodology](docs/benchmarks.md)
and [data provenance](docs/data-provenance.md) for coverage, labeling, and limitations.
The corpus files are included in the source distribution, not the installed wheel.
Use `GUN_CORPORA_DIR` to locate a source corpus from another working directory.

## Optional capabilities

- Custom models: `--models-dir path/to/models`.
- Supply-chain analysis: requires a separately populated advisory database,
  configured through `SECURITY_AUDITOR_DB`. No database snapshot is bundled.
- LLM triage: `--triage-llm` explicitly sends source excerpts and finding context
  to the configured provider. Review the data policy before enabling it.
- Patch proposals: `--fix`; writing changes additionally requires `--apply`.
  Verification results do not establish semantic equivalence or complete safety.
- Native-code parsing: install `.[native]` for the optional tree-sitter frontend.
- Dynamic verification requires an explicitly enabled, available isolation backend.

## Project layout

`src/security_auditor/` contains the installed package and resources; `tests/`
contains unit, regression, integration, and packaging checks; `benchmarks/`
contains corpora and runners; `tools/` contains developer utilities.

Read [usage](docs/usage.md), [architecture](docs/architecture.md),
[limitations](docs/limitations.md), [contributing](CONTRIBUTING.md), and
[security reporting](SECURITY.md).

## License

MIT for project code. Dependencies retain their own licenses; see
[third-party notices](THIRD_PARTY_NOTICES.md). Raw upstream source snapshots,
private research reports, credentials, and working databases are not distributed.
