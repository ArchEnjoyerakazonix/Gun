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

GUN is developed against labeled vulnerable **and safe** examples. We measure
both missed vulnerabilities and false alarms: a useful security tool needs to
find dangerous paths without treating every use of a sensitive API as a proven
exploit. Results below describe specific test sets and configurations, not a
promise of coverage on a new repository.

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
A fresh, held-out corpus and archived inputs, tool versions, settings, and raw
outputs are needed for a current, independently reproducible comparison.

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
