# GUN

Python security analysis with reproducible benchmarks.

GUN follows source-to-sink data flow across Python modules, applies declarative
framework models, and produces text, JSON, or SARIF reports. Findings distinguish
observed taint flow, conditional assumptions, and heuristic candidates. They
require review; a finding is not automatically a confirmed vulnerability.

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
