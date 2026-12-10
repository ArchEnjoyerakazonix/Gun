# Usage

Run `gun --help` for all scanner options. A plain scan uses static analysis;
`--no-sca` makes the absence of advisory checks explicit. `--no-cache` avoids
persisting a scan cache. JSON and SARIF output use `-o FILE`.

`gun-tui` requires `pip install '.[tui]'`. It supports scan, deep scan, SARIF
export, target selection, and developer tests from a source checkout. Installed
wheels do not contain the developer test suite.

Environment variables:

| Variable | Purpose |
| --- | --- |
| SECURITY_AUDITOR_DB | Explicit advisory SQLite database |
| SECURITY_AUDITOR_DATA_DIR | Mutable advisory-data directory |
| SECURITY_AUDITOR_POLICY | Legacy reference-engine policy override |
| GUN_CORPORA_DIR | Root containing v1, v2, v21, v22, cve corpora |
| GUN_PROJECT_ROOT | Source checkout for development paths |
| XDG_DATA_HOME / XDG_STATE_HOME | User data / TUI state base directories |

Create advisory data explicitly with the ingestion modules; no snapshot is
installed automatically. To initialize an empty schema:

```bash
python -m tools.ingestion.init_database
```

LLM triage uses ANTHROPIC_API_KEY, GEMINI_API_KEY/GOOGLE_API_KEY, or
OPENAI_API_KEY/OPENCODE_API_KEY. Merely defining a key does not enable scan
triage: `--triage-llm` is also required. The selected service receives source
context. Key values must never be committed.

Patch generation and dynamic verification are advanced features. Check the
available isolation backend and review proposals before enabling execution or
applying patches. The text, JSON, and SARIF report paths do not all provide the
same remediation workflow; consult `gun --help` and review outputs.
