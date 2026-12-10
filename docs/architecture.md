# Architecture

The distribution exposes one package, security_auditor. CLI scanning is in
scan.py; __main__.py and console scripts delegate to the same main function.
The separate cli.py implements source-corpus evaluation. tui.py is an optional
Rich interface which invokes the scanner as a Python module.

analysis/ owns repository indexing, framework models, data-flow state,
interprocedural solving, caching, and report export. taint/ also retains the
legacy reference engine used by the compact benchmarks; it is not identical to
the current cross-module engine. Keep the engine identity in every comparison.

resources/ contains immutable YAML rules, policies, and synthesis recipes.
Fingerprinting includes model and policy content. Mutable advisory data lives
in a user-owned directory; scan caches live with the selected scan target.

remediation/ proposes AST changes and evaluates verification layers. dast/ and
harness/ provide opt-in proof generation and isolated execution. knowledge/,
normalization/, ingestion/, and mcp/ implement optional advisory workflows.
The MCP module is a knowledge interface, not a configured network service.

benchmarks/ and tools/ are source-checkout utilities; they are not installed as
runtime packages. Tests import the installed product rather than fabricating a
security_auditor namespace.
