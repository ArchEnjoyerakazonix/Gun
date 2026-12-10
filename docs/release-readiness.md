# Publication preparation

This repository is prepared as a fresh snapshot with a new Git history.
The old private repository is separate. No public release is implied.

## Included

- A src/security_auditor package with immutable model, policy, and recipe data.
- CLI, CLI alias, optional Rich terminal interface, and corpus evaluator.
- Unit, regression, integration, and installed-distribution tests.
- Compact source corpora, engine-specific reproduction results, and file hashes.
- MIT license, third-party boundaries, security policy, and contribution guide.
- Read-only-permission CI workflows, pinned GitHub Actions, secret checks,
  dependency checks, and installation tests for wheel and source distributions.

## Excluded

Old Git objects and branches; agent work logs and prompts; bounty reports and
target lists; repomix dumps; raw scanner output; advisory and Exploit-DB snapshots;
raw upstream CVE source files; copied third-party Semgrep rules; build caches.
The only scanner exception is an inline annotation on a synthetic unsigned JWT
probe (alg=none). It does not exempt any directory or class of real credentials.

## Validation scope

Local Linux checks cover the full test suite on Python 3.10, 3.12, and 3.14;
the separate validation record contains the exact results. Four inherited
expected failures remain documented in limitations.md. Three external-tool
execution checks are opt-in; older interpreters also skip unsupported syntax.
Wheel checks run outside the source checkout and include model loading, a real
source-to-sink scan, SARIF output, entry points, and a missing-corpus error.
The source archive is also installed into an independent environment.
Secret scanning reports no findings after the single synthetic-probe annotation.
Dependency auditing covers currently resolved default runtime dependencies.

## Before changing visibility

Confirm GitHub branch protection and private vulnerability reporting availability,
review third-party provenance, and verify the latest CI and Security workflows.
The workflows contain no publishing jobs or write-scoped repository permissions.

A credential-shaped SonarQube default existed in the old development runner.
It is absent here. If that value was ever used for access, revoke it at its
service; creating a clean source tree does not revoke historical credentials.
