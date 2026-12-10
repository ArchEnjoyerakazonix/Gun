# Security policy

This is research software. Review findings and proposed patches before relying
on them. Static analysis does not establish the absence of vulnerabilities.

## Reporting

Do not publish credentials, private source code, or details of an unpatched
vulnerability in an issue. Use GitHub's private vulnerability reporting on the
published repository when available. If it is unavailable, open an issue asking
for a private contact method without including vulnerability details.

Include the version, a minimal synthetic reproducer, expected and actual
behavior, and the relevant threat boundary. Never include a live secret.

## Execution and privacy boundaries

Ordinary scans parse source without running the target application. LLM triage
is opt-in and sends source excerpts to an external service. Dynamic verification
and remediation have different execution boundaries; read docs/limitations.md.
Keep network access disabled for isolated proof execution unless required and
explicitly configured. Generated proof scripts must be reviewed before execution.

Only the currently maintained source revision receives fixes. No long-term
support or response-time commitment is offered.
