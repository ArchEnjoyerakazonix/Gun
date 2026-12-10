# Third-party notices and data boundaries

GUN project code is distributed under the MIT license in LICENSE. Python
packages installed as dependencies remain separately licensed. The dependency
resolver installs those packages; their code is not vendored in this repository.

The cleaned source tree deliberately excludes the former upstream CVE source
snapshots (including Paramiko, Jinja, Salt, aiohttp, PyYAML, Aim, and IPython),
the Exploit-DB CSV, the advisory SQLite database, copied Semgrep rules, and raw
third-party scanner output. Their redistribution terms are not replaced by MIT.

CVE identifiers, upstream repository URLs, and commit identifiers in the
manifests are references. Compact benchmark snippets are illustrative project
fixtures, not verbatim verified upstream snapshots. Their labels do not prove
that the historical upstream vulnerability is faithfully reproduced.

The handwritten API stubs in tests/fixtures/library_stubs are test fixtures,
not an official or complete set of typings from the referenced libraries.

Developer utilities can download upstream material when explicitly invoked.
Downloaded material retains its upstream license and must remain outside the
committed source tree unless its provenance and license are separately reviewed.

## CWE material

This repository refers to the Common Weakness Enumeration and includes CWE
weakness names and descriptive text in src/security_auditor/ingestion/cwe/.
Copyright © 2006–2026 The MITRE Corporation. CWE is a trademark of MITRE.

CWE is free to use by any organization or individual for research, development,
and/or commercial purposes. The MITRE Corporation grants a non-exclusive,
royalty-free license to use CWE for those purposes. Copies are authorized on
the condition that MITRE's copyright designation and this license are reproduced.
Source and authoritative terms: https://cwe.mitre.org/about/termsofuse.html

## Semgrep references

The GUN analyzer was run against Semgrep Rules' labeled corpus to identify
coverage gaps. Six regression suites reference scenarios from that evaluation.
The upstream corpus and rule files are not bundled in this repository.
Semgrep Rules has its own license; see
https://github.com/semgrep/semgrep-rules and https://semgrep.dev/legal/rules-license/.

The exact upstream revision used during development was not recorded. A
comparison against a later revision found no matching three-line sequences in
the six suites; this does not establish the origin of every test snippet or
rule out adaptations. See docs/data-provenance.md for the scope of the review.
