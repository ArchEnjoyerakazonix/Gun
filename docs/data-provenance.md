# Data provenance

The clean tree is derived from private development revision 463c918. A file
migration inventory in benchmarks/manifests/migration.json records source paths
and SHA-256 hashes before restructuring. It is an inventory, not an independent
license attestation or vulnerability validation. No original Git history is
included in the new repository.

Compact JSON corpora and T60 fixtures are retained as project test data. CVE
labels describe illustrative cases; benchmarks/manifests/cve_claims.json records
selected upstream references, not completed verification results. The raw upstream
files, advisory database, Exploit-DB listing, copied external rule sets, scanner
reports, bounty target lists, and agent work logs are excluded.

Provenance tools under tools/benchmarks are opt-in network utilities. Run with
an output directory outside tracked source. Downloaded sources retain their
upstream licenses. Record revisions, content hashes, verification errors, and
license information before incorporating new data.

## Semgrep-related regression tests

GUN was run against the labeled Semgrep Rules corpus to find missed cases.
Regression suites were subsequently added for the identified coverage gaps.
Six suites cite those scenarios: test_command_injection_precision,
test_process_exec_sinks, test_sqlalchemy_fragment_sinks,
test_sql_execute_dynamic_sinks, test_deserialization_loaders, and
test_asyncio_exec_sinks. Development commits d15ae4d, 965b4f7, ad21abe,
84a64ae, and c633456 document the benchmark work and added tests.

The upstream corpus was cloned with `--depth 1` and its exact commit was not
recorded. A normalized three-consecutive-line comparison of the six files
against Semgrep Rules commit 8eb1ac1eaf0926a8b0434a68552f74edcda40db4 found
no matches. This is evidence against direct copying of those sequences, not
proof of the origin of each snippet or an assessment of possible adaptations.
The corpus and rules are not bundled; they retain their own terms when obtained
from https://github.com/semgrep/semgrep-rules.
