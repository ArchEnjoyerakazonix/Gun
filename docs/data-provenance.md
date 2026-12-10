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

Six regression files cite Semgrep Rules: test_command_injection_precision,
test_process_exec_sinks, test_sqlalchemy_fragment_sinks,
test_sql_execute_dynamic_sinks, test_deserialization_loaders, and
test_asyncio_exec_sinks. Development commits d15ae4d, 965b4f7, ad21abe,
84a64ae, and c633456 describe using an independently labeled Semgrep corpus
to identify coverage gaps and adding regression suites. The development
workflow cloned Semgrep rules with `--depth 1` without recording its upstream
commit, so the exact source revision and authorship of every snippet remain
unconfirmed.

A normalized three-consecutive-line comparison against upstream Semgrep Rules
commit 8eb1ac1eaf0926a8b0434a68552f74edcda40db4 found no matches in the six
files. This cannot exclude adaptations or differences in historical versions.
The upstream repository identifies its own license; see
https://github.com/semgrep/semgrep-rules and https://semgrep.dev/legal/rules-license/.
Before public distribution, establish the provenance of the examples or
replace uncertain fixtures and review applicable terms.
