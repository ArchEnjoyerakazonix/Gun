# RealVuln Python comparison

On 2026-12-14 we statically scanned three deliberately vulnerable applications
from [RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark), benchmark
checkout `d376b96b64337de19e01e17a51ddb2f54814f432`, ground-truth version
3.1.1. They are independent of OWASP BenchmarkPython and contain real multi-file
applications. They are public: earlier exposure during GUN development or model
training cannot be excluded. We inspected initial aggregate scores and investigated
PyGoat's non-convergence before the final rerun. Between runs the ConfigParser
model was refined using OWASP examples, so this evaluation was not blinded.

| Target | Pinned target commit | Vulnerable labels | Safe traps |
| --- | --- | ---: | ---: |
| [pygoat](https://github.com/kolega-ai-dev/realvuln-pygoat) | `2fb0c600245f50670e8b9233c784afe61e8b340b` | 78 | 10 |
| [vulnpy](https://github.com/Contrast-Security-OSS/vulnpy) | `d1d0f64c06f038fe59a049e0e6001bfaf9839697` | 80 | 16 |
| [VAmPI](https://github.com/erev0s/VAmPI) | `1713b54b601ad29582581eeda4b31fceb1319874` | 15 | 4 |

GUN was run at base `dccbb9f889f17f9ec5dd8d63f3b7dae587b5f7ec` plus local
source changes with diff SHA-256
`f88e4b7f1507cb5f2dd8e9879a55fa921d76df51b47d2a6e2e1353b545180d90`;
Bandit 1.9.4 used default rules, and Semgrep CE 1.189.0 used the Python rules at
semgrep-rules `42b26ef1bb1f6335270e25cc27133deb16edd416`. All scanned the same
pinned working trees; GUN used `--no-sca --no-cache --finding-tier all`.
Vulnpy's two files classified by GUN as tests were skipped; none of its labeled
locations are in that test directory. Bandit and Semgrep reported no analysis
errors. GUN reported complete analysis for vulnpy and VAmPI, but **not** pygoat.
PyGoat's partial GUN findings are retained in JSON for diagnostic purposes and
must not be treated as a complete score. CodeQL was unavailable.

Scoring uses RealVuln's `maximum-v2` matcher: file plus an accepted CWE and
line range with ±10 lines, including acceptable alternate locations. This is
finding-level scoring, unlike the previous OWASP file-level comparison. In
RealVuln a finding with no matching label is counted as a false positive;
labels may be incomplete, so such findings are **unmatched**, not proven
false. Reported safe-trap matches are more specific, but there are few traps.
Semgrep findings without CWE metadata are omitted, and one finding with
multiple CWEs creates multiple matching candidates. GUN all tiers includes
audit and conditional candidates; the JSON also gives strict-tier results.
The targets contain deliberately vulnerable code and should not be executed;
these scans parsed source only. These results do not establish performance on
production code or AI libraries.

## Reproduce

Create a Python environment with this checkout's fixes, `bandit==1.9.4`, and
`semgrep==1.189.0`. Obtain the pinned benchmark, rules, and target repositories:

```bash
git clone https://github.com/kolega-ai/Real-Vuln-Benchmark.git /tmp/realvuln
git -C /tmp/realvuln checkout d376b96b64337de19e01e17a51ddb2f54814f432
git clone https://github.com/semgrep/semgrep-rules.git /tmp/semgrep-rules
git -C /tmp/semgrep-rules checkout 42b26ef1bb1f6335270e25cc27133deb16edd416
git clone https://github.com/kolega-ai-dev/realvuln-pygoat.git /tmp/rv-pygoat
git -C /tmp/rv-pygoat checkout 2fb0c600245f50670e8b9233c784afe61e8b340b
git clone https://github.com/Contrast-Security-OSS/vulnpy.git /tmp/rv-vulnpy
git -C /tmp/rv-vulnpy checkout d1d0f64c06f038fe59a049e0e6001bfaf9839697
git clone https://github.com/erev0s/VAmPI.git /tmp/rv-vampi
git -C /tmp/rv-vampi checkout 1713b54b601ad29582581eeda4b31fceb1319874
mkdir -p /tmp/rv-results
```

For each `n` in `pygoat`, `vulnpy`, `vampi`, run the following with `n` set.
Bandit and GUN return exit 1 when findings exist; GUN returns 2 for incomplete
analysis. Inspect the JSON completion status and both scanners' errors before
using the score. Semgrep's JSON `version` must be 1.189.0.

```bash
n=vulnpy
gun /tmp/rv-$n --no-sca --no-cache --json-report --finding-tier all -o /tmp/rv-results/$n-gun.json
bandit -r /tmp/rv-$n -f json -o /tmp/rv-results/$n-bandit.json
SEMGREP_SEND_METRICS=off SEMGREP_SETTINGS_FILE=/tmp/rv-results/settings.yml \
  semgrep scan --config /tmp/semgrep-rules/python --metrics=off --disable-version-check \
  --no-git-ignore --json --jobs 1 /tmp/rv-$n -o /tmp/rv-results/$n-semgrep.json
python -m benchmarks.runners.realvuln_compare --benchmark /tmp/realvuln \
  --ground-truth /tmp/realvuln/ground-truth/realvuln-$n/ground-truth.json \
  --target /tmp/rv-$n --gun /tmp/rv-results/$n-gun.json \
  --bandit /tmp/rv-results/$n-bandit.json --semgrep /tmp/rv-results/$n-semgrep.json \
  --output /tmp/rv-results/$n-score.json
```

The wrapper normalizes findings to the RealVuln data model and calls its pinned
public matcher. It records whether GUN analysis was complete; the caller must
not interpret an incomplete result as a valid completed score. Aggregate counts,
exact source revisions and ground-truth digests are in the checked-in JSON;
raw reports and third-party source are not redistributed.

## Archived report audit

This audit uses the **completed** post-convergence reports for all three
projects. The incomplete PyGoat run described above predates these reports.
The audit checks the ground-truth digests and the four confusion matrix
counts against the [post-convergence comparison](../benchmarks/results/realvuln-python-after-convergence-2026-12-14.json).
The [aggregate audit](../benchmarks/results/realvuln-audit.json) includes report
digests. No scanners ran during rescoring.

| First applicable condition for a missed label | Labels |
| --- | ---: |
| All accepted files explicitly skipped | 0 |
| No GUN warning in any accepted file | 123 |
| Eligible warning assigned elsewhere under one-to-one matching | 3 |
| Accepted CWE in an accepted file, outside its line range with margin | 2 |
| Only unrelated CWEs in accepted files, at least one within margin | 2 |
| Only unrelated CWEs in accepted files, all outside margin | 24 |
| Total | 154 |

These conditions describe the available evidence. A nearby warning can concern
a different issue. A missing warning alone cannot distinguish unsupported
analysis from filtering or a labeling error. GUN indexed 184 modules with
zero parse errors and two recorded test exclusions. Module counts cannot
establish coverage of every execution path.

| Extra lines on each side of the labeled range | Matches out of 173 |
| ---: | ---: |
| 0 | 18 |
| 5 | 19 |
| 10 (standard) | 19 |
| 20 | 19 |

At most 20 labels could be matched by the 20 reported warnings under any
one-to-one assignment (11.56% recall). Achieving 30% would require at least
52 distinct correct matches, 33 more than observed.

To reproduce with the pinned RealVuln checkout and archived reports named
`<repo>-gun-latest.json`, supply the path template used during the original
scans. Only the original path strings are needed.

```bash
python -m benchmarks.runners.realvuln_audit /tmp/gun-realvuln /tmp/gun-independent-results/realvuln '/tmp/gun-rv-{repo}'
```

## Function parameter assumption

On 2026-12-14, we ran the same GUN revision twice over all 173 scored
positive labels in the three pinned Python projects. Both runs included all
finding tiers and disabled SCA and caching. The second run added
`--assume-params-tainted`. All six runs completed with zero parse errors.
Both modes indexed 184 Python modules and recorded the same two test exclusions.
Bandit and Semgrep were rescored from their archived JSON reports.

| Target | Positive labels | GUN default assumption, all tiers | GUN with parameter assumption, all tiers |
| --- | ---: | ---: | ---: |
| PyGoat | 78 | 13 | 13 |
| VAmPI | 15 | 0 | 1 |
| vulnpy | 80 | 6 | 24 |
| Total | 173 | 19 | 38 |

| Configuration | Matched | Missed | Scored FP | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| GUN, all tiers without flag | 19 | 154 | 1 | 95.0% | 11.0% | 19.7% |
| GUN, all tiers with flag | 38 | 135 | 3 | 92.7% | 22.0% | 35.5% |
| GUN, strict tier in either run | 15 | 158 | 1 | 93.8% | 8.7% | 15.9% |
| Bandit 1.9.4 | 34 | 139 | 125 | 21.4% | 19.7% | 20.5% |
| Semgrep CE 1.189.0 | 49 | 124 | 98 | 33.3% | 28.3% | 30.6% |

All 19 original matches remained. The parameter assumption added 19 matches,
one warning on a labeled safe example, and one warning with no matching label.
Only one of those two additional warnings is backed by a safe label. GUN's
strict findings were identical by CWE and sink location. The additional
matches depend on the assumption that a function parameter can be controlled
by an external caller. Eighteen of the 19 gains came from vulnpy.

Of the 135 remaining misses, 89 had no warning in an accepted file. The largest
groups by the primary CWE in the ground truth were cross-site scripting (18),
uncontrolled resource consumption (16), server-side request forgery (12),
hard-coded credentials (10), and cross-site request forgery (9). Eleven misses
had accepted locations exclusively in HTML or JavaScript. Seven of the 18
cross-site scripting misses fell into that group.

Suggested order for engine work:

1. Recognize framework-registered entry points and track data from real request
   objects through application calls. Start with paired positive and safe
   fixtures for supported frameworks and measure the strict tier. The existing
   aiohttp test documents a gap for registered handlers without a type
   annotation.
2. Preserve the conditional tier for library functions whose callers are
   unknown. Give priority to declared public interfaces and preserve caller
   context when it is available. Recheck the labeled safe example that the
   broad flag reported.
3. Review the XSS and SSRF misses for missing models and breaks in data flow.
   Measure template and browser code separately from Python source. Track
   resource limits, credentials, and authorization checks as distinct rule
   coverage work because parameter assumptions cannot establish those properties.

Use the same checkout paths, versions and scorer as in [Reproduce](#reproduce).
Run the GUN command twice for each project. Save the reports under distinct
names and add `--assume-params-tainted` to the second invocation. Score both
against the same competitor reports. The [result data](../benchmarks/results/realvuln-parameter-assumption-2026-12-14.json)
records per-project counts, report digests, and gains by primary CWE. This run
measures three public, pinned RealVuln projects. The benchmark includes other
projects outside this comparison.

### Location coverage in the archived paired runs

The audit groups each scored positive label by the extensions of all accepted
locations. Python locations use .py or .pyi. Mixed labels count once. These
are measurements of the archived runs before the local literal argument fix.

| Accepted locations | Labels | Matches without flag | Matches with flag |
| --- | ---: | ---: | ---: |
| Python only | 160 | 19 | 38 |
| Python plus other files | 2 | 0 | 0 |
| Outside Python | 11 | 0 | 0 |

To verify the paired results, use the archived files named
`<repo>-default.json` and `<repo>-assume.json`. The audit checks their SHA-256
digests and verifies each confusion matrix. Run the following command with
`default` and `assume` as the last argument.

```bash
python -m benchmarks.runners.realvuln_audit /tmp/gun-realvuln /path/to/paired-reports '/tmp/gun-rv-{repo}' --parameter-run default
```

Current JSON reports expose `stats.aiohttp_route_parameters`. The counters
describe the presence of a first-argument annotation on functions decorated
through module-level RouteTableDef instances. They count a function once
even when multiple routes share it. They do not validate annotation types
or cover dynamic registration.
