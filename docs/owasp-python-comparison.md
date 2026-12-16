# External OWASP BenchmarkPython comparison

This project-run experiment uses the independently maintained, public
[OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython)
at commit `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`. Its 0.1 expected-results
CSV has SHA-256 `6396f37c97cfd0c018db3d8750095ce6c678a083f83620cfb3e88fe27a46bb0c`.
The benchmark contains 1,230 generated Flask test files with a vulnerability
label and CWE per case. It is external to GUN, but its public availability means
we cannot establish that it was unseen during prior development or model training.
It does not test AI-library-specific security coverage or real-world deployment.

The original baseline ran on 2026-12-14 with Python 3.14.10, Linux, GUN engine commit
`dccbb9f889f17f9ec5dd8d63f3b7dae587b5f7ec`, Bandit 1.9.4, and Semgrep
Community Edition 1.189.0 with the `python/` rules at semgrep-rules commit
`42b26ef1bb1f6335270e25cc27133deb16edd416`. No CodeQL result is claimed: it
was not installed. Rules, tools and defaults affect results; this is not an
exhaustive comparison of all scanners or their possible configurations.

## Follow-up after fixes

The follow-up used the same corpus, versions and rules, with GUN at the baseline
commit plus the recorded changes for that run (source diff SHA-256
`80c04599adfa4847c43f56bd1ae8dc7052980d0a821ca2a521947f4de674735e`).
GUN analyzed the **whole directory** with `--no-sca --no-cache --json-report
--finding-tier all`; it converged after three rounds with no input errors. The
comparison uses all 1,230 cases and reuses Bandit and Semgrep's original raw
reports. Exit status 1 means GUN reported findings; consult the JSON `analysis`
field to establish completion. The baseline and follow-up scopes differ, so
compare the matched subset when discussing changes: 74 TP / 62 FP became
79 TP / 64 FP on the original 1,214 cases. The other 16 are now eligible.

This follow-up is **not held out**: we inspected benchmark cases to diagnose
non-convergence and guide the XPath rule. Two additional XPath warnings match
safe labels because GUN does not prove the constant conditions on those paths.
Further false positives and false negatives remain. Use a fresh independent
corpus to evaluate generalization.

After the setup below and after running Bandit and Semgrep, repeat the
follow-up using a checkout with the recorded fixes (later changes can alter results):

```bash
gun /tmp/benchmark-python/testcode --no-sca --no-cache --json-report \
  --finding-tier all -o /tmp/gun-owasp-output/gun-full.json
python -m benchmarks.runners.owasp_compare \
  --expected /tmp/benchmark-python/expectedresults-0.1.csv \
  --cases /tmp/benchmark-python/testcode --gun /tmp/gun-owasp-output/gun-full.json \
  --bandit /tmp/gun-owasp-output/bandit.json --semgrep /tmp/gun-owasp-output/semgrep.json \
  --output /tmp/gun-owasp-output/scores-full.json
```

## Baseline method and limitations

Bandit and Semgrep scanned the full directory; GUN's whole-directory CLI run
reported `FIXPOINT_NOT_CONVERGED` at 11 rounds, so it is not used as a complete
result. For the reported comparison, the GUN runner creates a fresh analysis
engine for each case file, intentionally without inter-file context. It records
any incomplete analysis; those cases are excluded **for all tools**. This is a
conditional comparison and may bias results in GUN's favor; it does not show
how GUN performs on a whole application. See the excluded IDs in the JSON report.
A finding in a case counts if its CWE exactly matches that case's expected CWE.
The score is per file, not per line, and this is **not the official OWASP
scorecard**. Other-CWE, generic and untagged findings do not count as detections
or false alarms here. This particularly affects Semgrep rules without CWE
metadata and Bandit rules whose CWE differs from the benchmark's label. A missed
case means no matching CWE finding, not necessarily that the tool emitted no
warning. Each safe case with a matching finding is a false positive; each
vulnerable case without one is a false negative. Precision is TP/(TP+FP),
recall is TP/(TP+FN), and false-positive rate is FP/(FP+TN).

GUN strict tier is shown separately from all tiers. Bandit uses its default
rules and thresholds; Semgrep uses the pinned Python community rules, not an
account-specific or commercial ruleset. Inference scopes and finding types
are different. This synthetic benchmark has many categories outside GUN's
focus and is not a measure of exploitability, severity, or a production accuracy
guarantee. Results from simultaneous scanner runs are not suitable for timing
comparisons. Dataset and raw scanner output are not redistributed; fetch the
pinned upstream sources and reproduce as below.

## Reproduce the baseline

From a GUN checkout containing the two `owasp_*` runners, create an isolated
Python environment and install GUN, Bandit and Semgrep:

```bash
python -m venv /tmp/gun-owasp-venv
source /tmp/gun-owasp-venv/bin/activate
python -m pip install -e . 'bandit==1.9.4' 'semgrep==1.189.0'
git clone https://github.com/OWASP-Benchmark/BenchmarkPython.git /tmp/benchmark-python
git -C /tmp/benchmark-python checkout f1291485808b66e20ddb6b01b10dc71b3df8c8ba
git clone https://github.com/semgrep/semgrep-rules.git /tmp/gun-semgrep-rules
git -C /tmp/gun-semgrep-rules checkout 42b26ef1bb1f6335270e25cc27133deb16edd416
mkdir -p /tmp/gun-owasp-output
```

Keep the input directory clean and unchanged during all scans. The GUN case
runner deliberately returns exit code 2 if any case is incomplete; Bandit
returns 1 when it reports findings. Inspect the output and exit codes before
scoring; do not treat other errors as a successful scan.

```bash
python -m benchmarks.runners.owasp_gun_cases \
  --cases /tmp/benchmark-python/testcode --output /tmp/gun-owasp-output/gun.json
bandit -r /tmp/benchmark-python/testcode -f json -o /tmp/gun-owasp-output/bandit.json
SEMGREP_SEND_METRICS=off SEMGREP_SETTINGS_FILE=/tmp/gun-owasp-output/semgrep-settings.yml \
  semgrep scan --config /tmp/gun-semgrep-rules/python --metrics=off \
  --disable-version-check --no-git-ignore --json --jobs 1 \
  /tmp/benchmark-python/testcode -o /tmp/gun-owasp-output/semgrep.json
python -m benchmarks.runners.owasp_compare \
  --expected /tmp/benchmark-python/expectedresults-0.1.csv \
  --cases /tmp/benchmark-python/testcode --gun /tmp/gun-owasp-output/gun.json \
  --bandit /tmp/gun-owasp-output/bandit.json --semgrep /tmp/gun-owasp-output/semgrep.json \
  --exclude-incomplete-gun-cases --output /tmp/gun-owasp-output/scores.json
```

The scorer checks input coverage and rejects scanner errors. It rejects incomplete
GUN results unless the explicit exclusion option is supplied. It records the
excluded IDs, aggregate counts, matching configuration and per-category counts.
Semgrep's reported `version` must be 1.189.0; ensure the environment's
`semgrep-core` is first on `PATH`. The full-directory GUN diagnostic can be
reproduced separately using `gun /tmp/benchmark-python/testcode --no-sca
--no-cache --json-report --finding-tier all -o /tmp/gun-owasp-output/gun-full.json`.
Despite `--no-cache`, the baseline version may create `.sec-audit` files in the input;
run it only on a disposable copy and not concurrently with the other scans.
