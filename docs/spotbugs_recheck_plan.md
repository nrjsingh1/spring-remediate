# Plan: independent SpotBugs re-scan of repaired code

Written and committed on 2026-12-07 **before running the re-scan**. It implements a promise of the original plan (email to the instructor, 2026-10-29): each patch is also checked with a re-scan by a different scanner (SpotBugs with Find Security Bugs), so that the tool used in detection (Semgrep) does not also grade the result, and the headline metric includes "no new findings".

## Population
- Held-out Track A cases (28), corrected scoring (`results_v2`).
- Configurations B0, R1, R2, R3, R3+F, B0S, R3S: every run that is fully correct by the tests. (Runs that already fail the tests cannot become fully correct, so they are not scanned.)
- For each case also: the vulnerable version (comparison base) and the reference-fixed version (noise check).
- The patch of a run is rebuilt by applying its saved reply to the vulnerable version with the harness's own edit applier (for R3+F, the reply of the attempt that decided the verdict). Identical patches are scanned once.

## Tool and settings
- SpotBugs Maven plugin 4.10.5.0 with Find Security Bugs 1.14.0 (pinned in `configs/spotbugs.yaml`), offline in the pinned Docker image, on the case's service module only.
- Findings kept: category SECURITY. **Primary:** only bug patterns mapped to the eight study weakness types (`configs/cwe_map_spotbugs.json`, `in_scope: true`). **Secondary:** all SECURITY findings.

## Rule
- A finding is identified by (bug pattern, class), ignoring line numbers, which patches shift.
- A finding is **new** if its identity is absent from the vulnerable version of the same case.
- A run is **fully correct with no new findings** if it is fully correct by the tests and has no new primary finding.

## Reported
- Per configuration: fully correct (tests), fully correct with no new primary finding, and with no new SECURITY finding; the paired comparisons of the main study recomputed on the stricter outcome (B0 against R1, R2, R3, R3+F, B0S).
- Reference patches with new findings (the noise floor of the check).
- Runtime. All results are reported whatever they show; the rule is not changed after seeing results.
