# Known issues and limits (2026-12-06)

The pipeline code is kept as it was when the reported results were produced, so that the code matches the runs. Issues found afterwards are listed here, not silently fixed. Fixing one that changes model prompts means re-running the affected experiments.

| # | Where | Issue | Effect on the reported results | Status |
|---|---|---|---|---|
| 1 | `pipeline/detect.py`, `confirm()` | The retrieval query for each weakness type uses the lines of the first Semgrep candidate (`cands[0]`) instead of the candidate of that type. | Only the retrieval text of D3's confirmation step, and only for files with several candidates. Each benchmark case has one vulnerability. Not quantified. | Open. Fix would change D3 prompts; re-run D3 and D3-based end-to-end runs to quantify. |
| 2 | `pipeline/detect.py`, `scan_tree()` | A file that Semgrep flags is confirmed or rejected but never swept by the LLM for other weaknesses. | None here (one vulnerability per case); would miss second vulnerabilities in the same file in real code. | Open; disclosed in the paper. |
| 3 | `eval/retry_baseline.py` | The three retry episodes of a case cycle through the same three saved R3 samples, so they share one outcome; the replay equals pass@3 over three samples. | Reported as a retrospective replay with one case of difference; no causal claim. | Closed by wording. A prospective comparison needs independent draws. |
| 4 | `pipeline/repair_b.py` | BB0 and BR1 ran with the Track A system prompt that names Spring Boot 4, on a Spring Boot 2.7 application. | Unknown; disclosed. | `SYSTEM_B2` added; use `system: boot2` in a config for any new run. BB0/BR1 configs unchanged. |
| 5 | `benchmark/cases/A-cwe79-petclinic-ms-01` | The security test looks for a literal `<script>` in the body without checking the content type, and the functional test does not require HTML. Six B0/R1 patches that return JSON fail the security test. | Rates unchanged under either reading (the runs stay not fully correct); the failure category is labelled "security test failed", not "vulnerability remains". | Open: settle the endpoint contract before changing the oracle. |
| 6 | `benchmark/cases/A-cwe918-petclinic-ms-04/reference.patch` | The reference validates `URI.create("http://" + host).getHost()` but then uses the raw `host` string in the request URL. | Reference patches are not used to score model patches. | Not changed (frozen, validated case). |
| 7 | SSRF security tests | They check that the response lacks a marker; they do not count requests, so blind SSRF and request side effects are not excluded. | Limits what "passes" means; disclosed. | Open. |
| 8 | `scripts/trivy_scan.py` | Runs before 2026-12-05 used `aquasec/trivy:latest` and an updating database; no per-run record. | A baseline re-scan on 2026-12-05 gave the same 73 HIGH/CRITICAL findings. | Image pinned by digest; scanner state saved with each new scan. |
| 9 | Prompt retention | Repair prompts are stored per run; detection, end-to-end and feedback-episode prompts are not. Later feedback prompts embed error output that was not retained. | Some runs can be audited only through saved replies and verdicts. | Disclosed. |

Regenerate the paper's numbers from the corrected scoring with `scripts/rebuild_corrected_report.sh [--pdf]`.
