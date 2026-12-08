# Execution matrix (counted from the result folders)

| Config | Cases | Repeats | Runs (records) | of which held-out | Model | Retrieval | Attempts per run | Note | Folder |
|---|---|---|---|---|---|---|---|---|---|
| D0 Semgrep | 40 | 1 | 40 | 28 | none | none | 1 scan | one scan per case | results/d0 |
| D1 | 40 | 3 | 120 | 84 | cheap | none | 1 pass per file | LLM per file | results/D1 |
| D2 | 40 | 3 | 120 | 84 | cheap | guidelines (no CWE filter) | 1 pass per file | LLM per file | results/D2 |
| D3 | 40 | 3 | 120 | 84 | cheap | guidelines (CWE filter in confirmation; none in sweep) | 1 pass per file | Semgrep candidates + sweep | results/D3 |
| D3S | 28 | 1 | 28 | 28 | strong | as D3 | 1 pass per file | held-out only | results/D3S |
| B0 | 40 | 3 | 120 | 84 | cheap | none | 1 | true location given | results/B0 |
| R1 | 40 | 3 | 120 | 84 | cheap | guidelines | 1 | up to 3 guideline chunks | results/R1 |
| R2 | 40 | 3 | 120 | 84 | cheap | real patches | 1 | up to 2 diffs | results/R2 |
| R3 | 40 | 3 | 120 | 84 | cheap | both | 1 | up to 3 + 2 chunks | results/R3 |
| R3F | 28 | 3 | 84 | 84 | cheap | both | up to 3 (feedback) | held-out only; one run = one episode | results/R3F |
| B0S | 28 | 1 | 28 | 28 | strong | none | 1 | held-out only | results/B0S |
| R3S | 28 | 1 | 28 | 28 | strong | both | 1 | held-out only | results/R3S |
| B0L | 30 | 3 | 86 | 84 | local 7B | none | 1 | held-out; pre-registered; plus 2 dev pilot runs | results/B0L |
| R1L | 28 | 3 | 84 | 84 | local 7B | guidelines | 1 | held-out; pre-registered | results/R1L |
| R2L | 28 | 3 | 84 | 84 | local 7B | real patches | 1 | held-out; pre-registered | results/R2L |
| R3L | 28 | 3 | 84 | 84 | local 7B | both | 1 | held-out; pre-registered | results/R3L |
| D3 then R3 | 40 | 3 | 120 | 84 | cheap | D3: guidelines (detection); R3: both (repair) | 1 | label-assisted routing | results/E2E_D3_R3 |
| D0 then B0 | 40 | 3 | 120 | 84 | cheap | none | 1 | label-assisted routing | results/E2E_D0_B0 |
| D3 then B0 | 40 | 3 | 120 | 84 | cheap | D3: guidelines (detection); none in repair | 1 | run after the audit; same D3 findings | results/E2E_D3_B0 |
| B1 | 10 | 1 | 10 | 0 | none | none | 1 | rule-based, 10 cases, one run | results/B1 |
| BB0 | 10 | 3 | 30 | 0 | cheap | none | 1 | Track B, LLM edit of pom.xml | results/BB0 |
| BR1 | 10 | 3 | 30 | 0 | cheap | dependency docs (3 chunks) | 1 | Track B, chosen after BB0 failures | results/BR1 |
