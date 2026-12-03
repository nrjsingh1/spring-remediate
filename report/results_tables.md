# Results tables (generated; do not edit by hand)

# Detection results (Track A)

Mean over repeats (D0 has one run). Precision/recall/F1 are micro-averaged over cases. 'Type acc.' = share of labels found with the right CWE. 'Fixed-code findings' = mean findings per case on the fixed version.

## All 40 cases

| Config | Cases | Repeats | Precision | Recall | F1 | Type acc. | Fixed-code findings | LLM calls | Prompt tokens |
|---|---|---|---|---|---|---|---|---|---|
| D0 | 40 | 1 | 1.00 | 0.45 | 0.62 | 0.45 | 0.23 | - | - |
| D1 | 39 | 3 | 1.00 | 0.98 | 0.99 | 0.98 | 0.04 | 2728 | 2419354 |

## Dev (12)

| Config | Cases | Repeats | Precision | Recall | F1 | Type acc. | Fixed-code findings | LLM calls | Prompt tokens |
|---|---|---|---|---|---|---|---|---|---|
| D0 | 12 | 1 | 1.00 | 0.50 | 0.67 | 0.50 | 0.42 | - | - |
| D1 | 12 | 3 | 1.00 | 1.00 | 1.00 | 1.00 | 0.03 | 720 | 618408 |

## Held-out (28)

| Config | Cases | Repeats | Precision | Recall | F1 | Type acc. | Fixed-code findings | LLM calls | Prompt tokens |
|---|---|---|---|---|---|---|---|---|---|
| D0 | 28 | 1 | 1.00 | 0.43 | 0.60 | 0.43 | 0.14 | - | - |
| D1 | 27 | 3 | 1.00 | 0.97 | 0.99 | 0.97 | 0.05 | 2008 | 1800946 |

## Recall by weakness type (all 40 cases)

| Config | CWE-89 | CWE-22 | CWE-79 | CWE-918 | CWE-502 | CWE-611 | CWE-352 | CWE-200 |
|---|---|---|---|---|---|---|---|---|
| D0 | 1.00 | 0.00 | 0.40 | 0.00 | 0.80 | 1.00 | 0.00 | 0.40 |
| D1 | 1.00 | 1.00 | 0.93 | 1.00 | 1.00 | 0.93 | 1.00 | 1.00 |


# B0 on dev

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 12 | 36 | 0.86 | 0.92 | 0.92 | 0 | 2 | 0 | 3 |
| CWE-200 | 2 | 6 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-22 | 2 | 6 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-352 | 2 | 6 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-502 | 2 | 6 | 0.17 | 0.50 | 0.50 | 0 | 2 | 0 | 3 |
| CWE-611 | 1 | 3 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-79 | 1 | 3 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-89 | 1 | 3 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-918 | 1 | 3 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |

# R1 on dev

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 12 | 36 | 0.94 | 0.92 | 1.00 | 0 | 1 | 1 | 0 |
| CWE-200 | 2 | 6 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-22 | 2 | 6 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-352 | 2 | 6 | 0.83 | 0.50 | 1.00 | 0 | 0 | 1 | 0 |
| CWE-502 | 2 | 6 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-611 | 1 | 3 | 0.67 | 1.00 | 1.00 | 0 | 1 | 0 | 0 |
| CWE-79 | 1 | 3 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-89 | 1 | 3 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-918 | 1 | 3 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |

# R2 on dev

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 12 | 36 | 0.75 | 0.75 | 0.75 | 0 | 0 | 4 | 5 |
| CWE-200 | 2 | 6 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-22 | 2 | 6 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-352 | 2 | 6 | 0.50 | 0.50 | 0.50 | 0 | 0 | 3 | 0 |
| CWE-502 | 2 | 6 | 0.00 | 0.00 | 0.00 | 0 | 0 | 1 | 5 |
| CWE-611 | 1 | 3 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-79 | 1 | 3 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-89 | 1 | 3 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-918 | 1 | 3 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |

# R3 on dev

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 12 | 36 | 0.92 | 0.83 | 1.00 | 2 | 1 | 0 | 0 |
| CWE-200 | 2 | 6 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-22 | 2 | 6 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-352 | 2 | 6 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-502 | 2 | 6 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-611 | 1 | 3 | 0.33 | 0.00 | 1.00 | 2 | 0 | 0 | 0 |
| CWE-79 | 1 | 3 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-89 | 1 | 3 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-918 | 1 | 3 | 0.67 | 0.00 | 1.00 | 0 | 1 | 0 | 0 |

## Paired comparisons on dev

- B0 vs R1 on dev: 12 cases | mean B0 0.86, R1 0.94 | diff -0.08, 95% CI [-0.31, +0.08] | discordant: only B0 0, only R1 2, McNemar exact p = 0.500
- B0 vs R2 on dev: 12 cases | mean B0 0.86, R2 0.75 | diff +0.11, 95% CI [+0.00, +0.28] | discordant: only B0 1, only R2 0, McNemar exact p = 1.000
- B0 vs R3 on dev: 12 cases | mean B0 0.86, R3 0.92 | diff -0.06, 95% CI [-0.31, +0.17] | discordant: only B0 1, only R3 2, McNemar exact p = 1.000
- R1 vs R3 on dev: 12 cases | mean R1 0.94, R3 0.92 | diff +0.03, 95% CI [-0.06, +0.11] | discordant: only R1 1, only R3 0, McNemar exact p = 1.000





## Paired comparisons on heldout

- 
- 
- 
- 

# Failure analysis (RQ5)

## Repair (dev set; one category per run)

| Category | B0 | R1 | R2 | R3 |
|---|---|---|---|
| fully correct | 31 | 34 | 27 | 33 |
| vulnerability remains | 0 | 1 | 4 | 0 |
| vulnerability removed but behaviour broken | 3 | 0 | 5 | 0 |
| does not compile | 2 | 1 | 0 | 1 |
| edit could not be applied (format/match) | 0 | 0 | 0 | 2 |
| model call failed | 0 | 0 | 0 | 0 |

Which cases fail most (any config):

- A-cwe502-petclinic-ms-05: vulnerability removed but behaviour broken (5 runs)
- A-cwe352-petclinic-ms-05: vulnerability remains (4 runs)
- A-cwe502-petclinic-ms-02: vulnerability removed but behaviour broken (3 runs)
- A-cwe502-petclinic-ms-02: does not compile (2 runs)
- A-cwe611-petclinic-ms-01: edit could not be applied (format/match) (2 runs)
- A-cwe611-petclinic-ms-01: does not compile (1 runs)
- A-cwe502-petclinic-ms-05: vulnerability remains (1 runs)
- A-cwe918-petclinic-ms-05: does not compile (1 runs)

