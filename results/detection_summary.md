# Detection results (Track A)

Mean over repeats (D0 has one run). Precision/recall/F1 are micro-averaged over cases. 'Type acc.' = share of labels found with the right CWE. 'Fixed-code findings' = mean findings per case on the fixed version.

## All 40 cases

| Config | Cases | Repeats | Precision | Recall | F1 | Type acc. | Fixed-code findings | LLM calls | Prompt tokens |
|---|---|---|---|---|---|---|---|---|---|
| D0 | 40 | 1 | 1.00 | 0.45 | 0.62 | 0.45 | 0.23 | - | - |
| D1 | 40 | 3 | 1.00 | 0.98 | 0.99 | 0.98 | 0.04 | 2886 | 2562267 |
| D2 | 40 | 3 | 1.00 | 0.96 | 0.98 | 0.96 | 0.07 | 2886 | 6394599 |
| D3 | 40 | 3 | 1.00 | 0.96 | 0.98 | 0.96 | 0.05 | 1134 | 2386449 |
| D3S | 28 | 1 | 1.00 | 1.00 | 1.00 | 1.00 | 0.14 | 264 | 565054 |

## Dev (12)

| Config | Cases | Repeats | Precision | Recall | F1 | Type acc. | Fixed-code findings | LLM calls | Prompt tokens |
|---|---|---|---|---|---|---|---|---|---|
| D0 | 12 | 1 | 1.00 | 0.50 | 0.67 | 0.50 | 0.42 | - | - |
| D1 | 12 | 3 | 1.00 | 1.00 | 1.00 | 1.00 | 0.03 | 720 | 618408 |
| D2 | 12 | 3 | 1.00 | 0.94 | 0.97 | 0.94 | 0.00 | 720 | 1583622 |
| D3 | 12 | 3 | 1.00 | 0.94 | 0.97 | 0.94 | 0.00 | 342 | 691287 |
| D3S | 0 | 0 | nan | nan | nan | nan | nan | - | - |

## Held-out (28)

| Config | Cases | Repeats | Precision | Recall | F1 | Type acc. | Fixed-code findings | LLM calls | Prompt tokens |
|---|---|---|---|---|---|---|---|---|---|
| D0 | 28 | 1 | 1.00 | 0.43 | 0.60 | 0.43 | 0.14 | - | - |
| D1 | 28 | 3 | 1.00 | 0.98 | 0.99 | 0.98 | 0.05 | 2166 | 1943859 |
| D2 | 28 | 3 | 1.00 | 0.96 | 0.98 | 0.96 | 0.11 | 2166 | 4810977 |
| D3 | 28 | 3 | 1.00 | 0.96 | 0.98 | 0.96 | 0.07 | 792 | 1695162 |
| D3S | 28 | 1 | 1.00 | 1.00 | 1.00 | 1.00 | 0.14 | 264 | 565054 |

## Recall by weakness type (all 40 cases)

| Config | CWE-89 | CWE-22 | CWE-79 | CWE-918 | CWE-502 | CWE-611 | CWE-352 | CWE-200 |
|---|---|---|---|---|---|---|---|---|
| D0 | 1.00 | 0.00 | 0.40 | 0.00 | 0.80 | 1.00 | 0.00 | 0.40 |
| D1 | 1.00 | 1.00 | 0.93 | 1.00 | 1.00 | 0.93 | 1.00 | 1.00 |
| D2 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.87 | 0.80 |
| D3 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.87 | 0.80 |
| D3S | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
