# Results tables (generated; do not edit by hand)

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

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.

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

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.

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

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.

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

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.




# B0L on dev

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 2 | 2 | 0.00 | 0.00 | n.e. | 1 | 0 | 1 | 0 |
| CWE-22 | 1 | 1 | 0.00 | 0.00 | n.e. | 1 | 0 | 0 | 0 |
| CWE-89 | 1 | 1 | 0.00 | 0.00 | n.e. | 0 | 0 | 1 | 0 |

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.




## Paired comparisons on dev

- B0 vs R1 on dev: 12 cases | mean B0 0.86, R1 0.94 | diff -0.08, 95% CI [-0.31, +0.08] | discordant: only B0 0, only R1 2, McNemar exact p = 0.500
- B0 vs R2 on dev: 12 cases | mean B0 0.86, R2 0.75 | diff +0.11, 95% CI [+0.00, +0.28] | discordant: only B0 1, only R2 0, McNemar exact p = 1.000
- B0 vs R3 on dev: 12 cases | mean B0 0.86, R3 0.92 | diff -0.06, 95% CI [-0.31, +0.17] | discordant: only B0 1, only R3 2, McNemar exact p = 1.000
- R1 vs R3 on dev: 12 cases | mean R1 0.94, R3 0.92 | diff +0.03, 95% CI [-0.06, +0.11] | discordant: only R1 1, only R3 0, McNemar exact p = 1.000

# B0 on heldout

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 28 | 84 | 0.77 | 0.79 | 0.79 | 1 | 3 | 3 | 12 |
| CWE-200 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-22 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-352 | 3 | 9 | 0.67 | 0.67 | 0.67 | 0 | 0 | 0 | 3 |
| CWE-502 | 3 | 9 | 0.33 | 0.33 | 0.33 | 0 | 0 | 0 | 6 |
| CWE-611 | 4 | 12 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-79 | 4 | 12 | 0.67 | 0.75 | 0.75 | 1 | 0 | 3 | 0 |
| CWE-89 | 4 | 12 | 0.75 | 0.75 | 0.75 | 0 | 3 | 0 | 0 |
| CWE-918 | 4 | 12 | 0.75 | 0.75 | 0.75 | 0 | 0 | 0 | 3 |

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.

# R1 on heldout

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 28 | 84 | 0.86 | 0.86 | 0.89 | 0 | 6 | 3 | 3 |
| CWE-200 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-22 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-352 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-502 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-611 | 4 | 12 | 0.58 | 0.50 | 0.75 | 0 | 5 | 0 | 0 |
| CWE-79 | 4 | 12 | 0.75 | 0.75 | 0.75 | 0 | 0 | 3 | 0 |
| CWE-89 | 4 | 12 | 0.92 | 1.00 | 1.00 | 0 | 1 | 0 | 0 |
| CWE-918 | 4 | 12 | 0.75 | 0.75 | 0.75 | 0 | 0 | 0 | 3 |

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.

# R2 on heldout

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 28 | 84 | 0.83 | 0.82 | 0.86 | 0 | 6 | 0 | 8 |
| CWE-200 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-22 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-352 | 3 | 9 | 0.89 | 0.67 | 1.00 | 0 | 1 | 0 | 0 |
| CWE-502 | 3 | 9 | 0.33 | 0.33 | 0.33 | 0 | 1 | 0 | 5 |
| CWE-611 | 4 | 12 | 0.92 | 1.00 | 1.00 | 0 | 1 | 0 | 0 |
| CWE-79 | 4 | 12 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-89 | 4 | 12 | 0.75 | 0.75 | 0.75 | 0 | 3 | 0 | 0 |
| CWE-918 | 4 | 12 | 0.75 | 0.75 | 0.75 | 0 | 0 | 0 | 3 |

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.

# R3 on heldout

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 28 | 84 | 0.88 | 0.89 | 0.93 | 3 | 4 | 0 | 3 |
| CWE-200 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-22 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-352 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-502 | 3 | 9 | 0.44 | 0.67 | 0.67 | 2 | 3 | 0 | 0 |
| CWE-611 | 4 | 12 | 0.92 | 0.75 | 1.00 | 1 | 0 | 0 | 0 |
| CWE-79 | 4 | 12 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-89 | 4 | 12 | 0.92 | 1.00 | 1.00 | 0 | 1 | 0 | 0 |
| CWE-918 | 4 | 12 | 0.75 | 0.75 | 0.75 | 0 | 0 | 0 | 3 |

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.

# R3F on heldout

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 28 | 84 | 0.96 | 0.96 | 0.96 | 0 | 0 | 0 | 3 |
| CWE-200 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-22 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-352 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-502 | 3 | 9 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-611 | 4 | 12 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-79 | 4 | 12 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-89 | 4 | 12 | 1.00 | 1.00 | 1.00 | 0 | 0 | 0 | 0 |
| CWE-918 | 4 | 12 | 0.75 | 0.75 | 0.75 | 0 | 0 | 0 | 3 |

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.

# B0S on heldout

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 28 | 28 | 0.96 | 0.96 | n.e. | 0 | 0 | 0 | 1 |
| CWE-200 | 3 | 3 | 1.00 | 1.00 | n.e. | 0 | 0 | 0 | 0 |
| CWE-22 | 3 | 3 | 1.00 | 1.00 | n.e. | 0 | 0 | 0 | 0 |
| CWE-352 | 3 | 3 | 1.00 | 1.00 | n.e. | 0 | 0 | 0 | 0 |
| CWE-502 | 3 | 3 | 1.00 | 1.00 | n.e. | 0 | 0 | 0 | 0 |
| CWE-611 | 4 | 4 | 1.00 | 1.00 | n.e. | 0 | 0 | 0 | 0 |
| CWE-79 | 4 | 4 | 1.00 | 1.00 | n.e. | 0 | 0 | 0 | 0 |
| CWE-89 | 4 | 4 | 1.00 | 1.00 | n.e. | 0 | 0 | 0 | 0 |
| CWE-918 | 4 | 4 | 0.75 | 0.75 | n.e. | 0 | 0 | 0 | 1 |

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.

# R3S on heldout

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 28 | 28 | 0.96 | 0.96 | n.e. | 0 | 0 | 0 | 1 |
| CWE-200 | 3 | 3 | 1.00 | 1.00 | n.e. | 0 | 0 | 0 | 0 |
| CWE-22 | 3 | 3 | 1.00 | 1.00 | n.e. | 0 | 0 | 0 | 0 |
| CWE-352 | 3 | 3 | 1.00 | 1.00 | n.e. | 0 | 0 | 0 | 0 |
| CWE-502 | 3 | 3 | 1.00 | 1.00 | n.e. | 0 | 0 | 0 | 0 |
| CWE-611 | 4 | 4 | 1.00 | 1.00 | n.e. | 0 | 0 | 0 | 0 |
| CWE-79 | 4 | 4 | 1.00 | 1.00 | n.e. | 0 | 0 | 0 | 0 |
| CWE-89 | 4 | 4 | 1.00 | 1.00 | n.e. | 0 | 0 | 0 | 0 |
| CWE-918 | 4 | 4 | 0.75 | 0.75 | n.e. | 0 | 0 | 0 | 1 |

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.

# B0L on heldout

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 28 | 84 | 0.33 | 0.32 | 0.57 | 22 | 21 | 4 | 9 |
| CWE-200 | 3 | 9 | 0.56 | 0.33 | 1.00 | 4 | 0 | 0 | 0 |
| CWE-22 | 3 | 9 | 0.67 | 1.00 | 1.00 | 1 | 1 | 1 | 0 |
| CWE-352 | 3 | 9 | 0.56 | 0.33 | 0.67 | 1 | 1 | 2 | 0 |
| CWE-502 | 3 | 9 | 0.11 | 0.00 | 0.33 | 7 | 1 | 0 | 0 |
| CWE-611 | 4 | 12 | 0.33 | 0.25 | 0.50 | 2 | 6 | 0 | 0 |
| CWE-79 | 4 | 12 | 0.00 | 0.00 | 0.00 | 1 | 10 | 1 | 0 |
| CWE-89 | 4 | 12 | 0.33 | 0.25 | 0.75 | 3 | 2 | 0 | 3 |
| CWE-918 | 4 | 12 | 0.25 | 0.50 | 0.50 | 3 | 0 | 0 | 6 |

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.

# R1L on heldout

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 28 | 84 | 0.24 | 0.29 | 0.43 | 22 | 29 | 7 | 6 |
| CWE-200 | 3 | 9 | 0.44 | 0.33 | 0.67 | 5 | 0 | 0 | 0 |
| CWE-22 | 3 | 9 | 0.67 | 0.67 | 1.00 | 0 | 1 | 2 | 0 |
| CWE-352 | 3 | 9 | 0.33 | 0.67 | 0.67 | 3 | 1 | 2 | 0 |
| CWE-502 | 3 | 9 | 0.11 | 0.00 | 0.33 | 3 | 3 | 2 | 0 |
| CWE-611 | 4 | 12 | 0.08 | 0.25 | 0.25 | 3 | 8 | 0 | 0 |
| CWE-79 | 4 | 12 | 0.00 | 0.00 | 0.00 | 2 | 10 | 0 | 0 |
| CWE-89 | 4 | 12 | 0.08 | 0.00 | 0.25 | 2 | 5 | 0 | 4 |
| CWE-918 | 4 | 12 | 0.33 | 0.50 | 0.50 | 4 | 1 | 1 | 2 |

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.

# R2L on heldout

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 28 | 84 | 0.31 | 0.21 | 0.57 | 17 | 32 | 2 | 7 |
| CWE-200 | 3 | 9 | 0.56 | 0.33 | 1.00 | 4 | 0 | 0 | 0 |
| CWE-22 | 3 | 9 | 0.78 | 0.33 | 1.00 | 1 | 1 | 0 | 0 |
| CWE-352 | 3 | 9 | 0.11 | 0.00 | 0.33 | 0 | 7 | 1 | 0 |
| CWE-502 | 3 | 9 | 0.00 | 0.00 | 0.00 | 1 | 7 | 0 | 1 |
| CWE-611 | 4 | 12 | 0.42 | 0.25 | 0.75 | 2 | 5 | 0 | 0 |
| CWE-79 | 4 | 12 | 0.08 | 0.25 | 0.25 | 2 | 9 | 0 | 0 |
| CWE-89 | 4 | 12 | 0.33 | 0.25 | 0.75 | 3 | 2 | 0 | 3 |
| CWE-918 | 4 | 12 | 0.25 | 0.25 | 0.50 | 4 | 1 | 1 | 3 |

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.

# R3L on heldout

| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |
|---|---|---|---|---|---|---|---|---|---|
| all | 28 | 84 | 0.24 | 0.14 | 0.43 | 17 | 36 | 4 | 7 |
| CWE-200 | 3 | 9 | 0.67 | 0.33 | 1.00 | 3 | 0 | 0 | 0 |
| CWE-22 | 3 | 9 | 0.56 | 0.33 | 1.00 | 0 | 3 | 1 | 0 |
| CWE-352 | 3 | 9 | 0.22 | 0.33 | 0.33 | 3 | 2 | 2 | 0 |
| CWE-502 | 3 | 9 | 0.00 | 0.00 | 0.00 | 3 | 6 | 0 | 0 |
| CWE-611 | 4 | 12 | 0.17 | 0.00 | 0.25 | 3 | 7 | 0 | 0 |
| CWE-79 | 4 | 12 | 0.08 | 0.00 | 0.25 | 0 | 11 | 0 | 0 |
| CWE-89 | 4 | 12 | 0.08 | 0.00 | 0.25 | 2 | 5 | 0 | 4 |
| CWE-918 | 4 | 12 | 0.25 | 0.25 | 0.50 | 3 | 2 | 1 | 3 |

pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes.

## Paired comparisons on heldout

- B0 vs R1 on heldout: 28 cases | mean B0 0.77, R1 0.86 | diff -0.08, 95% CI [-0.24, +0.07] | discordant: only B0 2, only R1 4, McNemar exact p = 0.688
- B0 vs R2 on heldout: 28 cases | mean B0 0.77, R2 0.83 | diff -0.06, 95% CI [-0.18, +0.04] | discordant: only B0 0, only R2 2, McNemar exact p = 0.500
- B0 vs R3 on heldout: 28 cases | mean B0 0.77, R3 0.88 | diff -0.11, 95% CI [-0.26, +0.04] | discordant: only B0 1, only R3 4, McNemar exact p = 0.375
- R1 vs R3 on heldout: 28 cases | mean R1 0.86, R3 0.88 | diff -0.02, 95% CI [-0.17, +0.11] | discordant: only R1 2, only R3 3, McNemar exact p = 1.000
- R3 vs R3F on heldout: 28 cases | mean R3 0.88, R3F 0.96 | diff -0.08, 95% CI [-0.18, -0.01] | discordant: only R3 0, only R3F 2, McNemar exact p = 0.500
- B0 vs R3F on heldout: 28 cases | mean B0 0.77, R3F 0.96 | diff -0.19, 95% CI [-0.33, -0.07] | discordant: only B0 0, only R3F 5, McNemar exact p = 0.062
- R1 vs R3F on heldout: 28 cases | mean R1 0.86, R3F 0.96 | diff -0.11, 95% CI [-0.23, -0.01] | discordant: only R1 0, only R3F 3, McNemar exact p = 0.250
- B0 vs B0S on heldout: 28 cases | mean B0 0.77, B0S 0.96 | diff -0.19, 95% CI [-0.33, -0.07] | discordant: only B0 0, only B0S 5, McNemar exact p = 0.062
- R3 vs R3S on heldout: 28 cases | mean R3 0.88, R3S 0.96 | diff -0.08, 95% CI [-0.18, -0.01] | discordant: only R3 0, only R3S 2, McNemar exact p = 0.500
- B0S vs R3S on heldout: 28 cases | mean B0S 0.96, R3S 0.96 | diff +0.00, 95% CI [+0.00, +0.00] | discordant: only B0S 0, only R3S 0, McNemar exact p = 1.000
- R3F vs R3S on heldout: 28 cases | mean R3F 0.96, R3S 0.96 | diff +0.00, 95% CI [+0.00, +0.00] | discordant: only R3F 0, only R3S 0, McNemar exact p = 1.000
- B0L vs R3L on heldout: 28 cases | mean B0L 0.33, R3L 0.24 | diff +0.10, 95% CI [-0.02, +0.23] | discordant: only B0L 4, only R3L 2, McNemar exact p = 0.688
- B0L vs R1L on heldout: 28 cases | mean B0L 0.33, R1L 0.24 | diff +0.10, 95% CI [+0.01, +0.20] | discordant: only B0L 3, only R1L 0, McNemar exact p = 0.250
- B0L vs R2L on heldout: 28 cases | mean B0L 0.33, R2L 0.31 | diff +0.02, 95% CI [-0.07, +0.12] | discordant: only B0L 2, only R2L 2, McNemar exact p = 1.000
- R1L vs R3L on heldout: 28 cases | mean R1L 0.24, R3L 0.24 | diff +0.00, 95% CI [-0.07, +0.07] | discordant: only R1L 1, only R3L 2, McNemar exact p = 1.000

# End to end: D0 then B0

| Set | Runs | Detected | Fixed end to end | Fixed given detected | False-alarm patches | ...that broke tests |
|---|---|---|---|---|---|---|
| all | 120 | 0.45 | 0.34 | 0.76 | 0 | 0 |
| dev | 36 | 0.50 | 0.31 | 0.61 | 0 | 0 |
| held-out | 84 | 0.43 | 0.36 | 0.83 | 0 | 0 |

# End to end: D3 then B0

| Set | Runs | Detected | Fixed end to end | Fixed given detected | False-alarm patches | ...that broke tests |
|---|---|---|---|---|---|---|
| all | 120 | 0.96 | 0.78 | 0.81 | 0 | 0 |
| dev | 36 | 0.94 | 0.69 | 0.74 | 0 | 0 |
| held-out | 84 | 0.96 | 0.81 | 0.84 | 0 | 0 |

# End to end: D3 then R3

| Set | Runs | Detected | Fixed end to end | Fixed given detected | False-alarm patches | ...that broke tests |
|---|---|---|---|---|---|---|
| all | 120 | 0.96 | 0.83 | 0.87 | 0 | 0 |
| dev | 36 | 0.94 | 0.78 | 0.82 | 0 | 0 |
| held-out | 84 | 0.96 | 0.86 | 0.89 | 0 | 0 |

# Track B (10 dependency cases; B1 rule-based bump, 1 run; BB0 LLM edit of pom.xml, BR1 the same plus retrieved dependency guidance; 3 repeats each)

| Case | B1 fully correct | BB0 (mean of 3) | BR1 (mean of 3) | B1 note | BB0 main failure | BR1 main failure |
|---|---|---|---|---|---|---|
| B-01-snakeyaml | 1/1 | 0.67 | 1.00 |  | edit not applied |  |
| B-02-jackson-databind | 0/1 | 0.00 | 0.00 | tests fail | build error, tests fail | edit not applied, tests fail |
| B-03-h2 | 1/1 | 1.00 | 1.00 |  |  |  |
| B-04-tomcat | 1/1 | 0.00 | 0.00 |  | build error | build error |
| B-05-logback | 1/1 | 0.33 | 1.00 |  | build error |  |
| B-06-postgresql | 0/1 | 0.00 | 1.00 | new HIGH/CRITICAL CVE | new HIGH/CRITICAL CVE |  |
| B-07-thymeleaf | 1/1 | 0.67 | 1.00 |  | build error |  |
| B-08-spring-framework | 1/1 | 0.00 | 0.00 |  | build error | build error |
| B-09-spring-boot | 1/1 | 0.00 | 0.00 |  | build error | build error |
| B-10-mysql-connector | 0/1 | 0.00 | 0.00 | edit not applied | build error | build error |

Mean over cases: B1 0.70, BB0 0.27, BR1 0.50

- BB0 vs BR1 on all: 10 cases | mean BB0 0.27, BR1 0.50 | diff -0.23, 95% CI [-0.47, -0.03] | discordant: only BB0 0, only BR1 2, McNemar exact p = 0.500
- B1 vs BR1 on all: 10 cases | mean B1 0.70, BR1 0.50 | diff +0.20, 95% CI [-0.20, +0.60] | discordant: only B1 3, only BR1 1, McNemar exact p = 0.625
- B1 vs BB0 on all: 10 cases | mean B1 0.70, BB0 0.27 | diff +0.43, 95% CI [+0.17, +0.70] | discordant: only B1 4, only BB0 0, McNemar exact p = 0.125

# Failure analysis (RQ5)

## Repair (B0 to R3: all 40 cases x 3 repeats; R3F: held-out x 3; B0S, R3S: held-out x 1; one category per run)

| Category | B0 | R1 | R2 | R3 | R3F | B0S | R3S |
|---|---|---|---|---|---|---|---|
| fully correct | 96 | 106 | 97 | 107 | 81 | 27 | 27 |
| security test failed | 3 | 4 | 4 | 0 | 0 | 0 | 0 |
| vulnerability removed but behaviour broken | 15 | 3 | 13 | 3 | 3 | 1 | 1 |
| does not compile | 5 | 7 | 6 | 5 | 0 | 0 | 0 |
| edit could not be applied (format/match) | 1 | 0 | 0 | 5 | 0 | 0 | 0 |
| model call failed | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

Which cases fail most (any config):

- A-cwe918-petclinic-ms-04: vulnerability removed but behaviour broken (17 runs)
- A-cwe89-petclinic-ms-01: does not compile (8 runs)
- A-cwe502-petclinic-ms-01: vulnerability removed but behaviour broken (6 runs)
- A-cwe79-petclinic-ms-01: security test failed (6 runs)
- A-cwe502-petclinic-ms-05: vulnerability removed but behaviour broken (5 runs)
- A-cwe502-petclinic-ms-04: vulnerability removed but behaviour broken (5 runs)
- A-cwe352-petclinic-ms-05: security test failed (4 runs)
- A-cwe352-petclinic-ms-04: vulnerability removed but behaviour broken (3 runs)
- A-cwe611-petclinic-ms-02: does not compile (3 runs)
- A-cwe502-petclinic-ms-02: vulnerability removed but behaviour broken (3 runs)

