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
