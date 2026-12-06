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
