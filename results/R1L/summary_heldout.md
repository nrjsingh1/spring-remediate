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
