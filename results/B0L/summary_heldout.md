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
