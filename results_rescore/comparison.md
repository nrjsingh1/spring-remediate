# Old versus new scoring: CWE-22 case 04 security test correction

Original records are in `results/` and are unchanged. Rescored records are in `results_rescore/`; `results_v2/` is built from both by `scripts/build_results_v2.py`. The 20 outcomes were rescored from saved model responses with API calls disabled; none was unreproducible.

## The 20 affected outcomes

| Kind | Config | Rep | Old outcome | New outcome | Note |
|---|---|---|---|---|---|
| single attempt | B0 | 0 | fully correct = False | True | security test passes: True |
| single attempt | B0 | 1 | fully correct = False | True | security test passes: True |
| single attempt | B0 | 2 | fully correct = False | True | security test passes: True |
| single attempt | R1 | 0 | fully correct = False | True | security test passes: True |
| single attempt | R1 | 1 | fully correct = False | True | security test passes: True |
| single attempt | R1 | 2 | fully correct = False | True | security test passes: True |
| single attempt | R2 | 0 | fully correct = False | True | security test passes: True |
| single attempt | R2 | 1 | fully correct = False | True | security test passes: True |
| single attempt | R2 | 2 | fully correct = False | True | security test passes: True |
| single attempt | R3 | 0 | fully correct = False | True | security test passes: True |
| single attempt | R3 | 1 | fully correct = False | True | security test passes: True |
| single attempt | R3 | 2 | fully correct = False | True | security test passes: True |
| single attempt | B0S | 0 | fully correct = False | True | security test passes: True |
| single attempt | R3S | 0 | fully correct = False | True | security test passes: True |
| R3+F episode | R3F | 0 | 3 attempts, fully correct = False | succeeds at attempt 1 | replay; later attempts of the old episode not used |
| R3+F episode | R3F | 1 | 2 attempts, fully correct = True | succeeds at attempt 1 | replay; later attempts of the old episode not used |
| R3+F episode | R3F | 2 | 2 attempts, fully correct = True | succeeds at attempt 1 | replay; later attempts of the old episode not used |
| end to end | D3->R3 | 0 | fixed = False | fixed = True | edit rebuilt from the cached response |
| end to end | D3->R3 | 1 | fixed = False | fixed = True | edit rebuilt from the cached response |
| end to end | D3->R3 | 2 | fixed = False | fixed = True | edit rebuilt from the cached response |

## Held-out repair rates

| Config | Old | New |
|---|---|---|
| B0 | 62/84 = 0.738 | 65/84 = 0.774 |
| R1 | 69/84 = 0.821 | 72/84 = 0.857 |
| R2 | 67/84 = 0.798 | 70/84 = 0.833 |
| R3 | 71/84 = 0.845 | 74/84 = 0.881 |
| R3F | 80/84 = 0.952 | 81/84 = 0.964 |
| B0S | 26/28 = 0.929 | 27/28 = 0.964 |
| R3S | 26/28 = 0.929 | 27/28 = 0.964 |

## Other dependent results

| Result | Old | New |
|---|---|---|
| B0 -> R3+F gain, 95% CI, McNemar p | +0.2143 [+0.0833, +0.3690], p = 0.0312 | +0.1905 [+0.0714, +0.3333], p = 0.0625 |
| R3 -> R3+F gain, p | +0.1071 [+0.0238, +0.2143], p = 0.250 | +0.0833 [+0.0119, +0.1786], p = 0.500 |
| R3+F first-attempt successes (held-out, 84 episodes) | 71 | 74 |
| R3+F first-attempt failures / recovered | 13 / 9 | 10 / 7 |
| R3+F attempts used | 101 | 97 |
| D3 -> R3 fixed end to end, all 40 cases x 3 / held-out | 97/120 = 0.808 / 69/84 = 0.821 | 100/120 = 0.833 / 72/84 = 0.857 |
| Power estimate, B0 vs R3 | about 113 cases | about 113 cases (unchanged: B0 and R3 both gain on the corrected case) |

Confidence intervals, McNemar p-values and counts are generated from the stored verdicts (`report/results_tables_original_v1.md` holds the original tables; `report/results_tables.md` the corrected ones).
