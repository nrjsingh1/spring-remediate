# SpotBugs re-scan of repaired code (held-out, corrected scoring)

| Config | Runs | Fully correct (tests) | + no new in-scope SpotBugs finding | + no new SECURITY finding | Unknown (scan error) |
|---|---|---|---|---|---|
| B0 | 84 | 65 (0.77) | 65 (0.77) | 65 (0.77) | 0 |
| R1 | 84 | 72 (0.86) | 72 (0.86) | 72 (0.86) | 0 |
| R2 | 84 | 70 (0.83) | 70 (0.83) | 70 (0.83) | 0 |
| R3 | 84 | 74 (0.88) | 74 (0.88) | 74 (0.88) | 0 |
| R3F | 84 | 81 (0.96) | 81 (0.96) | 81 (0.96) | 0 |
| B0S | 28 | 27 (0.96) | 27 (0.96) | 27 (0.96) | 0 |
| R3S | 28 | 27 (0.96) | 27 (0.96) | 27 (0.96) | 0 |

Paired comparisons on the stricter outcome (fully correct and no new in-scope finding):

- B0 -> R1: gain +0.083, 95% CI [-0.071, +0.238], only B0 2, only R1 4, McNemar p = 0.688
- B0 -> R2: gain +0.060, 95% CI [-0.036, +0.179], only B0 0, only R2 2, McNemar p = 0.500
- B0 -> R3: gain +0.107, 95% CI [-0.036, +0.262], only B0 1, only R3 4, McNemar p = 0.375
- B0 -> R3F: gain +0.190, 95% CI [+0.071, +0.333], only B0 0, only R3F 5, McNemar p = 0.062
- B0 -> B0S: gain +0.190, 95% CI [+0.071, +0.333], only B0 0, only B0S 5, McNemar p = 0.062
- R3 -> R3F: gain +0.083, 95% CI [+0.012, +0.179], only R3 0, only R3F 2, McNemar p = 0.500

Reference patches with a new in-scope finding: 0 of 28; with a new SECURITY finding: 0 of 28; scan errors: 0.

New in-scope finding types among passing patches (run count): none
