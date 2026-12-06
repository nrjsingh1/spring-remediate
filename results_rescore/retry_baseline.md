# Budget-matched retry baseline for R3+F (held-out, 28 cases x 3 episodes)

First attempts identical to R3 repeat k in 84 of 84 episodes (outcome equality).

| Episode type | Attempt cap | Successful episodes | Attempts used (total) | Mean attempts per episode |
|---|---|---|---|---|
| R3 single attempt | 1 | 74/84 = 0.881 | 84 | 1.00 |
| R3-retry, no feedback (next R3 repeats) | 3 | 78/84 = 0.929 | 101 | 1.20 |
| R3+F, error feedback | 3 | 81/84 = 0.964 | 97 | 1.15 |

Paired difference R3+F minus R3-retry (per-case success rate): +0.0357, 95% bootstrap CI [+0.0000, +0.1071]; cases solved only by R3-retry 0, only by R3+F 1; exact McNemar p = 1.000.

Cases where the two differ: A-cwe502-petclinic-ms-03 (retry 0.00, feedback 1.00)
