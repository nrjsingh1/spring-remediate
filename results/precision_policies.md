# Precision under two duplicate-alert policies

| Config | Runs | Alerts hitting an already-matched label (extra duplicates) | Precision, dedup (primary) | Precision, strict (sensitivity) | Recall |
|---|---|---|---|---|---|
| D0 | 40 | 5 | 1.000 | 0.783 | 0.450 |
| D1 | 120 | 2 | 1.000 | 0.984 | 0.983 |
| D2 | 120 | 0 | 1.000 | 1.000 | 0.958 |
| D3 | 120 | 15 | 1.000 | 0.885 | 0.958 |
| D3S | 28 | 4 | 1.000 | 0.875 | 1.000 |
