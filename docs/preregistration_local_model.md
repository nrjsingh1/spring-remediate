# Pre-registration: retrieval for repair with a local open-weights model

Written and committed on 2026-12-06, **before any held-out run with this model**. The git commit that adds this file is the timestamp. Any deviation from this plan will be reported as a deviation.

## Why
The main repair comparison (RQ2) was inconclusive: with the hosted cheap model the no-retrieval baseline already fixes 0.77 of held-out cases, leaving little room for retrieval to show an effect with 28 cases. A weaker model lowers the baseline. The original research plan already listed an optional open-weights 7B to 14B model run locally; this is that run, not a new question added after seeing results. It is still run after seeing the hosted-model results, and the report will say so.

## Hypotheses
- **Primary (H1):** on the 28 held-out Track A cases, R3L (guidelines and real patches retrieved) has a higher fully correct rate than B0L (no retrieval).
- **Secondary (descriptive):** R1L vs B0L, R2L vs B0L, R1L vs R3L.

## Design (fixed)
- Model: `qwen2.5-coder:7b` through Ollama (version 0.40.18) on one Apple M4 Pro, 24 GB. The model digest from `ollama list` is recorded with the results.
- Configurations: B0L, R1L, R2L, R3L = B0, R1, R2, R3 with the model replaced. Same prompts, system prompt, edit format, retrieval (k guidelines 3, k patches 2), harness, tests and oracle (the corrected tests, including CWE-22 case 04).
- Cases: the 28 frozen held-out cases. Repeats: 3 per case and configuration (336 runs). Temperature 0.5; seed = repeat index; context 16,384 tokens; at most 8,192 output tokens.
- No feedback loop, no strong model, no Track B in this run.

## Pilot (allowed before the held-out run)
- B0L on 2 development cases, 1 repeat, only to check that the model answers and that the harness runs.
- **No prompt, format or setting change is allowed after the pilot**, except a fix to the client code if the call itself fails (for example a timeout). If the model cannot produce edits that apply, that is a result and is reported as such.

## Analysis (fixed)
- Unit: the case; per-case success rate = mean of the 0/1 fully correct outcome over 3 repeats.
- Primary test: B0L vs R3L, paired bootstrap 95% CI of the mean per-case difference (10,000 resamples of cases, seed 1) and exact two-sided McNemar test on solved/not solved (solved = rate >= 0.5), alpha 0.05. One primary test, so no correction for it; secondary comparisons are descriptive.
- Also reported: pass@1, pass@3, failure categories (same definitions as the main study), edit-application rate, and runtime.
- All results are reported whatever their direction or significance. The cases are not extended, and the analysis is not changed, after seeing the results.

## Power (stated honestly)
Unknown in advance. If the baseline falls to about 0.3 to 0.5 and retrieval adds 0.25 or more, 28 cases may be enough; if the effect is about 0.1, it will not be. The run can end inconclusive.

## Deviations (added after the run, 2026-12-06)
- **Model digest:** not written into the result records during the run. It was recorded afterwards from the installed model's manifest (`results/local_run_record.json`). The manifest was written at 12:06:21, before the first model call (12:06:32), and the model was not pulled again, so it identifies the weights used.
- **Runtime:** reported in the paper (about 29 minutes wall-clock, from the runner's start and end stamps) and in `results/local_run_record.json`.
- No other deviation: prompts, settings, cases, repeats and the analysis are as planned.
