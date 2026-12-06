"""Paired statistics for repair configs on the same cases. Usage: uv run python -m eval.stats <cfgA> <cfgB> [dev|heldout|all]
Per case: mean of fully_correct over the repeats. Reports (1) paired bootstrap 95% CI of the difference in mean case success (resampling cases),
(2) exact McNemar test on the binary per-case outcome (success rate >= 0.5), (3) the discordant counts. With few cases the test has little power."""
import json, math, pathlib, random, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
import os as _os
RES = ROOT / _os.environ.get("SR_RESULTS", "results")   # results folder; SR_RESULTS=results_v2 reads the corrected verdicts

def case_rates(cfg, which):
    split = json.loads((ROOT / "benchmark/split.json").read_text()); by = {}
    for p in (RES / cfg).glob("*/rep*/verdict.json"):
        v = json.loads(p.read_text())
        if which != "all" and v["case"] not in split[which]: continue
        by.setdefault(v["case"], []).append(bool(v["fully_correct"]))
    return {c: sum(x) / len(x) for c, x in by.items()}

def mcnemar_exact(b, c):
    n = b + c
    if n == 0: return 1.0
    k = min(b, c); p = 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, p)

def compare(a, b, which, n_boot=10000, seed=1):
    ra, rb = case_rates(a, which), case_rates(b, which); cases = sorted(set(ra) & set(rb))
    d = [ra[c] - rb[c] for c in cases]; rng = random.Random(seed)
    boots = sorted(sum(rng.choice(d) for _ in d) / len(d) for _ in range(n_boot))
    ba = [ra[c] >= 0.5 for c in cases]; bb = [rb[c] >= 0.5 for c in cases]
    only_a = sum(x and not y for x, y in zip(ba, bb)); only_b = sum(y and not x for x, y in zip(ba, bb))
    return {"cases": len(cases), "mean_a": sum(ra[c] for c in cases) / len(cases), "mean_b": sum(rb[c] for c in cases) / len(cases),
            "diff": sum(d) / len(d), "ci": (boots[int(0.025 * n_boot)], boots[int(0.975 * n_boot)]), "only_a": only_a, "only_b": only_b, "p": mcnemar_exact(only_a, only_b)}

if __name__ == "__main__":
    a, b = sys.argv[1], sys.argv[2]; which = sys.argv[3] if len(sys.argv) > 3 else "all"
    r = compare(a, b, which)
    print(f"{a} vs {b} on {which}: {r['cases']} cases | mean {a} {r['mean_a']:.2f}, {b} {r['mean_b']:.2f} | diff {r['diff']:+.2f}, 95% CI [{r['ci'][0]:+.2f}, {r['ci'][1]:+.2f}] | "
          f"discordant: only {a} {r['only_a']}, only {b} {r['only_b']}, McNemar exact p = {r['p']:.3f}")
