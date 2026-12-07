"""Summarise the SpotBugs re-scan (docs/spotbugs_recheck_plan.md). Reads results/spotbugs_recheck/runs.json and the corrected verdicts (results_v2).
Same paired statistics as eval/stats.py (per-case rate, bootstrap 10,000 seed 1, exact McNemar on rate >= 0.5). Writes results/spotbugs_recheck/summary.md."""
import json, math, random, pathlib, collections
ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "results/spotbugs_recheck"; V2 = ROOT / "results_v2"
HELD = json.loads((ROOT / "benchmark/split.json").read_text())["heldout"]
CONFIGS = ["B0", "R1", "R2", "R3", "R3F", "B0S", "R3S"]
runs = json.loads((OUT / "runs.json").read_text())
scan = {(r["config"], r["case"], r["rep"]): r for r in runs if r["kind"] == "patch"}
ref = [r for r in runs if r["kind"] == "reference"]
def outcomes(cfg, strict):
    d = collections.defaultdict(list)
    for case in HELD:
        for vp in sorted((V2 / cfg / case).glob("rep*/verdict.json")):
            v = json.loads(vp.read_text()); ok = bool(v["fully_correct"])
            if ok and strict:
                s = scan.get((cfg, case, v["rep"]))
                if s is None or s["error"]: ok = None          # unknown
                else: ok = not s[strict]
            d[case].append(ok)
    return d
def rate(d): xs = [x for v in d.values() for x in v]; known = [x for x in xs if x is not None]; return sum(known), len(xs), xs.count(None)
def compare(a, b):
    ca, cb = {c: sum(1 for x in v if x) / len(v) for c, v in a.items()}, {c: sum(1 for x in v if x) / len(v) for c, v in b.items()}
    cs = sorted(set(ca) & set(cb)); d = [cb[c] - ca[c] for c in cs]; rng = random.Random(1)
    bs = sorted(sum(rng.choice(d) for _ in d) / len(d) for _ in range(10000))
    oa = sum(ca[c] >= .5 and cb[c] < .5 for c in cs); ob = sum(cb[c] >= .5 and ca[c] < .5 for c in cs); n = oa + ob
    p = 1.0 if n == 0 else min(1.0, 2 * sum(math.comb(n, i) for i in range(min(oa, ob) + 1)) / 2 ** n)
    return sum(d) / len(d), bs[250], bs[9750], oa, ob, p
L = ["# SpotBugs re-scan of repaired code (held-out, corrected scoring)", "",
     "| Config | Runs | Fully correct (tests) | + no new in-scope SpotBugs finding | + no new SECURITY finding | Unknown (scan error) |", "|---|---|---|---|---|---|"]
for c in CONFIGS:
    t = rate(outcomes(c, None)); p = rate(outcomes(c, "new_primary")); s = rate(outcomes(c, "new_security"))
    L.append(f"| {c} | {t[1]} | {t[0]} ({t[0]/t[1]:.2f}) | {p[0]} ({p[0]/p[1]:.2f}) | {s[0]} ({s[0]/s[1]:.2f}) | {p[2]} |")
L += ["", "Paired comparisons on the stricter outcome (fully correct and no new in-scope finding):", ""]
for a, b in (("B0", "R1"), ("B0", "R2"), ("B0", "R3"), ("B0", "R3F"), ("B0", "B0S"), ("R3", "R3F")):
    g, lo, hi, oa, ob, p = compare(outcomes(a, "new_primary"), outcomes(b, "new_primary"))
    L.append(f"- {a} -> {b}: gain {g:+.3f}, 95% CI [{lo:+.3f}, {hi:+.3f}], only {a} {oa}, only {b} {ob}, McNemar p = {p:.3f}")
newp = collections.Counter(); 
for r in runs:
    if r["kind"] == "patch" and r["new_primary"]: 
        for t in r["new_primary"]: newp[t[0]] += 1
L += ["", f"Reference patches with a new in-scope finding: {sum(1 for r in ref if r['new_primary'])} of {len(ref)}; with a new SECURITY finding: {sum(1 for r in ref if r['new_security'])} of {len(ref)}; scan errors: {sum(1 for r in ref if r['error'])}.",
      "", "New in-scope finding types among passing patches (run count): " + (", ".join(f"{k} {v}" for k, v in newp.most_common()) or "none"), ""]
(OUT / "summary.md").write_text("\n".join(L)); print("\n".join(L))
