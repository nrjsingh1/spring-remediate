"""Budget-matched retry baseline for R3+F (no API, no Docker; uses stored verdicts). Run with SR_RESULTS=results_v2 (corrected scoring).
R3+F episode k: attempt 1 = R3 repeat k (same prompt, same cached response), then up to two more attempts with error feedback.
R3-retry episode k (no feedback): attempt 1 = the same R3 repeat k, then, if it fails, the next R3 repeats (k+1, k+2 mod 3), which are independent samples from the
same prompt; the episode stops at the first fully correct attempt, as the feedback loop does (both use the tests as the stopping rule). Same attempt cap (3).
Output: RES/retry_baseline.md"""
import json, math, random, glob, statistics, collections
from eval.stats import ROOT, RES

held = set(json.loads((ROOT / "benchmark/split.json").read_text())["heldout"])
def load(cfg):
    d = {}
    for p in glob.glob(str(RES / cfg / "*/rep*/verdict.json")):
        v = json.loads(open(p).read())
        if v["case"] in held: d[(v["case"], v["rep"])] = v
    return d
r3, r3f = load("R3"), load("R3F"); cases = sorted({c for c, _ in r3})
# 1. are the first attempts identical?
same = sum(bool(r3f[(c, k)]["attempts"][0]["fully_correct"]) == bool(r3[(c, k)]["fully_correct"]) for c in cases for k in range(3))
# 2. episodes
retry = {}
for c in cases:
    for k in range(3):
        used, ok = 0, False
        for j in range(3):
            used += 1
            if r3[(c, (k + j) % 3)]["fully_correct"]: ok = True; break
        retry[(c, k)] = (ok, used)
fb = {(c, k): (bool(r3f[(c, k)]["fully_correct"]), len(r3f[(c, k)]["attempts"])) for c in cases for k in range(3)}
def summ(d): return sum(v[0] for v in d.values()), sum(v[1] for v in d.values()), len(d)
sr, ar, n = summ(retry); sf, af, _ = summ(fb); s1 = sum(bool(r3[(c, k)]["fully_correct"]) for c in cases for k in range(3))
rate = lambda d, c: sum(d[(c, k)][0] for k in range(3)) / 3
diff = [rate(fb, c) - rate(retry, c) for c in cases]; rng = random.Random(1); bs = sorted(sum(rng.choice(diff) for _ in diff) / len(diff) for _ in range(10000))
ba = [rate(retry, c) >= .5 for c in cases]; bb = [rate(fb, c) >= .5 for c in cases]
oa = sum(x and not y for x, y in zip(ba, bb)); ob = sum(y and not x for x, y in zip(ba, bb)); nn = oa + ob
p = 1.0 if nn == 0 else min(1.0, 2 * sum(math.comb(nn, i) for i in range(min(oa, ob) + 1)) / 2 ** nn)
L = ["# Budget-matched retry baseline for R3+F (held-out, 28 cases x 3 episodes)", "",
     f"First attempts identical to R3 repeat k in {same} of {n} episodes (outcome equality).", "",
     "| Episode type | Attempt cap | Successful episodes | Attempts used (total) | Mean attempts per episode |", "|---|---|---|---|---|",
     f"| R3 single attempt | 1 | {s1}/{n} = {s1/n:.3f} | {n} | 1.00 |",
     f"| R3-retry, no feedback (next R3 repeats) | 3 | {sr}/{n} = {sr/n:.3f} | {ar} | {ar/n:.2f} |",
     f"| R3+F, error feedback | 3 | {sf}/{n} = {sf/n:.3f} | {af} | {af/n:.2f} |", "",
     f"Paired difference R3+F minus R3-retry (per-case success rate): {statistics.mean(diff):+.4f}, 95% bootstrap CI [{bs[250]:+.4f}, {bs[9750]:+.4f}]; cases solved only by R3-retry {oa}, only by R3+F {ob}; exact McNemar p = {p:.3f}.", "",
     "Cases where the two differ: " + (", ".join(f"{c} (retry {rate(retry, c):.2f}, feedback {rate(fb, c):.2f})" for c in cases if rate(retry, c) != rate(fb, c)) or "none"), ""]
out = "\n".join(L); (RES / "retry_baseline.md").write_text(out); print(out)
