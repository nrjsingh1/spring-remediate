"""Figures for the paper (vector PDF, report/figures/). Run: uv run --with matplotlib --with numpy python report/make_figures.py
Repair and statistics are computed from results/*/verdict.json (same code as eval/stats.py). Detection and end-to-end numbers are parsed from the
generated report/results_tables.md so figures and tables cannot disagree. Colour rules: one fixed colour per configuration in every figure,
one hue (blue) for magnitude, no dual axes; palettes checked with the dataviz validator."""
import json, pathlib, re, sys, collections, random
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch

ROOT = pathlib.Path(__file__).resolve().parent.parent
import os as _os
RES = ROOT / _os.environ.get("SR_RESULTS", "results")   # results folder; SR_RESULTS=results_v2 reads the corrected verdicts
sys.path.insert(0, str(ROOT))
from eval.stats import case_rates, compare           # noqa: E402
from eval.failures import repair_category            # noqa: E402

OUT = ROOT / "report/figures"; OUT.mkdir(exist_ok=True)
INK, MUTED, GRID = "#191919", "#666666", "#e3e3e3"
BLUE, ORANGE, AQUA, VIOLET, YELLOW, MAGENTA, GRAY = "#257de0", "#f47230", "#00b894", "#6a4ce2", "#f2a600", "#ee7fac", "#8a8a8a"
CFG_COLOR = {"B0": GRAY, "R1": BLUE, "R2": ORANGE, "R3": AQUA, "R3F": VIOLET, "B0S": GRAY, "R3S": AQUA}
CFG_LABEL = {"B0": "B0  no retrieval", "R1": "R1  guidelines", "R2": "R2  real patches", "R3": "R3  both",
             "R3F": "R3+F  both + feedback", "B0S": "B0S  strong model", "R3S": "R3S  strong model"}
plt.rcParams.update({"font.size": 8, "axes.edgecolor": MUTED, "axes.labelcolor": INK, "text.color": INK, "xtick.color": MUTED, "ytick.color": MUTED,
                     "axes.spines.top": False, "axes.spines.right": False, "pdf.fonttype": 42, "axes.linewidth": 0.6, "hatch.linewidth": 0.6})
split = json.loads((ROOT / "benchmark/split.json").read_text()); HELD = set(split["heldout"])
tables = (ROOT / "report/results_tables.md").read_text()

def save(fig, name): fig.savefig(OUT / f"{name}.pdf", bbox_inches="tight"); plt.close(fig); print("wrote", name)

# ---------- data: detection (parsed from the generated tables) ----------
def section(title_start):
    i = tables.index(title_start); j = tables.find("\n#", i + 5); return tables[i:j if j > 0 else len(tables)]
def md_rows(block):
    return [[c.strip() for c in l.strip("|").split("|")] for l in block.splitlines() if l.startswith("|") and not l.startswith("|---")]
det_all = {r[0]: r for r in md_rows(section("## All 40 cases"))[1:]}
recall_type = md_rows(section("## Recall by weakness type"))
cwes = recall_type[0][1:]; rt = {r[0]: [float(x) for x in r[1:]] for r in recall_type[1:]}

# ---------- Figure 1: detection ----------
dets = ["D0", "D1", "D2", "D3", "D3S"]
fig, ax = plt.subplots(1, 2, figsize=(6.6, 2.5), gridspec_kw={"width_ratios": [1, 1.25]})
a = ax[0]; y = np.arange(len(dets))[::-1]
rec = [float(det_all[d][4]) for d in dets]; f1 = [float(det_all[d][5]) for d in dets]   # columns: Config, Cases, Repeats, Precision, Recall, F1
a.barh(y + 0.19, rec, 0.34, color=BLUE, label="Recall"); a.barh(y - 0.19, f1, 0.34, color="#9cc3ee", label="F1")
for k, (yi, r, f) in enumerate(zip(y, rec, f1)):
    a.text(r + 0.015, yi + 0.19, f"{r:.2f}" + ("  recall" if k == 0 else ""), va="center", fontsize=7, color=INK)
    a.text(f + 0.015, yi - 0.19, f"{f:.2f}" + ("  F1" if k == 0 else ""), va="center", fontsize=7, color=MUTED)
a.set_yticks(y); a.set_yticklabels(["D0 Semgrep", "D1 LLM", "D2 LLM + retrieval", "D3 hybrid", "D3S hybrid, strong*"]); a.set_xlim(0, 1.12)
a.set_xlabel("Score (precision 1.00 under the primary policy)"); a.xaxis.grid(True, color=GRID, lw=0.5); a.set_axisbelow(True)
a.set_title("(a) Recall and F1", loc="left", fontsize=8.5)
b = ax[1]; M = np.array([rt[d] for d in dets]); im = b.imshow(M, cmap=matplotlib.colors.LinearSegmentedColormap.from_list("blue", ["#f1f6fc", BLUE]), vmin=0, vmax=1, aspect="auto")
b.set_xticks(range(len(cwes))); b.set_xticklabels([c.replace("CWE-", "") for c in cwes], fontsize=7); b.set_xlabel("CWE number"); b.set_yticks(range(len(dets))); b.set_yticklabels(dets)
for i in range(M.shape[0]):
    for j in range(M.shape[1]): b.text(j, i, f"{M[i, j]:.2f}", ha="center", va="center", fontsize=6.5, color="white" if M[i, j] > 0.85 else INK)
for s in b.spines.values(): s.set_visible(False)
b.tick_params(length=0); b.set_title("(b) Recall by weakness type", loc="left", fontsize=8.5)
fig.text(0.01, -0.04, "* D3S: held-out cases only, 1 repeat. D0 to D3: all 40 cases, D1 to D3 with 3 repeats.", fontsize=6.5, color=MUTED)
fig.tight_layout(); save(fig, "fig_detection")

# ---------- repair data (held-out) ----------
def per_case(cfg): return case_rates(cfg, "heldout")
def boot_ci(vals, n=10000, seed=1):
    rng = np.random.default_rng(seed); v = np.array(vals); bs = rng.choice(v, (n, len(v))).mean(1); return np.percentile(bs, [2.5, 97.5])
def pass3(cfg):
    by = collections.defaultdict(list)
    for p in (RES / cfg).glob("*/rep*/verdict.json"):
        v = json.loads(p.read_text())
        if v["case"] in HELD: by[v["case"]].append(bool(v["fully_correct"]))
    return np.mean([any(x) for x in by.values()])
order = ["B0", "R1", "R2", "R3", "R3F", "B0S", "R3S"]
stat = {}
for c in order:
    r = per_case(c); vals = list(r.values()); stat[c] = (np.mean(vals), *boot_ci(vals), pass3(c), len(vals))

# ---------- Figure 2: repair rate with CI ----------
SHORT = {"B0": "B0", "R1": "R1", "R2": "R2", "R3": "R3", "R3F": "R3+F", "B0S": "B0S", "R3S": "R3S"}
fig, a = plt.subplots(figsize=(3.4, 2.5)); y = np.arange(len(order))[::-1]
for yi, c in zip(y, order):
    m, lo, hi, p3, n = stat[c]
    a.plot([lo, hi], [yi, yi], color=CFG_COLOR[c], lw=1.6, solid_capstyle="butt")
    a.plot([m], [yi], "o", ms=6.5, mfc=CFG_COLOR[c] if c not in ("B0S", "R3S") else "white", mec=CFG_COLOR[c], mew=1.6, zorder=3)
    a.text(1.03, yi, f"{m:.2f}", va="center", fontsize=6.5, color=INK)
a.set_yticks(y); a.set_yticklabels([SHORT[c] for c in order], fontsize=7); a.set_xlim(0.45, 1.1); a.set_xlabel("Fully correct, held-out (28 cases); bar = 95% CI", fontsize=6.5); a.tick_params(axis="x", labelsize=6.5)
a.xaxis.grid(True, color=GRID, lw=0.5); a.set_axisbelow(True); a.axhline(1.5, color=GRID, lw=0.8)
a.legend(handles=[plt.Line2D([], [], marker="o", color=MUTED, mfc=MUTED, ls="", label="cheap model, 3 repeats"), plt.Line2D([], [], marker="o", color=MUTED, mfc="white", mew=1.4, ls="", label="strong model, 1 repeat")],
         frameon=False, fontsize=6, loc="lower left", borderaxespad=0.2)
fig.tight_layout(); save(fig, "fig_repair")

# ---------- Figure 3: paired differences vs B0 ----------
pairs = [("R1", "R1"), ("R2", "R2"), ("R3", "R3"), ("R3F", "R3+F"), ("B0S", "B0S"), ("R3S", "R3S")]
fig, a = plt.subplots(figsize=(3.4, 2.3)); y = np.arange(len(pairs))[::-1]
for yi, (c, lab) in zip(y, pairs):
    r = compare("B0", c, "heldout"); d = -r["diff"]; lo, hi = -r["ci"][1], -r["ci"][0]
    sig = lo > 0 or hi < 0
    a.plot([lo, hi], [yi, yi], color=CFG_COLOR[c], lw=1.6); a.plot([d], [yi], "o", ms=6, color=CFG_COLOR[c], mfc=CFG_COLOR[c] if sig else "white", mew=1.5, zorder=3)
    a.text(0.43, yi, f"{d:+.2f} [{lo:+.2f}, {hi:+.2f}]", va="center", fontsize=6.3, color=INK)
a.axvline(0, color=MUTED, lw=0.8); a.set_yticks(y); a.set_yticklabels([l for _, l in pairs], fontsize=7); a.set_xlim(-0.2, 0.78)
a.set_xticks([-0.2, 0, 0.2, 0.4]); a.tick_params(axis="x", labelsize=6.5); a.set_xlabel("Gain over B0 (held-out); bar = 95% CI", fontsize=6.5)
a.xaxis.grid(True, color=GRID, lw=0.5); a.set_axisbelow(True)
fig.text(0.01, -0.06, "Filled marker: CI excludes 0.", fontsize=6, color=MUTED)
fig.tight_layout(); save(fig, "fig_gain")

# ---------- Figure 4: repair by weakness type ----------
def rate_by_cwe(cfg):
    d = collections.defaultdict(list)
    for p in (RES / cfg).glob("*/rep*/verdict.json"):
        v = json.loads(p.read_text())
        if v["case"] in HELD: d[v["cwe"]].append(bool(v["fully_correct"]))
    return {k: (np.mean(x), len(x)) for k, x in d.items()}
cw = ["CWE-89", "CWE-22", "CWE-79", "CWE-918", "CWE-502", "CWE-611", "CWE-352", "CWE-200"]
rows = {c: rate_by_cwe(c) for c in order}
M = np.array([[rows[c].get(w, (np.nan, 0))[0] for w in cw] for c in order])
fig, a = plt.subplots(figsize=(3.4, 2.3))
im = a.imshow(M, cmap=matplotlib.colors.LinearSegmentedColormap.from_list("blue", ["#f1f6fc", BLUE]), vmin=0, vmax=1, aspect="auto")
a.set_xticks(range(len(cw))); a.set_xticklabels([c.replace("CWE-", "") for c in cw], fontsize=6.5); a.set_xlabel("CWE number", fontsize=6.5); a.set_yticks(range(len(order))); a.set_yticklabels([SHORT[c] for c in order], fontsize=6.5)
for i in range(M.shape[0]):
    for j in range(M.shape[1]): a.text(j, i, f"{M[i, j]:.2f}", ha="center", va="center", fontsize=5.8, color="white" if M[i, j] > 0.85 else INK)
for s in a.spines.values(): s.set_visible(False)
a.tick_params(length=0); fig.tight_layout(); save(fig, "fig_repair_by_cwe")

# ---------- Figure 5: failure categories ----------
cats = [("fully correct", BLUE), ("vulnerability remains", ORANGE), ("vulnerability removed but behaviour broken", VIOLET), ("does not compile", YELLOW), ("edit could not be applied (format/match)", MAGENTA)]
short = {"fully correct": "Fully correct", "vulnerability remains": "Vulnerability remains", "vulnerability removed but behaviour broken": "Fixed, but behaviour broken",
         "does not compile": "Does not compile", "edit could not be applied (format/match)": "Edit not applied"}
fcfg = ["B0", "R1", "R2", "R3", "R3F"]
counts = {}
for c in fcfg:
    cnt = collections.Counter(repair_category(json.loads(p.read_text())) for p in (RES / c).glob("*/rep*/verdict.json")
                              if json.loads(p.read_text())["case"] in HELD)
    counts[c] = cnt
fig, a = plt.subplots(figsize=(3.4, 2.7)); y = np.arange(len(fcfg))[::-1]
for yi, c in zip(y, fcfg):
    tot = sum(counts[c].values()); left = 0
    for cat, col in cats:
        w = counts[c].get(cat, 0) / tot
        if w > 0:
            a.barh(yi, w, left=left, color=col, height=0.55, edgecolor="white", linewidth=1.2)
            if w >= 0.06: a.text(left + w / 2, yi, f"{w * 100:.0f}", ha="center", va="center", fontsize=6, color="white" if col in (BLUE, VIOLET) else INK)
        left += w
a.set_yticks(y); a.set_yticklabels(["B0", "R1", "R2", "R3", "R3+F"], fontsize=7); a.set_xlim(0, 1); a.set_xticks([0, 0.25, 0.5, 0.75, 1.0]); a.set_xticklabels(["0", "25", "50", "75", "100"], fontsize=6.5); a.set_xlabel("Share of runs (%), held-out, 84 runs each", fontsize=7)
a.legend(handles=[Patch(color=col, label=short[cat]) for cat, col in cats], ncol=2, frameon=False, fontsize=6.3, loc="upper center", bbox_to_anchor=(0.42, -0.2), columnspacing=1.0, handlelength=1.2)
fig.tight_layout(); save(fig, "fig_failures")

# ---------- Figure 6: end to end ----------
def e2e(name):
    t = (RES / name / "summary.md").read_text(); r = [l for l in t.splitlines() if l.startswith("| all")][0]
    c = [x.strip() for x in r.strip("|").split("|")]; return float(c[2]), float(c[3]), float(c[4])
pipes = [("D3 then R3\n(hybrid, retrieval)", e2e("E2E_D3_R3"), BLUE), ("D0 then B0\n(Semgrep, none)", e2e("E2E_D0_B0"), GRAY)]
fig, a = plt.subplots(figsize=(3.3, 2.4)); w = 0.32; x = np.arange(2)
for k, (name, (det, fixed, given), col) in enumerate(pipes):
    a.bar(x[k] - w / 2 - 0.01, det, w, color="#c9ccd1" if col == GRAY else "#9cc3ee"); a.bar(x[k] + w / 2 + 0.01, fixed, w, color=col)
    a.text(x[k] - w / 2 - 0.01, det + 0.02, f"{det:.2f}", ha="center", fontsize=6.5); a.text(x[k] + w / 2 + 0.01, fixed + 0.02, f"{fixed:.2f}", ha="center", fontsize=6.5)
a.set_xticks(x); a.set_xticklabels([p[0] for p in pipes], fontsize=6.5); a.set_ylim(0, 1.18); a.set_ylabel("Share of vulnerabilities", fontsize=7)
fig.text(0.01, -0.05, "40 cases x 3 repeats.", fontsize=6.5, color=MUTED)
a.yaxis.grid(True, color=GRID, lw=0.5); a.set_axisbelow(True)
a.legend(handles=[Patch(color="#9cc3ee", label="Detected"), Patch(color=BLUE, label="Fixed end to end")], frameon=False, fontsize=6.5, loc="upper right")
fig.tight_layout(); save(fig, "fig_endtoend")

# ---------- Figure 7: Track B ----------
def rate_b(cfg):
    d = collections.defaultdict(list)
    for p in (RES / cfg).glob("*/rep*/verdict.json"): v = json.loads(p.read_text()); d[v["case"]].append(bool(v["fully_correct"]))
    return {k: np.mean(x) for k, x in d.items()}
tb = {c: rate_b(c) for c in ("B1", "BB0", "BR1")}; cases = sorted(tb["B1"])
M = np.array([[tb[c][k] for c in ("B1", "BB0", "BR1")] for k in cases])
fig, a = plt.subplots(figsize=(3.3, 3.0))
a.imshow(M, cmap=matplotlib.colors.LinearSegmentedColormap.from_list("blue", ["#f1f6fc", BLUE]), vmin=0, vmax=1, aspect="auto")
a.set_xticks(range(3)); a.set_xticklabels(["B1\nrule-\nbased", "BB0\nLLM", "BR1\nLLM +\nretrieval"], fontsize=6.5); a.xaxis.tick_top()
a.set_yticks(range(len(cases))); a.set_yticklabels([k.split("-", 2)[2] for k in cases], fontsize=6.5)
for i in range(M.shape[0]):
    for j in range(M.shape[1]): a.text(j, i, f"{M[i, j]:.2f}", ha="center", va="center", fontsize=6.3, color="white" if M[i, j] > 0.85 else INK)
for s in a.spines.values(): s.set_visible(False)
a.tick_params(length=0)
for j, c in enumerate(("B1", "BB0", "BR1")): a.text(j, len(cases) - 0.35, f"mean {M[:, j].mean():.2f}", ha="center", va="top", fontsize=6.5, color=INK, fontweight="bold")
a.set_ylim(len(cases) + 0.25, -0.5)
fig.tight_layout(); save(fig, "fig_trackb")
print("done")
