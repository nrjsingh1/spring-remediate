#!/usr/bin/env bash
# Rebuild every number, table and figure of the paper from the CORRECTED scoring, from one source (results_v2), with no API or Docker runs.
# Order: corrected tree (also recomputes its end-to-end summaries) -> precision policies -> retry baseline -> tables -> figures -> execution matrix -> PDF (optional).
# Usage: scripts/rebuild_corrected_report.sh [--pdf]
set -euo pipefail
cd "$(dirname "$0")/.."
uv run python scripts/build_results_v2.py
[ -f results_v2/E2E_D3_R3/summary.md ] || { echo "results_v2 incomplete: stopping" >&2; exit 1; }
export SR_RESULTS=results_v2
uv run python -m eval.precision_policies > /dev/null
uv run python -m eval.retry_baseline > /dev/null && cp results_v2/retry_baseline.md results_rescore/retry_baseline.md
uv run python scripts/make_report_tables.py
uv run --with matplotlib --with numpy python report/make_figures.py
uv run python scripts/make_execution_matrix.py > /dev/null
if [ "${1:-}" = "--pdf" ]; then (cd report/paper && /Library/TeX/texbin/latexmk -pdf -interaction=nonstopmode -halt-on-error report.tex && cp report.pdf ../Research_Report_Neeraj_Singh.pdf && /Library/TeX/texbin/latexmk -c); fi
echo "rebuilt from results_v2 (corrected scoring)"
