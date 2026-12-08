# spring-remediate

Research code for "Automated Vulnerability Remediation in Spring Boot Microservices Using Retrieval-Augmented Generation" (Research Methods in Computing, Montclair State University, Fall 2026).

Status (2026-12-06): all experiments finished and re-scored after two audits (Track A 40 cases, Track B 10 cases; D0 to D3, D3S; B0, R1 to R3, R3+F, B0S, R3S; end to end including D3 then B0; B1, BB0, BR1). Paper: `report/Research_Report_Neeraj_Singh.pdf` (source `report/paper/report.tex`). The older `report/experiment_report.md` is an early draft with pre-correction numbers (historical). Numbers are in `report/results_tables.md`, generated from the corrected scoring by `scripts/rebuild_corrected_report.sh`; original-scoring tables are kept in `report/results_tables_original_v1.md`.

## Run (summary)
    scripts/fetch_base_apps.sh                         # pinned base apps
    scripts/check_case.sh benchmark/cases/<id>         # a case is valid: security test fails before, passes after the fix
    uv run python kb/ingest.py                         # knowledge base
    uv run python -m pipeline.repair configs/r3.yaml dev     # repair (B0 b0, R1 r1, R2 r2, R3 r3, R3+F r3f)
    uv run python -m pipeline.detect configs/d3.yaml all     # detection D1 d1, D2 d2, D3 d3 (D0: scripts/run_d0.py)
    uv run python -m pipeline.endtoend D3 configs/r3.yaml all
    uv run python -m pipeline.repair_b configs/b1.yaml all   # Track B
    scripts/rebuild_corrected_report.sh [--pdf]       # corrected tables, figures, retry baseline, matrix (no API/Docker); SR_RESULTS=results_v2

## Layout
- `docker/`: pinned JDK and Maven image that builds and tests every case.
- `benchmark/`: base apps (pinned commits), cases (patch, labels, tests), test templates, dev/held-out split.
- `kb/`: knowledge-base sources and ingestion into ChromaDB.
- `pipeline/`: scan, detect, retrieve, repair, verify; `llm.py` is the only module that calls a model.
- `configs/`: one YAML per configuration (D0 to D3, B0 to R3).
- `eval/`: run experiments and score detection and repair.
- `results/`, `analysis/`, `report/`: outputs.

## Setup
Requires Docker, uv and Semgrep. Python 3.12 is pinned in `.python-version`.

    uv sync
    cp .env.example .env   # add your keys

Vulnerable apps run only inside local containers.

## License
The code in this repository is released under the MIT License (see `LICENSE`). Third-party material keeps its own licence: knowledge-base sources, the base applications and the real fix diffs are listed with their licences in `ATTRIBUTION.md`. Semgrep rules are not included.
