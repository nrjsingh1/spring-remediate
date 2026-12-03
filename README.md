# spring-remediate

Research code for "Automated Vulnerability Remediation in Spring Boot Microservices Using Retrieval-Augmented Generation" (Research Methods in Computing, Montclair State University, Fall 2026).

Status (2026-12-02): benchmark built (Track A 40 cases, Track B 10 cases), pipelines written, dev-set results for D0, D1 (partial), B0, R1 to R3, B1. Held-out runs and the report are in progress. Numbers are only in `report/results_tables.md` (generated); do not trust any number elsewhere.

## Run (summary)
    scripts/fetch_base_apps.sh                         # pinned base apps
    scripts/check_case.sh benchmark/cases/<id>         # a case is valid: security test fails before, passes after the fix
    uv run python kb/ingest.py                         # knowledge base
    uv run python -m pipeline.repair configs/r3.yaml dev     # repair (B0 b0, R1 r1, R2 r2, R3 r3, R3+F r3f)
    uv run python -m pipeline.detect configs/d3.yaml all     # detection D1 d1, D2 d2, D3 d3 (D0: scripts/run_d0.py)
    uv run python -m pipeline.endtoend D3 configs/r3.yaml all
    uv run python -m pipeline.repair_b configs/b1.yaml all   # Track B
    uv run python scripts/make_report_tables.py        # all tables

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
