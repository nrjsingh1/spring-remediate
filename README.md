# spring-remediate

Research code for "Automated Vulnerability Remediation in Spring Boot Microservices Using Retrieval-Augmented Generation" (Research Methods in Computing, Montclair State University, Fall 2026).

Status: work in progress. No results yet.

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
