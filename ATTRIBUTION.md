# Attribution and licences of knowledge-base sources

Fetched 2026-12-02 into `kb/sources/` (see `scripts/fetch_patches.py`; the other downloads are plain `curl`/`gh api` calls of the URLs below).
Check each licence again before this repository is made public.

| Source | Used for | Licence / terms |
|---|---|---|
| OWASP Cheat Sheet Series (github.com/OWASP/CheatSheetSeries, `cheatsheets/*.md`, 14 sheets) | guideline chunks | CC BY-SA 4.0: attribution required, share-alike |
| MITRE CWE v5.0 (cwe.mitre.org/data/xml/cwec_latest.xml.zip) | description and mitigation chunks for the 8 CWEs | MITRE CWE terms of use: free to use with attribution to The MITRE Corporation. The XML itself is not tracked in git. |
| Spring Security docs `csrf.adoc` and Spring Boot docs `actuator/endpoints.adoc` (GitHub, `main`) | guideline chunks | Apache License 2.0 |
| Vul4J dataset (github.com/tuhh-softsec/vul4j, `dataset/vul4j_dataset.csv`) and the fix commits it points to (26 diffs, 8 CWE types) | patch chunks (real, validated fixes) | each fix keeps the licence of its own project (mostly Apache-2.0); Vul4J metadata licence to be checked |
| Spring Boot 2.7.18 docs (`using/build-systems.adoc`, `howto/build.adoc`, GitHub tag v2.7.18) and Apache Maven site guide `introduction-to-dependency-mechanism.md` (github.com/apache/maven-site) | Track B guidance chunks (collection `dependency_guidelines`, 41 chunks, `kb/ingest_b.py`), fetched 2026-12-05 | Apache License 2.0 |
| Semgrep rules (pinned commit) | detection D0, not in the knowledge base | Semgrep Rules License v1.0 (not open source; not committed) |

Not in the knowledge base: any benchmark case, its reference patch or its labels. The cases are injected code, not public fixes.
Known gap: no real fix for CWE-89 (SQL injection) in Vul4J, only 1 each for CWE-352 and CWE-200. R2 (patches only) has little to retrieve for those types.
