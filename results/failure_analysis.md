# Failure analysis (RQ5)

## Repair (dev set; one category per run)

| Category | B0 | R1 | R2 | R3 |
|---|---|---|---|
| fully correct | 31 | 34 | 27 | 33 |
| vulnerability remains | 0 | 1 | 4 | 0 |
| vulnerability removed but behaviour broken | 3 | 0 | 5 | 0 |
| does not compile | 2 | 1 | 0 | 1 |
| edit could not be applied (format/match) | 0 | 0 | 0 | 2 |
| model call failed | 0 | 0 | 0 | 0 |

Which cases fail most (any config):

- A-cwe502-petclinic-ms-05: vulnerability removed but behaviour broken (5 runs)
- A-cwe352-petclinic-ms-05: vulnerability remains (4 runs)
- A-cwe502-petclinic-ms-02: vulnerability removed but behaviour broken (3 runs)
- A-cwe502-petclinic-ms-02: does not compile (2 runs)
- A-cwe611-petclinic-ms-01: edit could not be applied (format/match) (2 runs)
- A-cwe611-petclinic-ms-01: does not compile (1 runs)
- A-cwe502-petclinic-ms-05: vulnerability remains (1 runs)
- A-cwe918-petclinic-ms-05: does not compile (1 runs)
