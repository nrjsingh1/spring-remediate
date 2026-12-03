# Failure analysis (RQ5)

## Repair (B0 to R3: all 40 cases x 3 repeats; R3F: held-out x 3; B0S, R3S: held-out x 1; one category per run)

| Category | B0 | R1 | R2 | R3 | R3F | B0S | R3S |
|---|---|---|---|---|---|---|---|
| fully correct | 93 | 103 | 94 | 104 | 80 | 26 | 26 |
| vulnerability remains | 6 | 7 | 7 | 3 | 1 | 1 | 1 |
| vulnerability removed but behaviour broken | 15 | 3 | 13 | 3 | 3 | 1 | 1 |
| does not compile | 5 | 7 | 6 | 5 | 0 | 0 | 0 |
| edit could not be applied (format/match) | 1 | 0 | 0 | 5 | 0 | 0 | 0 |
| model call failed | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

Which cases fail most (any config):

- A-cwe918-petclinic-ms-04: vulnerability removed but behaviour broken (17 runs)
- A-cwe22-petclinic-ms-04: vulnerability remains (15 runs)
- A-cwe89-petclinic-ms-01: does not compile (8 runs)
- A-cwe502-petclinic-ms-01: vulnerability removed but behaviour broken (6 runs)
- A-cwe79-petclinic-ms-01: vulnerability remains (6 runs)
- A-cwe502-petclinic-ms-05: vulnerability removed but behaviour broken (5 runs)
- A-cwe502-petclinic-ms-04: vulnerability removed but behaviour broken (5 runs)
- A-cwe352-petclinic-ms-05: vulnerability remains (4 runs)
- A-cwe352-petclinic-ms-04: vulnerability removed but behaviour broken (3 runs)
- A-cwe611-petclinic-ms-02: does not compile (3 runs)
