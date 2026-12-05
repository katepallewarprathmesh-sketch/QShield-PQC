# QShield-PQC GitHub Action

Run automated CycloneDX 1.6 CBOM generation, PQC implementation-assurance checks (`QS-PQC-001`..`060`), SARIF upload, and time-indexed CI gating on every PR.

## Quickstart Workflow

```yaml
name: QShield-PQC Assurance Gate
on:
  pull_request:
  schedule:
    - cron: "0 6 * * 1" # weekly 2031 readiness forecast

permissions:
  contents: read
  security-events: write

jobs:
  pqc-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ./action
        with:
          path: .
          profile: ir8547          # or eo14412-hva | cnsa2
          tier: baseline           # or strict
          fail-on: error
          cbom-out: qshield-cbom.json
          sarif-out: qshield-results.sarif

      - name: Forecast 2031 deprecation horizon
        if: github.event_name == 'schedule'
        uses: ./action
        with:
          path: .
          profile: ir8547
          as-of: "2031-01-01"
          fail-on: none
          upload-sarif: "false"
```

> **Disclaimer:** QShield-PQC provides automated static and compiler-artifact detection, not formal verification or FIPS 140-3 module validation.
