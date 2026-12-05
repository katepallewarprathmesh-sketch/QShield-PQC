# QShield-PQC GitHub Action

Run automated CycloneDX 1.6 CBOM generation, post-quantum cryptographic assurance checks (`QS-PQC-001`–`060`), SARIF 2.1.0 Code Scanning upload, and time-indexed CI gating on every pull request.

## Quickstart Workflow

```yaml
name: QShield-PQC Assurance Gate
on:
  pull_request:
  schedule:
    - cron: "0 6 * * 1" # Weekly 2031 readiness forecast

permissions:
  contents: read
  security-events: write

jobs:
  pqc-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: katepallewarprathmesh-sketch/QShield-PQC/action@main
        with:
          path: .
          profile: ir8547          # ir8547 | eo14412-hva | cnsa2
          tier: baseline           # baseline | strict
          fail-on: error
          cbom-out: qshield-cbom.json
          sarif-out: qshield-results.sarif

      - name: Forecast 2031 deprecation horizon
        if: github.event_name == 'schedule'
        uses: katepallewarprathmesh-sketch/QShield-PQC/action@main
        with:
          path: .
          profile: ir8547
          as-of: "2031-01-01"
          fail-on: none
          upload-sarif: "false"
```
