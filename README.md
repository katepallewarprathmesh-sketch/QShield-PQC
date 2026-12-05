# QShield-PQC

Post-quantum cryptographic assurance CLI, Python library, and GitHub Action. Companion project to [QShield](https://github.com/katepallewarprathmesh-sketch/QShield) (quantum circuit & supply-chain security).

- **CBOM & Reporting:** Generates schema-validated CycloneDX 1.6 CBOMs and SARIF 2.1.0 reports.
- **PQC Detectors (`QS-PQC-001`–`060`):** Flags quantum-vulnerable algorithms, KyberSlash timing leaks, compiler-introduced secret branches (opt-in experimental), unsafe hybrid KEM combiners, vulnerable library versions, size budget violations, missing PQC, and single-KEM lock-in.
- **Time-Indexed Policy Gates:** Bundled profiles for `ir8547`, `eo14412-hva`, and `cnsa2` evaluated at any `--as-of YYYY-MM-DD` date.
- **Post-Quantum Provenance:** Signs CBOM snapshots into DSSE v1.0 envelopes using ML-DSA (FIPS 204) with offline SLH-DSA (FIPS 205) root attestations and hash-chained snapshot logs.

> *Disclaimer:* QShield-PQC performs automated static and compiler-artifact detection, not formal verification or FIPS 140-3 module validation.

## Installation

```bash
pip install .
# With test dependencies:
pip install -e ".[dev]"
```

## CLI Usage

```bash
# Scan a repository
qshield-pqc scan . --profile ir8547 --cbom-out cbom.json --sarif-out results.sarif

# Forecast a future compliance deadline
qshield-pqc scan . --profile ir8547 --as-of 2031-01-01

# Enforce CNSA 2.0 strict gate
qshield-pqc scan . --profile cnsa2 --tier strict

# Validate an existing CBOM
qshield-pqc validate-cbom cbom.json

# Generate PQ keys, sign a CBOM, and verify
qshield-pqc keygen --out-dir ./pq-keys --profile nist-baseline
qshield-pqc sign cbom.json --key ./pq-keys/working.priv.json --out cbom.dsse.json --chain snapshots.jsonl
qshield-pqc verify cbom.dsse.json --key ./pq-keys/working.pub.json --profile nist-baseline --cbom cbom.json --chain snapshots.jsonl

# Inspect built-in rules and compliance profiles
qshield-pqc rules
qshield-pqc policies
```

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Pass / Verified / Valid |
| `1` | Gate failed / Verification failed / Invalid schema |
| `2` | Signing profile mismatch |
| `3` | Configuration or CLI argument error |
| `4` | Runtime error |

## Python API

Interact through the `QShieldClient` facade and abstract base classes in `qshield_pqc.interfaces`. Internal implementations reside under `qshield_pqc._internal` and are intentionally private.

```python
from datetime import date
from qshield_pqc import QShieldClient, ScanOptions

client = QShieldClient()
report = client.scan(
    ".",
    ScanOptions(profile="ir8547", tier="baseline", as_of=date(2026, 12, 5)),
)
print(report.summary.gate_passed, report.summary.total_findings)
```

### Extending via Abstract Interfaces

Plug in custom implementations of `SourceCollector`, `CryptoDetector`, `CbomEmitter`, `SarifEmitter`, `PolicyEvaluator`, or `ProvenanceProvider`:

```python
from qshield_pqc import CryptoDetector, DetectorResult, QShieldClient, ScanUnit

class CustomDetector(CryptoDetector):
    @property
    def detector_id(self) -> str:
        return "custom-detector"

    @property
    def detector_version(self) -> str:
        return "1.0.0"

    @property
    def supported_languages(self) -> frozenset[str]:
        return frozenset({"python"})

    def analyze(self, unit: ScanUnit) -> DetectorResult:
        return DetectorResult()

client = QShieldClient(extra_detectors=[CustomDetector()])
```

## Inline Source Annotations

```python
# qshield:migrate target=ML-DSA-65 due=2029-06-30 ticket=SEC-1042
# qshield:legacy-use reason="verify archived records" ticket=AUD-77
# qshield:budget max_sig_bytes=3000 max_pk_bytes=1500
# qshield:agility-provider interface=KEMProvider
```

## GitHub Action

```yaml
- uses: ./action
  with:
    path: .
    profile: ir8547
    tier: baseline
    fail-on: error
```

See `action/README.md` for workflow options.

## Repository Layout

```
├── action/                 # Composite GitHub Action
├── src/qshield_pqc/
│   ├── __init__.py         # Public API exports
│   ├── client.py           # QShieldClient facade
│   ├── interfaces.py       # Abstract base classes (ABC)
│   ├── models.py           # Public data models
│   ├── errors.py           # Domain exception hierarchy
│   ├── cli.py              # CLI adapter
│   ├── data/               # Bundled schemas, policies, advisories
│   └── _internal/          # Private encapsulated implementation
└── tests/                  # Black-box API & CLI test suite
```

## Development

```bash
pytest -v
```

## License

Apache-2.0 — see `LICENSE`.
