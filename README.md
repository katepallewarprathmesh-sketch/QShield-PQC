# QShield-PQC

[![CI](https://github.com/katepallewarprathmesh-sketch/QShield-PQC/actions/workflows/ci.yml/badge.svg)](https://github.com/katepallewarprathmesh-sketch/QShield-PQC/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](pyproject.toml)

Post-quantum cryptographic assurance CLI, Python SDK, and GitHub Action — companion project to [QShield](https://github.com/katepallewarprathmesh-sketch/QShield).

| Capability | Standards & Output |
|---|---|
| **Cryptographic Inventory (CBOM)** | Strictly validated **CycloneDX 1.6** JSON with deterministic reproducibility |
| **Implementation Assurance (`QS-PQC-001`–`060`)** | Python, Go, and C AST checks for KyberSlash timing leaks, opt-in `objdump` secret-branch analysis, hybrid KEM combiners (TLS 1.3 `X25519MLKEM768` & X-Wing aware), per-advisory dependency CVEs, artifact byte budgets, and crypto-agility |
| **Time-Indexed Policy Gates** | Built-in **NIST IR 8547**, **EO 14412 / OMB M-26-15**, and **NSA CNSA 2.0** profiles with `--as-of YYYY-MM-DD` evaluation and YAML `extends:` inheritance |
| **Code Scanning Integration** | **SARIF 2.1.0** output + zero-config composite **GitHub Action** |
| **Post-Quantum Provenance** | **DSSE v1.0** CBOM signing using **ML-DSA-44 / ML-DSA-87** (FIPS 204), offline **SLH-DSA** (FIPS 205) root attestations, and append-only hash-chained snapshot logs |

## Installation

```bash
pip install .
```

With development/test dependencies:

```bash
pip install -e ".[dev]"
```

## CLI Usage

```bash
# Scan a repository and emit CycloneDX 1.6 CBOM + SARIF 2.1.0
qshield-pqc scan . --profile ir8547 --cbom-out cbom.json --sarif-out results.sarif

# Evaluate against a future compliance milestone
qshield-pqc scan . --profile ir8547 --as-of 2031-01-01

# Enforce CNSA 2.0 strict gate (ML-KEM-1024, ML-DSA-87, single-tree LMS/XMSS)
qshield-pqc scan . --profile cnsa2 --tier strict

# Validate an existing CBOM against CycloneDX 1.6
qshield-pqc validate-cbom cbom.json

# Generate PQ keys, sign a CBOM into a DSSE envelope + snapshot chain, and verify
qshield-pqc keygen --out-dir ./pq-keys --profile nist-baseline
qshield-pqc sign cbom.json --key ./pq-keys/working.priv.json --out cbom.dsse.json --chain snapshots.jsonl
qshield-pqc verify cbom.dsse.json --key ./pq-keys/working.pub.json --profile nist-baseline --cbom cbom.json --chain snapshots.jsonl

# List built-in rules and compliance profiles
qshield-pqc rules
qshield-pqc policies
```

### Rule Summary

| Rule | CWE | Baseline | Strict | Description |
|---|---|---|---|---|
| `QS-PQC-001` | `CWE-327` | `warning` | `warning` | Quantum-vulnerable or non-profile cryptographic algorithm (escalates on `--as-of` deadlines) |
| `QS-PQC-010` | `CWE-385` | `warning` | `error` | Secret-dependent division/modulo by `q=3329` (KyberSlash1/2) |
| `QS-PQC-011` | `CWE-385` | `warning` | `warning` | Compiler-introduced secret-dependent branch (opt-in `--enable-asm-check` + toolchain matrix) |
| `QS-PQC-020` | `CWE-326` | `error` | `error` | Unsafe hybrid KEM shared-secret combiner |
| `QS-PQC-030` | `CWE-937` | `error` | `error` | Vulnerable PQC library version or non-production build flag |
| `QS-PQC-040` | — | `warning` | `error` | Cryptographic artifact exceeds declared byte budget |
| `QS-PQC-050` | — | `error` | `error` | No post-quantum cryptography present in production |
| `QS-PQC-060` | — | `note` | `warning` | Single-KEM dependency without crypto-agility abstraction |

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Pass / Verified / Valid |
| `1` | Gate failed / Verification failed / Invalid schema |
| `2` | Signing profile mismatch |
| `3` | Configuration or CLI argument error |
| `4` | Runtime error |

## Python SDK

Interact through the `QShieldClient` facade and abstract base classes in `qshield_pqc.interfaces`.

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

class CustomRuleDetector(CryptoDetector):
    @property
    def detector_id(self) -> str:
        return "custom-rule-detector"

    @property
    def detector_version(self) -> str:
        return "1.0.0"

    @property
    def supported_languages(self) -> frozenset[str]:
        return frozenset({"python"})

    def analyze(self, unit: ScanUnit) -> DetectorResult:
        return DetectorResult()

client = QShieldClient(extra_detectors=[CustomRuleDetector()])
```

## Inline Source Annotations

Recognized exclusively inside source comments (`#`, `//`, `/*`):

```python
# qshield:migrate target=ML-DSA-65 due=2029-06-30 ticket=SEC-1042
# qshield:legacy-use reason="verify archived records" ticket=AUD-77
# qshield:budget max_sig_bytes=3000 max_pk_bytes=1500
# qshield:agility-provider interface=KEMProvider
```

## GitHub Action

```yaml
- uses: katepallewarprathmesh-sketch/QShield-PQC/action@main
  with:
    path: .
    profile: ir8547
    tier: baseline
    fail-on: error
```

See [`action/README.md`](action/README.md) for scheduled deadline forecasting and full workflow options.

## Repository Layout

```text
├── action/                 # Composite GitHub Action
├── src/qshield_pqc/
│   ├── __init__.py         # Public API exports
│   ├── client.py           # QShieldClient facade
│   ├── interfaces.py       # Abstract base classes (ABC)
│   ├── models.py           # Public data models
│   ├── errors.py           # Domain exception hierarchy
│   ├── cli.py              # CLI adapter
│   ├── py.typed            # PEP 561 typing marker
│   ├── data/               # Bundled schemas, policies, advisories
│   └── _internal/          # Encapsulated private implementation
└── tests/                  # Public API, security-hardening, and CLI test suite
```

## Testing

```bash
pytest -v -W error
```

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
