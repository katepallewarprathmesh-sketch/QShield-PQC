<div align="center">

# QShield-PQC

### Find outdated encryption, catch post-quantum bugs, and prepare for 2030+ compliance deadlines.

[![CI](https://github.com/katepallewarprathmesh-sketch/QShield-PQC/actions/workflows/ci.yml/badge.svg)](https://github.com/katepallewarprathmesh-sketch/QShield-PQC/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-38bdf8)](pyproject.toml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-77e3bd)](LICENSE)

[Quick Start](#quick-start) · [What It Checks](#what-it-checks) · [GitHub Action](#github-action) · [Python SDK](#python-sdk) · [Companion: QShield](https://github.com/katepallewarprathmesh-sketch/QShield)

</div>

---

## Table of Contents

- [What It Does](#what-it-does)
- [How It Works](#how-it-works)
- [Install](#install)
- [Quick Start](#quick-start)
- [What It Checks](#what-it-checks)
- [Compliance Profiles & Future Deadlines](#compliance-profiles--future-deadlines)
- [Signed Audit Reports](#signed-audit-reports)
- [GitHub Action](#github-action)
- [Inline Code Comments](#inline-code-comments)
- [Python SDK](#python-sdk)
- [CLI Commands & Exit Codes](#cli-commands--exit-codes)
- [Development](#development)
- [Related Projects & License](#related-projects--license)

---

## What It Does

Most software today relies on encryption like RSA, ECDSA, and Ed25519. Future quantum computers will be able to break those algorithms, so standards bodies are phasing them out starting in **2030**.

Moving to quantum-safe cryptography isn't just find-and-replace. Even when teams adopt new algorithms like ML-KEM or ML-DSA, small mistakes in code, compiler settings, or outdated libraries can leak secret keys.

**QShield-PQC** scans your repository locally and answers three questions:

1. **What cryptography do we use?** — Builds a complete, schema-validated inventory ([CycloneDX 1.6](https://cyclonedx.org/) CBOM) across Python, Go, C/C++, and lockfiles.
2. **Is our implementation safe?** — Catches real bugs like timing leaks, unsafe hybrid key combiners, and known vulnerabilities in PQC libraries.
3. **Are we on track for compliance?** — Checks your code against official transition dates (NIST IR 8547, EO 14412, CNSA 2.0) and can sign the report with quantum-resistant signatures for auditors.

Everything runs **100% on your own machine or CI runner**. Nothing is uploaded to external servers.

---

## How It Works

![QShield-PQC architecture](assets/architecture.svg)

Point `qshield-pqc` at a folder or file. It discovers source code and dependencies, runs 8 focused checks, applies your chosen policy profile, and outputs terminal tables, JSON, CBOM, and SARIF reports.

---

## Install

Requires **Python 3.11 or later**.

```bash
git clone https://github.com/katepallewarprathmesh-sketch/QShield-PQC.git
cd QShield-PQC
pip install .
```

To verify the install:

```bash
qshield-pqc version
```

---

## Quick Start

```bash
# 1. Scan your current project
qshield-pqc scan .

# 2. Save machine-readable CBOM and SARIF reports
qshield-pqc scan . --cbom-out cbom.json --sarif-out results.sarif

# 3. Preview what will fail in 2031 (without changing your code)
qshield-pqc scan . --profile ir8547 --as-of 2031-01-01

# 4. Scan only files changed in a pull request
qshield-pqc scan . --diff-base origin/main
```

### Example output

```text
QShield-PQC v0.1.0 · Static and compiler-artifact post-quantum cryptographic assurance engine.
Target: ./my-service | Profile: ir8547 (baseline) | As-Of: 2026-12-05 | Signing Profile: nist-baseline
Files scanned: 12 (skipped: 0) | Assets: 4 (3 unique) | Deps: 2
No cryptographic findings reported.
CBOM written → cbom.json (CycloneDX 1.6 schema validated)
Gate (error): PASS — gated errors=0, warnings=0, notes=0
```

> Test folders (`tests/`, `*_test.go`, `test_*.py`) are tagged as `test` automatically, so test fixtures won't break your production CI gate.

---

## What It Checks

| Rule | What it catches (in plain English) | Default | Strict |
|---|---|---|---|
| `QS-PQC-001` | Outdated or weak algorithms (RSA, ECDSA, Ed25519, SHA-1) or ones not allowed by your profile | `warning`* | `warning`* |
| `QS-PQC-010` | Secret-dependent division by `3329` in C code that can leak ML-KEM keys through timing (KyberSlash) | `warning` | `error` |
| `QS-PQC-011` | Conditional branches added by compilers on secret data (opt-in `--enable-asm-check` + toolchain matrix) | `warning` | `warning` |
| `QS-PQC-020` | Broken hybrid key exchanges (e.g., XORing keys or dropping a secret instead of using a KDF) | `error` | `error` |
| `QS-PQC-030` | Outdated PQC packages with known CVEs (`liboqs`, `circl`, `pypqc`, etc.) or non-production build flags | `error` | `error` |
| `QS-PQC-040` | Keys, signatures, or ciphertexts larger than your declared byte limit | `warning` | `error` |
| `QS-PQC-050` | Production code that uses vulnerable encryption with zero quantum-safe cryptography adopted | `error` | `error` |
| `QS-PQC-060` | Direct hard-coding to a single KEM library with no wrapper interface to swap it later | `note` | `warning` |

*\*Automatically escalates to `error` after your profile's deadline date or when a `qshield:migrate` due date passes.*

Run `qshield-pqc rules` to view the full catalog in your terminal.

---

## Compliance Profiles & Future Deadlines

Choose a built-in profile with `--profile`, and test any date with `--as-of YYYY-MM-DD`:

| Profile | Based On | Key Rules & Deadlines |
|---|---|---|
| `ir8547` *(default)* | **NIST IR 8547** | Deprecates RSA, ECDSA, EdDSA, and ECDH after **2030-12-31**; disallows after **2035-12-31**. Allows approved hybrids (such as TLS 1.3 `X25519MLKEM768` and X-Wing). |
| `eo14412-hva` | **EO 14412 / OMB M-26-15** | US federal high-value asset schedule: TLS 1.3 by **2030-01-02**, PQC key exchange by **2030-12-31**, PQC signatures by **2031-12-31**. |
| `cnsa2` | **NSA CNSA 2.0** | Strict high-security baseline: requires `ML-KEM-1024`, `ML-DSA-87`, and single-tree `LMS`/`XMSS` (disallows `HSS`/`XMSSMT`). |

You can also create your own YAML policy and pass `--policy my-policy.yaml` (use `extends: ir8547` to customize without rewriting everything).

---

## Signed Audit Reports

Need proof that a CBOM came from your build pipeline and hasn't been edited? Sign it with post-quantum digital signatures (**ML-DSA** working keys backed by an offline **SLH-DSA** root key) and record every scan in a hash-chained log:

```bash
# 1. Generate a key bundle once (choose nist-baseline or cnsa2)
qshield-pqc keygen --out-dir ./pq-keys --profile nist-baseline

# 2. Sign your CBOM and append it to an audit chain
qshield-pqc sign cbom.json \
  --key ./pq-keys/working.priv.json \
  --out cbom.dsse.json \
  --chain snapshots.jsonl

# 3. Verify the signature, file integrity, and profile strength
qshield-pqc verify cbom.dsse.json \
  --key ./pq-keys/working.pub.json \
  --profile nist-baseline \
  --cbom cbom.json \
  --chain snapshots.jsonl
```

If even one byte of the CBOM or audit log is changed, `verify` fails with exit code **`1`**. If someone tries to pass a weaker signature profile under `--profile cnsa2`, it fails with exit code **`2`**.

---

## GitHub Action

Add automated checks and GitHub Code Scanning alerts to any repository in one step:

```yaml
name: PQC Security Gate
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  qshield-pqc:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: katepallewarprathmesh-sketch/QShield-PQC/action@main
        with:
          path: .
          profile: ir8547
          tier: baseline
          fail-on: error
```

See [`action/README.md`](action/README.md) for all inputs, outputs, and scheduled 2031 forecast workflows.

---

## Inline Code Comments

Track migrations, historical archives, and size limits directly inside comments (`#`, `//`, `/*`):

| Comment | Purpose |
|---|---|
| `# qshield:migrate target=ML-DSA-65 due=2029-06-30 ticket=SEC-42` | Marks a planned upgrade (`note` until the due date, `error` once overdue) |
| `# qshield:legacy-use reason="verify old invoices" ticket=AUD-7` | Tags read-only historical verification / archived decryption |
| `# qshield:budget max_sig_bytes=3000 max_pk_bytes=1500` | Enforces maximum key or signature sizes (`QS-PQC-040`) |
| `# qshield:agility-provider interface=KEMProvider` | Declares an algorithm wrapper interface (`QS-PQC-060`) |

---

## Python SDK

Use `QShieldClient` to run scans, validate CBOMs, or sign artifacts directly from Python:

```python
from datetime import date
from qshield_pqc import QShieldClient, ScanOptions

client = QShieldClient()
report = client.scan(
    "./my-service",
    ScanOptions(profile="ir8547", tier="baseline", as_of=date(2026, 12, 5)),
)

print("Passed:", report.summary.gate_passed)
print("Findings:", report.summary.total_findings)
```

<details>
<summary><strong>Extending QShield-PQC with custom plugins (click to expand)</strong></summary>

Every stage of the pipeline is defined by an abstract base class in `qshield_pqc.interfaces` (`SourceCollector`, `CryptoDetector`, `CbomEmitter`, `SarifEmitter`, `PolicyEvaluator`, `ProvenanceProvider`). Pass your own implementation straight into `QShieldClient`:

```python
from qshield_pqc import CryptoDetector, DetectorResult, QShieldClient, ScanUnit

class MyCustomDetector(CryptoDetector):
    @property
    def detector_id(self) -> str:
        return "my-custom-detector"

    @property
    def detector_version(self) -> str:
        return "1.0.0"

    @property
    def supported_languages(self) -> frozenset[str]:
        return frozenset({"python"})

    def analyze(self, unit: ScanUnit) -> DetectorResult:
        return DetectorResult()

client = QShieldClient(extra_detectors=[MyCustomDetector()])
```

</details>

---

## CLI Commands & Exit Codes

| Command | What it does |
|---|---|
| `qshield-pqc scan <path>` | Scan files or a repository and emit reports |
| `qshield-pqc validate-cbom <file>` | Validate a JSON file against the CycloneDX 1.6 schema |
| `qshield-pqc keygen --out-dir <dir>` | Create an offline SLH-DSA root key + ML-DSA working key |
| `qshield-pqc sign <cbom> --key <priv>` | Sign a CBOM into a DSSE envelope (and optional snapshot log) |
| `qshield-pqc verify <env> --key <pub>` | Verify a signed DSSE envelope and optional chain |
| `qshield-pqc rules` | List all built-in security rules (add `--json` for scripts) |
| `qshield-pqc policies` | List bundled compliance profiles (add `--json` for scripts) |
| `qshield-pqc corpus --manifest <file>` | Run an external labelled benchmark corpus |
| `qshield-pqc version` | Print the installed version |

| Exit Code | Meaning |
|---|---|
| `0` | Passed / valid / verified |
| `1` | Policy gate failed, invalid schema, or tampered/invalid signature |
| `2` | Signing profile mismatch (e.g., verifying a baseline signature under `cnsa2`) |
| `3` | Invalid CLI flag, date, or configuration file |
| `4` | Unexpected runtime error |

---

## Development

```bash
git clone https://github.com/katepallewarprathmesh-sketch/QShield-PQC.git
cd QShield-PQC
pip install -e ".[dev]"
pytest -v -W error
```

<details>
<summary><strong>Repository layout</strong></summary>

```text
├── action/                  # Composite GitHub Action
├── assets/                  # README diagrams
├── src/qshield_pqc/
│   ├── __init__.py          # Public exports
│   ├── client.py            # QShieldClient entry point
│   ├── interfaces.py        # Abstract base classes (ABC)
│   ├── models.py            # Pydantic v2 data models
│   ├── errors.py            # Exception types
│   ├── cli.py               # Command-line interface
│   ├── py.typed             # Type-checking marker (PEP 561)
│   ├── data/                # Bundled schemas, policies, and advisories
│   └── _internal/           # Private engine implementation
└── tests/                   # Automated test suite
```

</details>

---

## Related Projects & License

- **[QShield](https://github.com/katepallewarprathmesh-sketch/QShield)** — Companion tool focused on quantum circuit and quantum software supply-chain security.
- Licensed under **Apache 2.0** — see [`LICENSE`](LICENSE) for details.
