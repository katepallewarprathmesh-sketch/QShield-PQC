"""Black-box artifact tests validating CycloneDX 1.6 CBOM and SARIF 2.1.0 outputs."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

from qshield_pqc import QShieldClient, ScanOptions


def test_cbom_and_sarif_strict_validation_and_determinism(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "from pqcrypto import ml_kem_768, ml_dsa_65\n"
        "rsa.generate_private_key(65537, 2048)\n"
        "ml_kem_768.keygen()\n"
        "ml_dsa_65.keygen()\n",
        encoding="utf-8",
    )
    client = QShieldClient()
    opts = ScanOptions(profile="ir8547", as_of=date(2026, 12, 5), deterministic=True)
    r1 = client.scan(tmp_path, opts)
    r2 = client.scan(tmp_path, opts)

    assert r1.cbom is not None and r1.sarif is not None
    assert client.validate_cbom(r1.cbom) == []
    assert client.validate_sarif(r1.sarif) == []
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(r1.cbom)) is None
    assert json.dumps(r1.cbom, sort_keys=True) == json.dumps(r2.cbom, sort_keys=True)

    run0 = r1.sarif["runs"][0]
    assert run0["tool"]["driver"]["name"] == "QShield-PQC"
    assert len(run0["tool"]["driver"]["rules"]) == 8


def test_invalid_cbom_rejected() -> None:
    bad = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "bom-ref": "bad-1",
                "type": "cryptographic-asset",
                "name": "ML-KEM-768",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"algorithm": "ML-KEM"},
                },
            }
        ],
    }
    assert len(QShieldClient().validate_cbom(bad)) >= 1
