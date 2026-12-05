"""Black-box provenance tests for keygen, DSSE signing, verification, and tamper resistance."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from qshield_pqc import (
    EXIT_GATE_FAIL,
    EXIT_OK,
    EXIT_PROFILE_MISMATCH,
    ProfileMismatchError,
    QShieldClient,
)


def test_keygen_sign_verify_and_profile_mismatch(tmp_path: Path) -> None:
    client = QShieldClient()
    cbom = tmp_path / "cbom.json"
    cbom.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}\n', encoding="utf-8")

    # nist-baseline: ML-DSA-44 + SLH-DSA-SHA2-128f
    kbase = tmp_path / "keys-base"
    info = client.keygen(kbase, profile="nist-baseline")
    assert info.working_algorithm == "ML-DSA-44"
    assert info.root_algorithm == "SLH-DSA-SHA2-128f"
    assert stat.S_IMODE(os.stat(kbase / "working.priv.json").st_mode) == 0o600

    env_base = tmp_path / "base.dsse.json"
    chain = tmp_path / "snapshots.jsonl"
    sres = client.sign(
        cbom,
        kbase / "working.priv.json",
        env_base,
        chain_path=chain,
        attestation_path=kbase / "working-key.attestation.json",
    )
    assert sres.chain_seq == 1

    ok = client.verify(
        env_base,
        kbase / "working.pub.json",
        required_profile="nist-baseline",
        cbom_path=cbom,
        root_public_key_path=kbase / "root.pub.json",
        attestation_path=kbase / "working-key.attestation.json",
        chain_path=chain,
    )
    assert ok.valid is True and ok.status == "verified" and ok.exit_code == EXIT_OK
    assert ok.details["root_attested"] is True

    # Profile downgrade fails closed with exit code 2
    mis = client.verify(env_base, kbase / "working.pub.json", required_profile="cnsa2")
    assert mis.valid is False and mis.status == "profile-mismatch" and mis.exit_code == EXIT_PROFILE_MISMATCH

    with pytest.raises(ProfileMismatchError):
        client.sign(cbom, kbase / "working.priv.json", tmp_path / "bad.dsse.json", profile="cnsa2")

    # cnsa2: ML-DSA-87 + SLH-DSA-SHA2-256f
    kcnsa = tmp_path / "keys-cnsa2"
    cinfo = client.keygen(kcnsa, profile="cnsa2")
    assert cinfo.working_algorithm == "ML-DSA-87"
    assert cinfo.root_algorithm == "SLH-DSA-SHA2-256f"
    env_cnsa = tmp_path / "cnsa.dsse.json"
    client.sign(cbom, kcnsa / "working.priv.json", env_cnsa, profile="cnsa2", chain_path=chain)
    cok = client.verify(
        env_cnsa,
        kcnsa / "working.pub.json",
        required_profile="cnsa2",
        root_public_key_path=kcnsa / "root.pub.json",
        attestation_path=kcnsa / "working-key.attestation.json",
        chain_path=chain,
    )
    assert cok.valid is True and cok.details["chain_length"] == 2


def test_tampered_payload_cbom_and_chain_fail(tmp_path: Path) -> None:
    client = QShieldClient()
    keys = tmp_path / "keys"
    client.keygen(keys, profile="nist-baseline")

    cbom = tmp_path / "cbom.json"
    cbom.write_text('{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}\n', encoding="utf-8")
    env = tmp_path / "env.dsse.json"
    chain = tmp_path / "chain.jsonl"
    client.sign(cbom, keys / "working.priv.json", env, chain_path=chain)

    altered = b'{"bomFormat":"CycloneDX","specVersion":"1.6","version":2}\n'
    doc = json.loads(env.read_text(encoding="utf-8"))
    doc["payload"] = base64.b64encode(altered).decode("ascii")
    doc["qshield_provenance"]["payload_sha256"] = hashlib.sha256(altered).hexdigest()
    tampered = tmp_path / "tampered.dsse.json"
    tampered.write_text(json.dumps(doc), encoding="utf-8")
    assert client.verify(tampered, keys / "working.pub.json").exit_code == EXIT_GATE_FAIL

    bad_cbom = tmp_path / "bad.json"
    bad_cbom.write_bytes(altered)
    assert client.verify(env, keys / "working.pub.json", cbom_path=bad_cbom).exit_code == EXIT_GATE_FAIL

    entry = json.loads(chain.read_text(encoding="utf-8").strip())
    entry["policy_id"] = "tampered"
    bad_chain = tmp_path / "bad.jsonl"
    bad_chain.write_text(json.dumps(entry) + "\n", encoding="utf-8")
    assert client.verify(env, keys / "working.pub.json", chain_path=bad_chain).exit_code == EXIT_GATE_FAIL
