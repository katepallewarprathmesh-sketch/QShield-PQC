"""DSSE v1.0 signing & verification with FIPS 204 ML-DSA and FIPS 205 SLH-DSA.

Delegates ALL cryptographic primitives to Apache-2.0 `pqcrypto` (no custom primitives in core).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import jsonschema
from pqcrypto import (
    InvalidSignatureError,
    ml_dsa_44,
    ml_dsa_87,
    slh_dsa_sha2_128f,
    slh_dsa_sha2_256f,
)

from qshield_pqc._internal.assets import EXIT_GATE_FAIL, EXIT_OK, EXIT_PROFILE_MISMATCH, schemas_dir
from qshield_pqc.errors import ProfileMismatchError
from qshield_pqc.models import SigningProfile

CBOM_PAYLOAD_TYPE = "application/vnd.qshield.cbom+json"
KEY_ATTESTATION_PAYLOAD_TYPE = "application/vnd.qshield.key-attestation+json"

# Paired working and offline root algorithms per signing profile
PROFILE_ALGORITHMS: dict[SigningProfile, tuple[str, str]] = {
    "nist-baseline": ("ML-DSA-44", "SLH-DSA-SHA2-128f"),
    "cnsa2": ("ML-DSA-87", "SLH-DSA-SHA2-256f"),
}

_ALG_MODULES = {
    "ML-DSA-44": ml_dsa_44,
    "ML-DSA-87": ml_dsa_87,
    "SLH-DSA-SHA2-128f": slh_dsa_sha2_128f,
    "SLH-DSA-SHA2-256f": slh_dsa_sha2_256f,
}

_GENESIS_PREV_HASH = "0" * 64


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """Exact DSSE v1.0 Pre-Authentication Encoding."""
    pt_bytes = payload_type.encode("utf-8")
    return b" ".join(
        [
            b"DSSEv1",
            str(len(pt_bytes)).encode("ascii"),
            pt_bytes,
            str(len(payload)).encode("ascii"),
            payload,
        ]
    )


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_secure(path: Path, data: dict[str, Any], *, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    path.write_text(text, encoding="utf-8")
    if private:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _sign_raw(algorithm: str, secret_key: bytes, message: bytes) -> bytes:
    mod = _ALG_MODULES.get(algorithm)
    if mod is None:
        raise ValueError(f"Unsupported signing algorithm: {algorithm}")
    return bytes(mod.sign(secret_key, message))


def _verify_raw(algorithm: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
    mod = _ALG_MODULES.get(algorithm)
    if mod is None:
        return False
    try:
        mod.verify(public_key, message, signature)
        return True
    except (InvalidSignatureError, ValueError, TypeError):
        return False


def _validate_schema(instance: dict[str, Any], schema_filename: str) -> None:
    sf = schemas_dir() / schema_filename
    if sf.is_file():
        schema = json.loads(sf.read_text(encoding="utf-8"))
        jsonschema.validate(instance=instance, schema=schema)


def generate_key_bundle(
    out_dir: Path,
    *,
    profile: SigningProfile = "nist-baseline",
    valid_days: int = 365,
    key_id: str | None = None,
) -> dict[str, Any]:
    """Generate offline SLH-DSA root + CI ML-DSA working keypair + root attestation."""
    if profile not in PROFILE_ALGORITHMS:
        raise ValueError(f"Unknown signing profile: {profile}")
    work_alg, root_alg = PROFILE_ALGORITHMS[profile]
    out_dir.mkdir(parents=True, exist_ok=True)

    now = datetime.now(timezone.utc)
    issued_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires_at = (now + timedelta(days=valid_days)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. Offline SLH-DSA root keypair
    rpk_obj, rsk_obj = _ALG_MODULES[root_alg].keygen()
    rpk, rsk = bytes(rpk_obj), bytes(rsk_obj)
    root_fp = _sha256_hex(rpk)
    root_key_id = f"root-{profile}-{root_fp[:12]}"

    # 2. CI ML-DSA working keypair
    wpk_obj, wsk_obj = _ALG_MODULES[work_alg].keygen()
    wpk, wsk = bytes(wpk_obj), bytes(wsk_obj)
    work_fp = _sha256_hex(wpk)
    work_key_id = key_id or f"work-{profile}-{work_fp[:12]}"

    root_pub_doc = {
        "schema_version": "1.0",
        "role": "offline-root",
        "key_id": root_key_id,
        "algorithm": root_alg,
        "signing_profile": profile,
        "public_key_b64": _b64e(rpk),
        "public_key_sha256": root_fp,
        "created_at": issued_at,
    }
    root_priv_doc = {
        **root_pub_doc,
        "secret_key_b64": _b64e(rsk),
        "warning": "KEEP AIR-GAPPED / OFFLINE. Never commit private keys to version control.",
    }
    work_pub_doc = {
        "schema_version": "1.0",
        "role": "ci-working",
        "key_id": work_key_id,
        "algorithm": work_alg,
        "signing_profile": profile,
        "public_key_b64": _b64e(wpk),
        "public_key_sha256": work_fp,
        "created_at": issued_at,
        "issuer_root_key_id": root_key_id,
    }
    work_priv_doc = {
        **work_pub_doc,
        "secret_key_b64": _b64e(wsk),
        "warning": "Store in CI KMS/HSM secret store. Never commit private keys to version control.",
    }

    # 3. Root-signed DSSE attestation over working-key fingerprint
    att_payload_obj = {
        "schema_version": "1.0",
        "key_id": work_key_id,
        "algorithm": work_alg,
        "signing_profile": profile,
        "public_key_sha256": work_fp,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "issuer_root_key_id": root_key_id,
        "issuer_root_algorithm": root_alg,
    }
    att_bytes = _canonical_json(att_payload_obj)
    att_sig = _sign_raw(root_alg, rsk, dsse_pae(KEY_ATTESTATION_PAYLOAD_TYPE, att_bytes))
    attestation_doc = {
        "payloadType": KEY_ATTESTATION_PAYLOAD_TYPE,
        "payload": _b64e(att_bytes),
        "signatures": [{"keyid": root_key_id, "sig": _b64e(att_sig)}],
        "qshield_provenance": {
            "schema_version": "1.0",
            "algorithm": root_alg,
            "signing_profile": profile,
            "payload_sha256": _sha256_hex(att_bytes),
            "signed_at": issued_at,
        },
    }
    _validate_schema(attestation_doc, "dsse-envelope.schema.json")

    paths = {
        "root_priv": out_dir / "root.priv.json",
        "root_pub": out_dir / "root.pub.json",
        "working_priv": out_dir / "working.priv.json",
        "working_pub": out_dir / "working.pub.json",
        "attestation": out_dir / "working-key.attestation.json",
    }
    _write_secure(paths["root_priv"], root_priv_doc, private=True)
    _write_secure(paths["root_pub"], root_pub_doc)
    _write_secure(paths["working_priv"], work_priv_doc, private=True)
    _write_secure(paths["working_pub"], work_pub_doc)
    _write_secure(paths["attestation"], attestation_doc)

    return {
        "profile": profile,
        "root_key_id": root_key_id,
        "root_algorithm": root_alg,
        "working_key_id": work_key_id,
        "working_algorithm": work_alg,
        "working_public_key_sha256": work_fp,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "files": {k: str(v) for k, v in paths.items()},
    }


def _chain_entry_signing_bytes(entry_without_sig: dict[str, Any]) -> bytes:
    return b"qshield-snapshot-chain-v1:" + _canonical_json(entry_without_sig)


def _read_chain_entries(chain_path: Path) -> list[dict[str, Any]]:
    if not chain_path.exists():
        return []
    entries: list[dict[str, Any]] = []
    for raw_line in chain_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        entries.append(json.loads(line))
    return entries


def sign_cbom(
    cbom_path: Path,
    working_priv_path: Path,
    out_path: Path,
    *,
    profile: SigningProfile | None = None,
    policy_id: str = "ir8547",
    policy_version: str = "1.0.0",
    as_of: str | None = None,
    chain_path: Path | None = None,
    attestation_path: Path | None = None,
) -> dict[str, Any]:
    """Sign a CycloneDX 1.6 CBOM JSON into a DSSE envelope and optional snapshot chain."""
    cbom_bytes = cbom_path.read_bytes()
    # Ensure CBOM is valid JSON
    json.loads(cbom_bytes.decode("utf-8"))

    key_doc = json.loads(working_priv_path.read_text(encoding="utf-8"))
    key_alg = key_doc["algorithm"]
    key_profile: SigningProfile = key_doc["signing_profile"]
    key_id = key_doc["key_id"]
    sk = _b64d(key_doc["secret_key_b64"])

    eff_profile: SigningProfile = profile or key_profile
    expected_work_alg, _ = PROFILE_ALGORITHMS[eff_profile]
    if key_profile != eff_profile or key_alg != expected_work_alg:
        raise ProfileMismatchError(
            f"profile-mismatch: key '{key_id}' is {key_alg} ({key_profile}), "
            f"but signing requested profile '{eff_profile}' (requires {expected_work_alg})."
        )

    att_sha: str | None = None
    if attestation_path is not None:
        att_sha = _sha256_hex(attestation_path.read_bytes())

    signed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cbom_hash = _sha256_hex(cbom_bytes)
    sig = _sign_raw(key_alg, sk, dsse_pae(CBOM_PAYLOAD_TYPE, cbom_bytes))

    envelope: dict[str, Any] = {
        "payloadType": CBOM_PAYLOAD_TYPE,
        "payload": _b64e(cbom_bytes),
        "signatures": [{"keyid": key_id, "sig": _b64e(sig)}],
        "qshield_provenance": {
            "schema_version": "1.0",
            "algorithm": key_alg,
            "signing_profile": eff_profile,
            "payload_sha256": cbom_hash,
            "policy_id": policy_id,
            "policy_version": policy_version,
            "as_of": as_of,
            "attestation_sha256": att_sha,
            "signed_at": signed_at,
        },
    }
    _validate_schema(envelope, "dsse-envelope.schema.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    env_text = json.dumps(envelope, indent=2, sort_keys=True) + "\n"
    out_path.write_text(env_text, encoding="utf-8")
    envelope_hash = _sha256_hex(env_text.encode("utf-8"))

    chain_entry = None
    if chain_path is not None:
        existing = _read_chain_entries(chain_path)
        if existing:
            prev_line = _canonical_json(existing[-1])
            prev_hash = _sha256_hex(prev_line)
            seq = int(existing[-1]["seq"]) + 1
        else:
            prev_hash = _GENESIS_PREV_HASH
            seq = 1
        body = {
            "seq": seq,
            "prev_hash": prev_hash,
            "cbom_hash": cbom_hash,
            "envelope_hash": envelope_hash,
            "key_id": key_id,
            "algorithm": key_alg,
            "signing_profile": eff_profile,
            "policy_id": policy_id,
            "policy_version": policy_version,
            "as_of": as_of,
            "ts": signed_at,
        }
        entry_sig = _sign_raw(key_alg, sk, _chain_entry_signing_bytes(body))
        chain_entry = {**body, "sig": _b64e(entry_sig)}
        _validate_schema(chain_entry, "snapshot-chain.schema.json")
        chain_path.parent.mkdir(parents=True, exist_ok=True)
        with chain_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(chain_entry, sort_keys=True, separators=(",", ":")) + "\n")

    return {
        "envelope_path": str(out_path),
        "cbom_sha256": cbom_hash,
        "envelope_sha256": envelope_hash,
        "key_id": key_id,
        "algorithm": key_alg,
        "signing_profile": eff_profile,
        "chain_seq": chain_entry["seq"] if chain_entry else None,
    }


@dataclass
class VerificationResult:
    valid: bool
    status: str  # "verified" | "profile-mismatch" | "tampered" | "invalid-signature" | "invalid-attestation" | "invalid-chain" | "schema-error"
    exit_code: int
    message: str
    details: dict[str, Any] = field(default_factory=dict)


def verify_envelope(
    envelope_path: Path,
    working_pub_path: Path,
    *,
    required_profile: SigningProfile | None = None,
    cbom_path: Path | None = None,
    root_pub_path: Path | None = None,
    attestation_path: Path | None = None,
    chain_path: Path | None = None,
) -> VerificationResult:
    """Fail-closed verifier for DSSE CBOM envelope, root attestation, and snapshot chain."""
    try:
        envelope = json.loads(envelope_path.read_text(encoding="utf-8"))
        _validate_schema(envelope, "dsse-envelope.schema.json")
    except Exception as exc:
        return VerificationResult(
            valid=False,
            status="schema-error",
            exit_code=EXIT_GATE_FAIL,
            message=f"DSSE envelope failed schema/JSON validation: {exc}",
        )

    if envelope["payloadType"] != CBOM_PAYLOAD_TYPE:
        return VerificationResult(
            valid=False,
            status="schema-error",
            exit_code=EXIT_GATE_FAIL,
            message=f"Unexpected payloadType '{envelope['payloadType']}' (expected '{CBOM_PAYLOAD_TYPE}').",
        )

    try:
        pub_doc = json.loads(working_pub_path.read_text(encoding="utf-8"))
        wpk = _b64d(pub_doc["public_key_b64"])
        pub_alg = pub_doc["algorithm"]
        pub_profile = pub_doc["signing_profile"]
        pub_key_id = pub_doc["key_id"]
    except Exception as exc:
        return VerificationResult(
            valid=False,
            status="schema-error",
            exit_code=EXIT_GATE_FAIL,
            message=f"Invalid working public key file: {exc}",
        )

    prov = envelope["qshield_provenance"]
    env_alg = prov["algorithm"]
    env_profile = prov["signing_profile"]

    # 1. Profile strength check (exit code 2)
    if required_profile is not None:
        req_work_alg, _ = PROFILE_ALGORITHMS[required_profile]
        if env_profile != required_profile or env_alg != req_work_alg or pub_alg != req_work_alg:
            return VerificationResult(
                valid=False,
                status="profile-mismatch",
                exit_code=EXIT_PROFILE_MISMATCH,
                message=(
                    f"profile-mismatch: envelope signed with {env_alg} (profile={env_profile}), "
                    f"but verification requires profile={required_profile} ({req_work_alg})."
                ),
                details={
                    "envelope_profile": env_profile,
                    "envelope_algorithm": env_alg,
                    "required_profile": required_profile,
                    "required_algorithm": req_work_alg,
                },
            )

    if env_alg != pub_alg or env_profile != pub_profile:
        return VerificationResult(
            valid=False,
            status="profile-mismatch",
            exit_code=EXIT_PROFILE_MISMATCH,
            message=(
                f"profile-mismatch: envelope declares {env_alg}/{env_profile} "
                f"but public key is {pub_alg}/{pub_profile}."
            ),
        )

    # 2. Decode payload and verify SHA-256 digest
    try:
        payload_bytes = _b64d(envelope["payload"])
    except Exception as exc:
        return VerificationResult(
            valid=False,
            status="tampered",
            exit_code=EXIT_GATE_FAIL,
            message=f"Corrupt base64 payload: {exc}",
        )
    actual_sha = _sha256_hex(payload_bytes)
    if not hmac.compare_digest(actual_sha, prov["payload_sha256"]):
        return VerificationResult(
            valid=False,
            status="tampered",
            exit_code=EXIT_GATE_FAIL,
            message=f"Payload digest mismatch: envelope declares {prov['payload_sha256']}, actual {actual_sha}.",
        )

    # 3. Verify external CBOM file byte-for-byte if provided
    if cbom_path is not None:
        if not cbom_path.is_file():
            return VerificationResult(
                valid=False,
                status="tampered",
                exit_code=EXIT_GATE_FAIL,
                message=f"External CBOM file not found: '{cbom_path}'.",
            )
        raw_cbom = cbom_path.read_bytes()
        raw_sha = _sha256_hex(raw_cbom)
        if not hmac.compare_digest(raw_sha, actual_sha):
            return VerificationResult(
                valid=False,
                status="tampered",
                exit_code=EXIT_GATE_FAIL,
                message=f"External CBOM '{cbom_path}' hash ({raw_sha}) does not match signed payload ({actual_sha}).",
            )

    # 4. Verify DSSE PAE signature with ML-DSA working key
    pae = dsse_pae(envelope["payloadType"], payload_bytes)
    sig_ok = False
    for sig_entry in envelope["signatures"]:
        try:
            sig_bytes = _b64d(sig_entry["sig"])
        except Exception:
            continue
        if _verify_raw(pub_alg, wpk, pae, sig_bytes):
            sig_ok = True
            break
    if not sig_ok:
        return VerificationResult(
            valid=False,
            status="invalid-signature",
            exit_code=EXIT_GATE_FAIL,
            message=f"DSSE {pub_alg} signature verification failed for key '{pub_key_id}'.",
        )

    # 5. Verify offline SLH-DSA root attestation over working-key fingerprint (if requested)
    root_verified = False
    if root_pub_path is not None:
        if attestation_path is None:
            return VerificationResult(
                valid=False,
                status="invalid-attestation",
                exit_code=EXIT_GATE_FAIL,
                message="--root-key supplied without --attestation file.",
            )
        try:
            root_doc = json.loads(root_pub_path.read_text(encoding="utf-8"))
            rpk = _b64d(root_doc["public_key_b64"])
            root_alg = root_doc["algorithm"]
            att_raw = attestation_path.read_bytes()
            att_doc = json.loads(att_raw.decode("utf-8"))
            _validate_schema(att_doc, "dsse-envelope.schema.json")
            if att_doc["payloadType"] != KEY_ATTESTATION_PAYLOAD_TYPE:
                raise ValueError("Invalid attestation payloadType")
            if prov.get("attestation_sha256") and _sha256_hex(att_raw) != prov["attestation_sha256"]:
                raise ValueError("Attestation file SHA-256 differs from envelope attestation_sha256")
            if required_profile is not None:
                _, req_root_alg = PROFILE_ALGORITHMS[required_profile]
                if root_alg != req_root_alg:
                    return VerificationResult(
                        valid=False,
                        status="profile-mismatch",
                        exit_code=EXIT_PROFILE_MISMATCH,
                        message=f"profile-mismatch: root key is {root_alg}, profile '{required_profile}' requires {req_root_alg}.",
                    )
            att_payload_bytes = _b64d(att_doc["payload"])
            att_pae = dsse_pae(KEY_ATTESTATION_PAYLOAD_TYPE, att_payload_bytes)
            att_sig = _b64d(att_doc["signatures"][0]["sig"])
            if not _verify_raw(root_alg, rpk, att_pae, att_sig):
                raise ValueError("SLH-DSA root signature invalid")
            att_payload = json.loads(att_payload_bytes.decode("utf-8"))
            actual_wpk_sha = _sha256_hex(wpk)
            if att_payload.get("public_key_sha256") != actual_wpk_sha:
                raise ValueError("Working key fingerprint does not match root attestation")
            if att_payload.get("signing_profile") != env_profile or att_payload.get("algorithm") != env_alg:
                return VerificationResult(
                    valid=False,
                    status="profile-mismatch",
                    exit_code=EXIT_PROFILE_MISMATCH,
                    message="profile-mismatch: attestation algorithm/profile disagrees with envelope.",
                )
            root_verified = True
        except Exception as exc:
            return VerificationResult(
                valid=False,
                status="invalid-attestation",
                exit_code=EXIT_GATE_FAIL,
                message=f"Root attestation verification failed: {exc}",
            )

    # 6. Verify hash-chained snapshot log (if provided)
    chain_len = 0
    matched_seq = None
    if chain_path is not None:
        try:
            entries = _read_chain_entries(chain_path)
            if not entries:
                raise ValueError("Snapshot chain file is empty")
            prev_expected = _GENESIS_PREV_HASH
            for idx, entry in enumerate(entries, start=1):
                _validate_schema(entry, "snapshot-chain.schema.json")
                if entry["seq"] != idx:
                    raise ValueError(f"Non-monotonic sequence number at entry {idx}: got {entry['seq']}")
                if entry["prev_hash"] != prev_expected:
                    raise ValueError(f"Broken prev_hash link at seq={idx}")
                body = {k: v for k, v in entry.items() if k != "sig"}
                if entry["key_id"] == pub_key_id:
                    esig = _b64d(entry["sig"])
                    if not _verify_raw(pub_alg, wpk, _chain_entry_signing_bytes(body), esig):
                        raise ValueError(f"Invalid signature on chain entry seq={idx}")
                if entry["cbom_hash"] == actual_sha:
                    matched_seq = idx
                prev_expected = _sha256_hex(_canonical_json(entry))
            if matched_seq is None:
                raise ValueError(f"CBOM hash {actual_sha} not present in snapshot chain")
            chain_len = len(entries)
        except Exception as exc:
            return VerificationResult(
                valid=False,
                status="invalid-chain",
                exit_code=EXIT_GATE_FAIL,
                message=f"Snapshot chain verification failed: {exc}",
            )

    return VerificationResult(
        valid=True,
        status="verified",
        exit_code=EXIT_OK,
        message=f"Verified DSSE CBOM signature ({env_alg}, profile={env_profile}, key={pub_key_id}).",
        details={
            "key_id": pub_key_id,
            "algorithm": env_alg,
            "signing_profile": env_profile,
            "payload_sha256": actual_sha,
            "policy_id": prov.get("policy_id"),
            "policy_version": prov.get("policy_version"),
            "as_of": prov.get("as_of"),
            "signed_at": prov.get("signed_at"),
            "root_attested": root_verified,
            "chain_length": chain_len or None,
            "chain_seq": matched_seq,
        },
    )
