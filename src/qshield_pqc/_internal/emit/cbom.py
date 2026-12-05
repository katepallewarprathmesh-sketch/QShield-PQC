"""Strict CycloneDX 1.6 CBOM emitter and offline official schema validator."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import date, datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema
from jsonschema.validators import validator_for
from referencing import Registry, Resource

from qshield_pqc._internal.assets import DISCLAIMER, __version__, schemas_dir
from qshield_pqc._internal.catalog import lookup_algorithm
from qshield_pqc._internal.detectors.repo_rules import classify_ir8547_status
from qshield_pqc.models import CryptoAsset, DependencyPackage, Finding, PolicyConfig

CYCLONEDX_16_SCHEMA_URI = "http://cyclonedx.org/schema/bom-1.6.schema.json"
_QSHIELD_UUID_NS = uuid.UUID("a3e7f480-4e3f-4c9c-96f1-5c4d2e9a8547")

_ECOSYSTEM_PURL = {
    "python": "pypi",
    "go": "golang",
    "c": "generic",
    "rust": "cargo",
}


def _slug(s: str) -> str:
    return "".join(ch.lower() if ch.isalnum() else "-" for ch in s).strip("-")


def _eo14412_tag(alg: str, as_of: date) -> str:
    spec = lookup_algorithm(alg)
    if spec.is_pqc or spec.is_hybrid:
        return "hva-ok"
    if alg == "TLSv1.2":
        return "tls13-2030-01-02"
    if spec.weak_classical:
        return "disallowed"
    if spec.quantum_vulnerable:
        if spec.category in ("key_exchange", "pke"):
            return "hva-ke-overdue" if as_of > date(2030, 12, 31) else "hva-2030-12-31"
        return "hva-sig-overdue" if as_of > date(2031, 12, 31) else "sig-2031-12-31"
    if spec.unstandardized:
        return "unstandardized"
    return "hva-ok"


def _cnsa2_tag(alg: str) -> str:
    if alg in ("ML-KEM-1024", "ML-DSA-87", "LMS", "XMSS", "AES-256", "SHA-384", "SHA-512", "SHA3-384", "SHA3-512", "TLSv1.3", "HKDF"):
        return "compliant"
    if alg in ("HSS", "XMSSMT"):
        return "disallowed-multitree"
    spec = lookup_algorithm(alg)
    if spec.is_pqc or spec.is_hybrid:
        return "below-category-5"
    if spec.weak_classical:
        return "disallowed"
    return "non-compliant"


def _compute_assurance(
    alg: str,
    lib_name: str | None,
    findings: list[Finding],
) -> tuple[str, str, str]:
    """Compute (constant_time, combiner, version_ok) assurance flags for an asset."""
    ct = "pass"
    comb = "pass"
    ver = "pass"
    spec = lookup_algorithm(alg)
    for f in findings:
        f_alg = f.properties.algorithm
        if f.rule_id in ("QS-PQC-010", "QS-PQC-011"):
            if f_alg == alg or spec.family in ("ML-KEM", "Kyber", "HQC", "ML-KEM-Hybrid"):
                ct = "fail" if f.level == "error" else ("warn" if ct != "fail" else ct)
        elif f.rule_id == "QS-PQC-020":
            if f_alg == alg or spec.category in ("kem", "hybrid_kem", "key_exchange"):
                comb = "fail" if f.level == "error" else ("warn" if comb != "fail" else comb)
        elif f.rule_id == "QS-PQC-030":
            if lib_name and (f_alg == lib_name or (f_alg and lib_name in f_alg)):
                ver = "fail" if f.level == "error" else ("warn" if ver != "fail" else ver)
    if not lib_name or lib_name == "stdlib":
        ver = "pass" if ver == "pass" else ver
    return ct, comb, ver


def emit_cbom(
    *,
    target_name: str,
    assets: list[CryptoAsset],
    dependencies: list[DependencyPackage],
    findings: list[Finding],
    policy: PolicyConfig,
    as_of: date,
    deterministic: bool = False,
) -> dict[str, Any]:
    """Build a strict CycloneDX 1.6 JSON CBOM conforming to bom-1.6.schema.json."""
    root_ref = f"app/{_slug(target_name) or 'target'}"

    # 1. Library components from resolved dependencies (deduplicated by canonical_name + version + eco)
    lib_components: list[dict[str, Any]] = []
    lib_ref_by_canonical: dict[str, str] = {}
    seen_libs: dict[tuple[str, str, str], dict[str, Any]] = {}
    for dep in sorted(dependencies, key=lambda d: (d.ecosystem, d.canonical_name, d.version or "", d.file, d.line)):
        key = (dep.ecosystem, dep.canonical_name, dep.version or "unknown")
        if key in seen_libs:
            occ_list = seen_libs[key]["evidence"]["occurrences"]
            occ = {"location": dep.file, "line": dep.line}
            if occ not in occ_list:
                occ_list.append(occ)
            continue
        bom_ref = f"pkg/{dep.ecosystem}/{_slug(dep.canonical_name)}@{dep.version or 'unknown'}"
        purl_type = _ECOSYSTEM_PURL.get(dep.ecosystem, "generic")
        comp: dict[str, Any] = {
            "bom-ref": bom_ref,
            "type": "library",
            "name": dep.canonical_name,
            "version": dep.version or "unknown",
            "purl": f"pkg:{purl_type}/{dep.canonical_name}" + (f"@{dep.version}" if dep.version else ""),
            "properties": [
                {"name": "qshield:ecosystem", "value": dep.ecosystem},
                {"name": "qshield:vendored", "value": "true" if dep.vendored else "false"},
                {"name": "qshield:environment", "value": dep.environment},
            ],
            "evidence": {
                "occurrences": [{"location": dep.file, "line": dep.line}],
            },
        }
        seen_libs[key] = comp
        lib_ref_by_canonical.setdefault(dep.canonical_name, bom_ref)
        lib_ref_by_canonical.setdefault(dep.name.lower(), bom_ref)
        lib_components.append(comp)

    # 2. Group cryptographic-asset occurrences by (algorithm, environment, library, ir8547_status)
    grouped: dict[tuple[str, str, str, str], list[CryptoAsset]] = {}
    for asset in assets:
        status = classify_ir8547_status(asset, as_of, policy)
        lib_key = asset.library or "unknown"
        grouped.setdefault((asset.algorithm, asset.environment, lib_key, status), []).append(asset)

    crypto_components: list[dict[str, Any]] = []
    lib_provides: dict[str, set[str]] = {}
    root_depends: list[str] = [c["bom-ref"] for c in lib_components]

    for (alg, env, lib_key, status), occ_assets in sorted(grouped.items()):
        spec = lookup_algorithm(alg)
        ref_seed = f"{alg}|{env}|{lib_key}|{status}"
        short_hash = hashlib.sha256(ref_seed.encode("utf-8")).hexdigest()[:12]
        bom_ref = f"crypto/{_slug(alg)}/{env}/{short_hash}"

        # Strict algorithmProperties (ONLY official CycloneDX 1.6 keys!)
        algo_props: dict[str, Any] = {
            "primitive": spec.primitive,
            "nistQuantumSecurityLevel": spec.nist_quantum_level,
        }
        if spec.parameter_set:
            algo_props["parameterSetIdentifier"] = spec.parameter_set
        if spec.curve:
            algo_props["curve"] = spec.curve
        if spec.classical_bits > 0:
            algo_props["classicalSecurityLevel"] = spec.classical_bits
        fns = sorted({fn for a in occ_assets for fn in a.crypto_functions} | set(spec.default_functions))
        if fns:
            algo_props["cryptoFunctions"] = fns

        crypto_props: dict[str, Any] = {
            "assetType": "algorithm",
            "algorithmProperties": algo_props,
        }
        if spec.oid:
            crypto_props["oid"] = spec.oid

        # Resolve library version if available
        lib_ver = next((d.version for d in dependencies if d.canonical_name == lib_key and d.version), None)
        ct_state, comb_state, ver_state = _compute_assurance(alg, lib_key if lib_key != "unknown" else None, findings)

        props: list[dict[str, str]] = [
            {"name": "qshield:algorithm.family", "value": spec.family},
            {"name": "qshield:standard", "value": spec.standard or "unknown"},
            {"name": "qshield:environment", "value": env},
            {"name": "qshield:transition.ir8547", "value": status},
            {"name": "qshield:transition.eo14412", "value": _eo14412_tag(alg, as_of)},
            {"name": "qshield:transition.cnsa2", "value": _cnsa2_tag(alg)},
            {"name": "qshield:implementation.library", "value": lib_key},
            {"name": "qshield:assurance.constant_time", "value": ct_state},
            {"name": "qshield:assurance.combiner", "value": comb_state},
            {"name": "qshield:assurance.version_ok", "value": ver_state},
        ]
        if lib_ver:
            props.append({"name": "qshield:implementation.version", "value": lib_ver})
        if spec.pk_bytes is not None:
            props.append({"name": "qshield:size.pk_bytes", "value": str(spec.pk_bytes)})
        if spec.sig_bytes is not None:
            props.append({"name": "qshield:size.sig_bytes", "value": str(spec.sig_bytes)})
        if spec.ct_bytes is not None:
            props.append({"name": "qshield:size.ct_bytes", "value": str(spec.ct_bytes)})

        # Include migration / legacy-use annotation metadata for auditor traceability
        for a in occ_assets:
            if a.annotation and a.annotation.kind == "migrate":
                if a.annotation.target:
                    props.append({"name": "qshield:migration.target", "value": a.annotation.target})
                if a.annotation.due:
                    props.append({"name": "qshield:migration.due", "value": a.annotation.due})
                if a.annotation.ticket:
                    props.append({"name": "qshield:migration.ticket", "value": a.annotation.ticket})
                break
            if a.annotation and a.annotation.kind == "legacy-use":
                if a.annotation.reason:
                    props.append({"name": "qshield:legacy_use.reason", "value": a.annotation.reason})
                if a.annotation.ticket:
                    props.append({"name": "qshield:legacy_use.ticket", "value": a.annotation.ticket})
                break

        # Deduplicate & sort occurrences canonically
        occ_tuples = sorted({(a.file, a.line) for a in occ_assets})
        occurrences = [{"location": loc, "line": ln} for loc, ln in occ_tuples]

        crypto_comp: dict[str, Any] = {
            "bom-ref": bom_ref,
            "type": "cryptographic-asset",
            "name": spec.name,
            "cryptoProperties": crypto_props,
            "properties": sorted(props, key=lambda p: (p["name"], p["value"])),
            "evidence": {"occurrences": occurrences},
        }
        crypto_components.append(crypto_comp)

        if lib_key in lib_ref_by_canonical:
            lib_provides.setdefault(lib_ref_by_canonical[lib_key], set()).add(bom_ref)
        else:
            root_depends.append(bom_ref)

    all_components = sorted(lib_components + crypto_components, key=lambda c: c["bom-ref"])

    dep_graph: list[dict[str, Any]] = [
        {
            "ref": root_ref,
            "dependsOn": sorted(set(root_depends)),
        }
    ]
    for lcomp in sorted(lib_components, key=lambda c: c["bom-ref"]):
        lref = lcomp["bom-ref"]
        entry: dict[str, Any] = {"ref": lref}
        if lref in lib_provides:
            entry["provides"] = sorted(lib_provides[lref])
        dep_graph.append(entry)

    if deterministic:
        digest_seed = json.dumps(all_components, sort_keys=True, separators=(",", ":"))
        serial = f"urn:uuid:{uuid.uuid5(_QSHIELD_UUID_NS, f'{target_name}|{policy.id}|{as_of.isoformat()}|{digest_seed}')}"
        timestamp = f"{as_of.isoformat()}T00:00:00Z"
    else:
        serial = f"urn:uuid:{uuid.uuid4()}"
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    cbom: dict[str, Any] = {
        "$schema": CYCLONEDX_16_SCHEMA_URI,
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "qshield-pqc",
                        "version": __version__,
                        "description": f"QShield-PQC cryptographic implementation-assurance engine. {DISCLAIMER}",
                    }
                ]
            },
            "component": {
                "bom-ref": root_ref,
                "type": "application",
                "name": target_name,
            },
            "properties": [
                {"name": "qshield:policy.id", "value": policy.id},
                {"name": "qshield:policy.version", "value": policy.version},
                {"name": "qshield:policy.signing_profile", "value": policy.signing_profile},
                {"name": "qshield:as_of", "value": as_of.isoformat()},
                {"name": "qshield:disclaimer", "value": DISCLAIMER},
            ],
        },
        "components": all_components,
        "dependencies": dep_graph,
    }
    return cbom


@lru_cache(maxsize=1)
def _load_cdx16_validator():
    cdx_dir = schemas_dir() / "cyclonedx"
    bom_schema = json.loads((cdx_dir / "bom-1.6.schema.json").read_text(encoding="utf-8"))
    spdx_schema = json.loads((cdx_dir / "spdx.schema.json").read_text(encoding="utf-8"))
    jsf_schema = json.loads((cdx_dir / "jsf-0.82.schema.json").read_text(encoding="utf-8"))
    crypto_defs = json.loads((cdx_dir / "cryptography-defs.schema.json").read_text(encoding="utf-8"))

    registry = Registry()
    for uri, doc in (
        ("spdx.SNAPSHOT.schema.json", spdx_schema),
        ("spdx.schema.json", spdx_schema),
        ("http://cyclonedx.org/schema/spdx.SNAPSHOT.schema.json", spdx_schema),
        ("http://cyclonedx.org/schema/spdx.schema.json", spdx_schema),
        ("jsf-0.82.SNAPSHOT.schema.json", jsf_schema),
        ("jsf-0.82.schema.json", jsf_schema),
        ("http://cyclonedx.org/schema/jsf-0.82.SNAPSHOT.schema.json", jsf_schema),
        ("http://cyclonedx.org/schema/jsf-0.82.schema.json", jsf_schema),
        ("cryptography-defs.SNAPSHOT.schema.json", crypto_defs),
        ("cryptography-defs.schema.json", crypto_defs),
        ("http://cyclonedx.org/schema/cryptography-defs.SNAPSHOT.schema.json", crypto_defs),
        ("http://cyclonedx.org/schema/cryptography-defs.schema.json", crypto_defs),
        (CYCLONEDX_16_SCHEMA_URI, bom_schema),
    ):
        registry = registry.with_resource(uri, Resource.from_contents(doc))

    cls = validator_for(bom_schema)
    return cls(bom_schema, registry=registry)


def validate_cbom_schema(cbom: dict[str, Any]) -> list[str]:
    """Validate a CBOM dict against the official vendored CycloneDX 1.6 JSON Schema."""
    validator = _load_cdx16_validator()
    errors: list[str] = []
    for err in sorted(validator.iter_errors(cbom), key=lambda e: list(e.path)):
        path = ".".join(str(p) for p in err.path) or "<root>"
        errors.append(f"{path}: {err.message}")
    return errors


def validate_cbom_file(path: Path) -> list[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return validate_cbom_schema(data)
