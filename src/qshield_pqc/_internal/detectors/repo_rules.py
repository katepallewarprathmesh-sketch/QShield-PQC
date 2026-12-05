"""Repository- and asset-level policy rules: QS-PQC-001, 040, 050, 060."""

from __future__ import annotations

from datetime import date

from qshield_pqc._internal.assets import DETECTOR_VERSION
from qshield_pqc._internal.catalog import lookup_algorithm
from qshield_pqc._internal.detectors.base import compute_fingerprint
from qshield_pqc.models import (
    CryptoAsset,
    Finding,
    FindingLocation,
    FindingProperties,
    PolicyConfig,
    ScanUnit,
    Severity,
    SizeBudgets,
    TransitionStatus,
)


def _parse_date(s: str) -> date:
    return date.fromisoformat(s)


def classify_ir8547_status(asset: CryptoAsset, as_of: date, policy: PolicyConfig) -> TransitionStatus:
    """Compute canonical NIST IR 8547 transition status for a CryptoAsset."""
    if asset.annotation and asset.annotation.kind == "legacy-use":
        return "legacy-use"
    spec = lookup_algorithm(asset.algorithm)
    if spec.is_hybrid:
        return "approved-hybrid"
    if spec.unstandardized:
        return "unstandardized"
    if spec.weak_classical:
        return "disallowed-after-2035"
    if spec.quantum_vulnerable:
        if asset.in_approved_hybrid and policy.allow_hybrids:
            return "approved-hybrid"
        disallow_dt = _parse_date(policy.deadlines.disallowed_after)
        if as_of > disallow_dt:
            return "disallowed-after-2035"
        return "deprecated-after-2030"
    return "approved"


def evaluate_rule_001(
    assets: list[CryptoAsset],
    policy: PolicyConfig,
    as_of: date,
    tier: str,
) -> list[Finding]:
    """QS-PQC-001: Quantum-vulnerable, weak, draft, or non-profile algorithms with --as-of."""
    findings: list[Finding] = []
    dep_after = _parse_date(policy.deadlines.deprecated_after)
    dis_after = _parse_date(policy.deadlines.disallowed_after)
    tls13_by = _parse_date(policy.deadlines.tls13_by) if policy.deadlines.tls13_by else None
    ke_by = _parse_date(policy.deadlines.key_establishment_by) if policy.deadlines.key_establishment_by else None
    sig_by = _parse_date(policy.deadlines.signatures_by) if policy.deadlines.signatures_by else None
    reqs = policy.parameter_requirements
    is_cnsa2 = policy.id == "cnsa2"

    for asset in assets:
        spec = lookup_algorithm(asset.algorithm)
        ir_status = classify_ir8547_status(asset, as_of, policy)
        loc = FindingLocation(
            file=asset.file,
            start_line=asset.line,
            end_line=asset.end_line,
            function=asset.function,
            snippet=asset.snippet,
        )

        # 1. Explicit legacy-use waiver -> note only (never silenced from audit)
        if asset.annotation and asset.annotation.kind == "legacy-use":
            f = Finding(
                rule_id="QS-PQC-001",
                level="note",
                message=(
                    f"{asset.algorithm} annotated as legacy-use "
                    f"(reason: {asset.annotation.reason}; ticket: {asset.annotation.ticket or 'none'})."
                ),
                environment=asset.environment,
                locations=[loc],
                properties=FindingProperties(
                    cwe="CWE-327",
                    ir8547_mapping="legacy-use",
                    profile_mapping=f"{policy.id}: legacy-use",
                    exploitability="informational",
                    fix_hint="Ensure usage is strictly limited to verifying historical signatures or decrypting archived ciphertext.",
                    confidence="high",
                    detector_version=DETECTOR_VERSION,
                    algorithm=asset.algorithm,
                    reason_code="legacy-use-waiver",
                ),
            )
            f.fingerprint = compute_fingerprint(f)
            findings.append(f)
            continue

        # 2. Explicitly disallowed algorithms under this policy (e.g. MD5, SHA-1, DSA, HSS/XMSSMT under cnsa2)
        if asset.algorithm in reqs.disallowed_algorithms or spec.weak_classical:
            if is_cnsa2 and asset.algorithm in ("HSS", "XMSSMT"):
                msg = (
                    f"{asset.algorithm} is prohibited under profile cnsa2: "
                    f"HSS/XMSSMT not allowed; use single-tree LMS or XMSS (CNSA 2.0 FAQ v2.2)."
                )
                fix = "Replace multi-tree HSS/XMSSMT with single-tree LMS (SHA-256/192 recommended), XMSS, or ML-DSA-87."
                pmap = "cnsa2: HSS/XMSSMT not allowed; use single-tree LMS or XMSS"
            else:
                msg = f"{asset.algorithm} is disallowed under profile {policy.id} (weak or retired algorithm)."
                fix = "Migrate to an approved primitive (AES-256, SHA-384/512, ML-KEM, ML-DSA, or TLS 1.3)."
                pmap = f"{policy.id}: disallowed"
            f = Finding(
                rule_id="QS-PQC-001",
                level="error",
                message=msg,
                environment=asset.environment,
                locations=[loc],
                properties=FindingProperties(
                    cwe="CWE-327",
                    ir8547_mapping="disallowed-after-2035" if spec.weak_classical else ir_status,
                    profile_mapping=pmap,
                    exploitability="high",
                    fix_hint=fix,
                    confidence="high",
                    detector_version=DETECTOR_VERSION,
                    algorithm=asset.algorithm,
                    reason_code="disallowed-algorithm",
                ),
            )
            f.fingerprint = compute_fingerprint(f)
            findings.append(f)
            continue

        # 3. EO 14412 TLS 1.2 deadline check (TLS 1.3 required by 2030-01-02)
        if asset.algorithm == "TLSv1.2" and tls13_by is not None:
            lvl: Severity = "error" if as_of > tls13_by else "warning"
            f = Finding(
                rule_id="QS-PQC-001",
                level=lvl,
                message=(
                    f"TLSv1.2 detected; {policy.id} mandates TLS 1.3 support by {tls13_by.isoformat()} "
                    f"(evaluated as of {as_of.isoformat()})."
                ),
                environment=asset.environment,
                locations=[loc],
                properties=FindingProperties(
                    cwe="CWE-327",
                    ir8547_mapping="deprecated-after-2030",
                    profile_mapping=f"{policy.id}: tls13-by-{tls13_by.isoformat()}",
                    exploitability="medium",
                    fix_hint="Upgrade minimum protocol version to TLSv1.3 (e.g. ssl.TLSVersion.TLSv1_3 / tls.VersionTLS13).",
                    confidence="high",
                    detector_version=DETECTOR_VERSION,
                    algorithm=asset.algorithm,
                    reason_code="tls13-deadline",
                ),
            )
            f.fingerprint = compute_fingerprint(f)
            findings.append(f)
            continue

        # 4. Unstandardized draft PQC candidates (Kyber R3, Dilithium R3, Falcon pre-FIPS 206, HQC)
        if spec.unstandardized:
            lvl = "error" if (tier == "strict" or is_cnsa2) else "warning"
            replacement = (
                "ML-KEM (FIPS 203)" if spec.family in ("Kyber", "HQC") else "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)"
            )
            f = Finding(
                rule_id="QS-PQC-001",
                level=lvl,
                message=f"{asset.algorithm} is an unstandardized/draft PQC algorithm ({spec.standard}).",
                environment=asset.environment,
                locations=[loc],
                properties=FindingProperties(
                    cwe="CWE-327",
                    ir8547_mapping="unstandardized",
                    profile_mapping=f"{policy.id}: unstandardized",
                    exploitability="medium",
                    fix_hint=f"Migrate to finalized NIST standard {replacement}.",
                    confidence="high",
                    detector_version=DETECTOR_VERSION,
                    algorithm=asset.algorithm,
                    reason_code="unstandardized-pqc",
                ),
            )
            f.fingerprint = compute_fingerprint(f)
            findings.append(f)
            continue

        # 5. Skip classical ingredient safely wrapped in an approved hybrid when hybrids are allowed
        if asset.in_approved_hybrid and policy.allow_hybrids:
            continue

        # 6. CNSA 2.0 & profile parameter-set requirements (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512)
        if spec.category == "hybrid_kem" and not policy.allow_hybrids:
            f = Finding(
                rule_id="QS-PQC-001",
                level="error",
                message=f"{asset.algorithm}: profile {policy.id} requires pure ML-KEM-1024 rather than hybrid {asset.algorithm}.",
                environment=asset.environment,
                locations=[loc],
                properties=FindingProperties(
                    cwe="CWE-327",
                    ir8547_mapping="approved-hybrid",
                    profile_mapping=f"{policy.id}: requires ML-KEM-1024",
                    exploitability="low",
                    fix_hint="Use pure FIPS 203 ML-KEM-1024 for CNSA 2.0 / NSS compliance.",
                    confidence="high",
                    detector_version=DETECTOR_VERSION,
                    algorithm=asset.algorithm,
                    reason_code="profile-parameter-mismatch",
                ),
            )
            f.fingerprint = compute_fingerprint(f)
            findings.append(f)
            continue

        if spec.category == "kem" and reqs.kem and asset.algorithm not in reqs.kem:
            expected = ", ".join(reqs.kem)
            f = Finding(
                rule_id="QS-PQC-001",
                level="error",
                message=f"{asset.algorithm} does not meet {policy.id}: requires {expected}.",
                environment=asset.environment,
                locations=[loc],
                properties=FindingProperties(
                    cwe="CWE-326",
                    ir8547_mapping="approved",
                    profile_mapping=f"{policy.id}: requires {expected}",
                    exploitability="low",
                    fix_hint=f"Switch KEM parameter set from {asset.algorithm} to {expected}.",
                    confidence="high",
                    detector_version=DETECTOR_VERSION,
                    algorithm=asset.algorithm,
                    reason_code="profile-parameter-mismatch",
                ),
            )
            f.fingerprint = compute_fingerprint(f)
            findings.append(f)
            continue

        if spec.category == "signature" and spec.is_pqc and reqs.signature and asset.algorithm not in reqs.signature:
            expected = ", ".join(reqs.signature)
            f = Finding(
                rule_id="QS-PQC-001",
                level="error",
                message=f"{asset.algorithm} does not meet {policy.id}: requires {expected}.",
                environment=asset.environment,
                locations=[loc],
                properties=FindingProperties(
                    cwe="CWE-326",
                    ir8547_mapping="approved",
                    profile_mapping=f"{policy.id}: requires {expected}",
                    exploitability="low",
                    fix_hint=f"Switch signature parameter set from {asset.algorithm} to {expected}.",
                    confidence="high",
                    detector_version=DETECTOR_VERSION,
                    algorithm=asset.algorithm,
                    reason_code="profile-parameter-mismatch",
                ),
            )
            f.fingerprint = compute_fingerprint(f)
            findings.append(f)
            continue

        if spec.category == "symmetric" and reqs.symmetric and asset.algorithm not in reqs.symmetric:
            expected = ", ".join(reqs.symmetric)
            f = Finding(
                rule_id="QS-PQC-001",
                level="error",
                message=f"{asset.algorithm} does not meet {policy.id}: requires {expected}.",
                environment=asset.environment,
                locations=[loc],
                properties=FindingProperties(
                    cwe="CWE-326",
                    ir8547_mapping="approved",
                    profile_mapping=f"{policy.id}: requires {expected}",
                    exploitability="low",
                    fix_hint=f"Upgrade symmetric cipher strength to {expected}.",
                    confidence="high",
                    detector_version=DETECTOR_VERSION,
                    algorithm=asset.algorithm,
                    reason_code="profile-parameter-mismatch",
                ),
            )
            f.fingerprint = compute_fingerprint(f)
            findings.append(f)
            continue

        if spec.category == "hash" and reqs.hash and asset.algorithm not in reqs.hash:
            expected = ", ".join(reqs.hash)
            f = Finding(
                rule_id="QS-PQC-001",
                level="error",
                message=f"{asset.algorithm} does not meet {policy.id}: requires {expected}.",
                environment=asset.environment,
                locations=[loc],
                properties=FindingProperties(
                    cwe="CWE-326",
                    ir8547_mapping="approved",
                    profile_mapping=f"{policy.id}: requires {expected}",
                    exploitability="low",
                    fix_hint=f"Upgrade hash function to {expected}.",
                    confidence="high",
                    detector_version=DETECTOR_VERSION,
                    algorithm=asset.algorithm,
                    reason_code="profile-parameter-mismatch",
                ),
            )
            f.fingerprint = compute_fingerprint(f)
            findings.append(f)
            continue

        # 7. Quantum-vulnerable classical asymmetric schemes (IR 8547 + EO 14412 + CNSA 2.0)
        if spec.quantum_vulnerable:
            # Handle explicit qshield:migrate annotation
            if asset.annotation and asset.annotation.kind == "migrate":
                ann = asset.annotation
                if ann.due:
                    due_dt = _parse_date(ann.due)
                    if as_of > due_dt or as_of > dis_after:
                        f = Finding(
                            rule_id="QS-PQC-001",
                            level="error",
                            message=(
                                f"migration-deadline-expired: {asset.algorithm} planned migration to "
                                f"{ann.target or 'PQC'} was due {ann.due} (as-of {as_of.isoformat()}, "
                                f"ticket: {ann.ticket or 'none'})."
                            ),
                            environment=asset.environment,
                            locations=[loc],
                            properties=FindingProperties(
                                cwe="CWE-327",
                                ir8547_mapping=ir_status,
                                profile_mapping=f"{policy.id}: migration-expired",
                                exploitability="medium",
                                fix_hint=f"Complete migration from {asset.algorithm} to {ann.target or 'FIPS 203/204'} or renew risk approval.",
                                confidence="high",
                                detector_version=DETECTOR_VERSION,
                                algorithm=asset.algorithm,
                                reason_code="migration-deadline-expired",
                            ),
                        )
                        f.fingerprint = compute_fingerprint(f)
                        findings.append(f)
                        continue
                # Valid active migration waiver
                f = Finding(
                    rule_id="QS-PQC-001",
                    level="note",
                    message=(
                        f"{asset.algorithm} has active migration plan → {ann.target or 'PQC'} "
                        f"due {ann.due or 'unspecified'} (ticket: {ann.ticket or 'none'})."
                    ),
                    environment=asset.environment,
                    locations=[loc],
                    properties=FindingProperties(
                        cwe="CWE-327",
                        ir8547_mapping=ir_status,
                        profile_mapping=f"{policy.id}: migration-tracked",
                        exploitability="informational",
                        fix_hint=f"Track scheduled transition to {ann.target or 'FIPS 203/204'} before {ann.due or '2030-12-31'}.",
                        confidence="high",
                        detector_version=DETECTOR_VERSION,
                        algorithm=asset.algorithm,
                        reason_code="migration-annotated",
                    ),
                )
                f.fingerprint = compute_fingerprint(f)
                findings.append(f)
                continue

            # Unannotated quantum-vulnerable algorithm: compute date-indexed severity
            is_ke = spec.category in ("key_exchange", "pke")
            if is_cnsa2:
                lvl = "error"
                pmap = f"cnsa2: requires {'ML-KEM-1024' if is_ke else 'ML-DSA-87'}"
                reason = "cnsa2-quantum-vulnerable"
            elif ke_by and is_ke and as_of > ke_by:
                lvl = "error"
                pmap = f"{policy.id}: hva-ke-deadline-{ke_by.isoformat()}"
                reason = "eo14412-ke-deadline"
            elif sig_by and not is_ke and as_of > sig_by:
                lvl = "error"
                pmap = f"{policy.id}: hva-sig-deadline-{sig_by.isoformat()}"
                reason = "eo14412-sig-deadline"
            elif as_of > dis_after:
                lvl = "error"
                pmap = f"{policy.id}: disallowed-after-2035"
                reason = "ir8547-disallowed"
            elif as_of > dep_after:
                # For eo14412-hva signatures in 2031, honor explicit signatures_by=2031-12-31 unless ir8547 strict
                if policy.id == "eo14412-hva" and not is_ke and sig_by and as_of <= sig_by:
                    lvl = "warning"
                    pmap = f"{policy.id}: hva-sig-due-{sig_by.isoformat()}"
                    reason = "eo14412-sig-approaching"
                else:
                    lvl = "error"
                    pmap = f"{policy.id}: deprecated-after-2030"
                    reason = "ir8547-deprecated"
            else:
                lvl = "warning"
                pmap = f"{policy.id}: {ir_status}"
                reason = "ir8547-upcoming"

            replacement = (
                "ML-KEM-1024" if (is_cnsa2 and is_ke)
                else "ML-DSA-87" if is_cnsa2
                else "ML-KEM-768 / X25519MLKEM768 (FIPS 203)" if is_ke
                else "ML-DSA-65 (FIPS 204)"
            )
            f = Finding(
                rule_id="QS-PQC-001",
                level=lvl,
                message=(
                    f"Quantum-vulnerable {asset.algorithm} without migration annotation "
                    f"({ir_status}; profile={policy.id}, as-of={as_of.isoformat()})."
                ),
                environment=asset.environment,
                locations=[loc],
                properties=FindingProperties(
                    cwe="CWE-327",
                    ir8547_mapping=ir_status,
                    profile_mapping=pmap,
                    exploitability="medium" if lvl == "error" else "low",
                    fix_hint=(
                        f"Migrate to {replacement}, or document a scheduled plan with "
                        f"`qshield:migrate target={replacement.split()[0]} due=2029-12-31 ticket=SEC-XXX`."
                    ),
                    confidence="high",
                    detector_version=DETECTOR_VERSION,
                    algorithm=asset.algorithm,
                    reason_code=reason,
                ),
            )
            f.fingerprint = compute_fingerprint(f)
            findings.append(f)

    return findings


def evaluate_rule_040(
    assets: list[CryptoAsset],
    units: list[ScanUnit],
    budgets: SizeBudgets,
) -> list[Finding]:
    """QS-PQC-040: Generic artifact size/memory budget check (generic byte-size policy check)."""
    findings: list[Finding] = []
    # Map file -> inline qshield:budget annotations
    file_budgets: dict[str, list[tuple[int, dict[str, int]]]] = {}
    for u in units:
        for ann in u.annotations:
            if ann.kind == "budget" and ann.budgets:
                file_budgets.setdefault(u.rel_path, []).append((ann.line, ann.budgets))

    for asset in assets:
        spec = lookup_algorithm(asset.algorithm)
        eff = {
            "max_sig_bytes": budgets.max_sig_bytes,
            "max_pk_bytes": budgets.max_pk_bytes,
            "max_ct_bytes": budgets.max_ct_bytes,
            "max_sk_bytes": budgets.max_sk_bytes,
        }
        # Apply file/inline qshield:budget overrides
        for bline, bmap in file_budgets.get(asset.file, []):
            if bline <= asset.line:
                for k, v in bmap.items():
                    if eff.get(k) is None or v < eff[k]:
                        eff[k] = v

        checks = [
            ("signature", spec.sig_bytes, eff["max_sig_bytes"]),
            ("public key", spec.pk_bytes, eff["max_pk_bytes"]),
            ("ciphertext", spec.ct_bytes, eff["max_ct_bytes"]),
            ("secret key", spec.sk_bytes, eff["max_sk_bytes"]),
        ]
        for label, actual, limit in checks:
            if actual is not None and limit is not None and actual > limit:
                delta = actual - limit
                f = Finding(
                    rule_id="QS-PQC-040",
                    level="warning",
                    message=(
                        f"{asset.algorithm} {label} size ({actual} B) exceeds declared budget "
                        f"({limit} B, +{delta} B over limit)."
                    ),
                    environment=asset.environment,
                    locations=[
                        FindingLocation(
                            file=asset.file,
                            start_line=asset.line,
                            function=asset.function,
                            snippet=asset.snippet,
                        )
                    ],
                    properties=FindingProperties(
                        exploitability="informational",
                        fix_hint=(
                            f"Select a smaller approved parameter set (if allowed by policy) or raise the "
                            f"declared {label} byte budget to >= {actual} B."
                        ),
                        confidence="high",
                        detector_version=DETECTOR_VERSION,
                        algorithm=asset.algorithm,
                        reason_code=f"budget-exceeded-{label.replace(' ', '-')}",
                    ),
                )
                f.fingerprint = compute_fingerprint(f)
                findings.append(f)

    return findings


def evaluate_rule_050(assets: list[CryptoAsset], policy: PolicyConfig) -> list[Finding]:
    """QS-PQC-050: No PQC present when production contains quantum-vulnerable asymmetric crypto."""
    if not policy.require_pqc_in_prod:
        return []
    prod_assets = [a for a in assets if a.environment in policy.gated_environments]
    if not prod_assets:
        return []
    has_pqc = any(lookup_algorithm(a.algorithm).is_pqc for a in prod_assets)
    vuln_asymm = [
        a for a in prod_assets
        if lookup_algorithm(a.algorithm).quantum_vulnerable
        and not (a.annotation and a.annotation.kind == "legacy-use")
    ]
    if has_pqc or not vuln_asymm:
        return []
    first = vuln_asymm[0]
    f = Finding(
        rule_id="QS-PQC-050",
        level="error",
        message=(
            f"No post-quantum cryptography detected in production ({len(vuln_asymm)} "
            f"quantum-vulnerable asymmetric usage(s), starting at {first.file}:{first.line})."
        ),
        environment=first.environment,
        locations=[FindingLocation(file=first.file, start_line=first.line, snippet=first.snippet)],
        properties=FindingProperties(
            ir8547_mapping="deprecated-after-2030",
            profile_mapping=f"{policy.id}: missing-pqc",
            exploitability="medium",
            fix_hint=(
                "Introduce FIPS 203 ML-KEM (or X25519MLKEM768 hybrid) for key establishment "
                "and FIPS 204 ML-DSA / FIPS 205 SLH-DSA for signatures."
            ),
            confidence="high",
            detector_version=DETECTOR_VERSION,
            reason_code="no-pqc-in-production",
        ),
    )
    f.fingerprint = compute_fingerprint(f)
    return [f]


def evaluate_rule_060(assets: list[CryptoAsset], agility_abstractions: list[str], policy: PolicyConfig) -> list[Finding]:
    """QS-PQC-060: Single-KEM dependency without crypto-agility abstraction."""
    prod_kems = [
        a for a in assets
        if a.environment in policy.gated_environments
        and lookup_algorithm(a.algorithm).category in ("kem", "hybrid_kem")
    ]
    if not prod_kems:
        return []
    families = {lookup_algorithm(a.algorithm).family for a in prod_kems}
    if len(families) >= 2 or len(agility_abstractions) > 0:
        return []
    first = prod_kems[0]
    f = Finding(
        rule_id="QS-PQC-060",
        level="note",
        message=(
            f"Single KEM family ({sorted(families)[0]}) used directly in production without a detected "
            f"crypto-agility abstraction interface."
        ),
        environment=first.environment,
        locations=[FindingLocation(file=first.file, start_line=first.line, snippet=first.snippet)],
        properties=FindingProperties(
            exploitability="informational",
            fix_hint=(
                "Wrap concrete KEM calls behind a provider interface (Python Protocol/ABC, Go interface, "
                "or C function-pointer struct) and annotate with `qshield:agility-provider interface=<Name>` "
                "to prepare for backup algorithm substitution (e.g., future NIST HQC standard)."
            ),
            confidence="medium",
            detector_version=DETECTOR_VERSION,
            algorithm=first.algorithm,
            reason_code="single-kem-no-agility",
        ),
    )
    f.fingerprint = compute_fingerprint(f)
    return [f]
