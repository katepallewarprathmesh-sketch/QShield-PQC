"""High-level facade hiding QShield-PQC's internal analysis, emission, and signing details."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from qshield_pqc.errors import (
    ConfigurationError,
    ProfileMismatchError,
    ProvenanceError,
    ValidationError,
)
from qshield_pqc.interfaces import (
    CbomEmitter,
    CorpusEvaluator,
    CryptoDetector,
    PolicyEvaluator,
    ProvenanceProvider,
    SarifEmitter,
    SourceCollector,
)
from qshield_pqc.models import (
    CorpusReport,
    CryptoAsset,
    Diagnostic,
    Finding,
    KeyBundleInfo,
    PolicyConfig,
    RuleInfo,
    ScanOptions,
    ScanReport,
    ScanSummary,
    SigningProfile,
    SignResult,
    SizeBudgets,
    VerifyResult,
)


class QShieldClient:
    """Single public entry point for scanning, policy inspection, validation, and provenance.

    All underlying subsystems implement abstract base classes in `qshield_pqc.interfaces`
    and may be overridden via constructor injection without importing internal modules.
    """

    def __init__(
        self,
        *,
        collector: SourceCollector | None = None,
        detectors: Sequence[CryptoDetector] | None = None,
        extra_detectors: Sequence[CryptoDetector] = (),
        cbom_emitter: CbomEmitter | None = None,
        sarif_emitter: SarifEmitter | None = None,
        policy_evaluator: PolicyEvaluator | None = None,
        provenance: ProvenanceProvider | None = None,
        corpus_evaluator: CorpusEvaluator | None = None,
    ) -> None:
        from qshield_pqc._internal.adapters import (
            CycloneDXEmitter,
            DefaultSourceCollector,
            DsseProvenanceProvider,
            SarifReportEmitter,
            YamlCorpusEvaluator,
            YamlPolicyEvaluator,
            default_detectors,
        )

        self._collector: SourceCollector = collector or DefaultSourceCollector()
        base_detectors = list(detectors) if detectors is not None else default_detectors()
        self._detectors: list[CryptoDetector] = [*base_detectors, *extra_detectors]
        self._cbom_emitter: CbomEmitter = cbom_emitter or CycloneDXEmitter()
        self._sarif_emitter: SarifEmitter = sarif_emitter or SarifReportEmitter()
        self._policy_evaluator: PolicyEvaluator = policy_evaluator or YamlPolicyEvaluator()
        self._provenance: ProvenanceProvider = provenance or DsseProvenanceProvider()
        self._corpus_evaluator: CorpusEvaluator = corpus_evaluator or YamlCorpusEvaluator()

    def scan(self, target: str | Path, options: ScanOptions | None = None) -> ScanReport:
        """Run an end-to-end cryptographic assurance scan against `target`."""
        from qshield_pqc._internal.adapters import run_repository_rules

        opts = options or ScanOptions()
        target_path = Path(target)
        eval_date = opts.as_of or datetime.now(timezone.utc).date()

        try:
            if opts.policy_path is None:
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", opts.profile):
                    raise ValueError(f"Invalid built-in profile name: '{opts.profile}'")
                policy = self._policy_evaluator.load(opts.profile)
            else:
                policy = self._policy_evaluator.load(opts.policy_path)
            collected = self._collector.collect(
                target_path,
                default_env=opts.default_env,
                auto_env=opts.auto_env,
                max_file_bytes=opts.max_file_bytes,
                excludes=opts.excludes,
                diff_base=opts.diff_base,
            )
        except (FileNotFoundError, ValueError) as exc:
            raise ConfigurationError(str(exc)) from exc

        eff_budgets = SizeBudgets(
            max_sig_bytes=(
                opts.budgets.max_sig_bytes
                if opts.budgets and opts.budgets.max_sig_bytes is not None
                else policy.budgets.max_sig_bytes
            ),
            max_pk_bytes=(
                opts.budgets.max_pk_bytes
                if opts.budgets and opts.budgets.max_pk_bytes is not None
                else policy.budgets.max_pk_bytes
            ),
            max_ct_bytes=(
                opts.budgets.max_ct_bytes
                if opts.budgets and opts.budgets.max_ct_bytes is not None
                else policy.budgets.max_ct_bytes
            ),
            max_sk_bytes=(
                opts.budgets.max_sk_bytes
                if opts.budgets and opts.budgets.max_sk_bytes is not None
                else policy.budgets.max_sk_bytes
            ),
        )

        assets: list[CryptoAsset] = []
        raw_findings: list[Finding] = []
        agility_abstractions: list[str] = []
        diagnostics: list[Diagnostic] = list(collected.diagnostics)

        for unit in collected.units:
            for detector in self._detectors:
                if unit.language not in detector.supported_languages:
                    continue
                try:
                    result = detector.analyze(unit)
                    assets.extend(result.assets)
                    raw_findings.extend(result.findings)
                    agility_abstractions.extend(result.agility_abstractions)
                    diagnostics.extend(result.diagnostics)
                except Exception as exc:
                    diagnostics.append(
                        Diagnostic(
                            level="warning",
                            file=unit.rel_path,
                            message=f"Detector '{detector.detector_id}' failed cleanly: {exc}",
                        )
                    )

        dep_versions = {d.canonical_name: d.version for d in collected.dependencies if d.version}
        for asset in assets:
            if asset.library and not asset.library_version and asset.library in dep_versions:
                asset.library_version = dep_versions[asset.library]

        assets.sort(key=lambda a: (a.file, a.line, a.algorithm))

        try:
            repo_findings, repo_diags = run_repository_rules(
                collected=collected,
                assets=assets,
                agility_abstractions=agility_abstractions,
                policy=policy,
                eval_date=eval_date,
                tier=opts.tier,
                budgets=eff_budgets,
                enable_asm_check=opts.enable_asm_check,
                advisories_file=opts.advisories_path,
            )
        except (FileNotFoundError, ValueError) as exc:
            raise ConfigurationError(str(exc)) from exc

        raw_findings.extend(repo_findings)
        diagnostics.extend(repo_diags)

        final_findings = self._policy_evaluator.apply_overrides(
            raw_findings, policy, tier=opts.tier
        )
        gate = self._policy_evaluator.evaluate_gate(
            final_findings, policy, fail_on=opts.fail_on
        )

        target_name = target_path.resolve().name or "repository"
        cbom: dict[str, Any] | None = None
        if opts.emit_cbom:
            cbom = self._cbom_emitter.emit(
                target_name=target_name,
                assets=assets,
                dependencies=collected.dependencies,
                findings=final_findings,
                policy=policy,
                as_of=eval_date,
                deterministic=opts.deterministic,
            )
            if opts.validate_schema:
                errs = self._cbom_emitter.validate(cbom)
                if errs:
                    raise ValidationError(
                        "Emitted CBOM failed schema validation: " + "; ".join(errs[:5])
                    )

        sarif: dict[str, Any] | None = None
        if opts.emit_sarif:
            sarif = self._sarif_emitter.emit(
                final_findings,
                policy=policy,
                as_of=eval_date.isoformat(),
                tier=opts.tier,
            )
            if opts.validate_schema:
                errs = self._sarif_emitter.validate(sarif)
                if errs:
                    raise ValidationError(
                        "Emitted SARIF failed schema validation: " + "; ".join(errs[:5])
                    )

        summary = ScanSummary(
            target=str(target_path),
            profile=policy.id,
            profile_version=policy.version,
            signing_profile=policy.signing_profile,
            tier=opts.tier,
            as_of=eval_date.isoformat(),
            fail_on=opts.fail_on,
            files_scanned=len(collected.units),
            files_skipped=collected.skipped_count,
            assets_detected=len(assets),
            unique_algorithms=len({a.algorithm for a in assets}),
            dependencies_resolved=len(collected.dependencies),
            total_findings=len(final_findings),
            gated_errors=gate.errors,
            gated_warnings=gate.warnings,
            gated_notes=gate.notes,
            gate_passed=gate.passed,
        )

        return ScanReport(
            summary=summary,
            assets=assets,
            dependencies=collected.dependencies,
            findings=final_findings,
            diagnostics=diagnostics,
            cbom=cbom,
            sarif=sarif,
        )

    def validate_cbom(self, cbom_or_path: dict[str, Any] | str | Path) -> list[str]:
        """Validate a CBOM dict or JSON file against the bundled CycloneDX 1.6 schema."""
        if isinstance(cbom_or_path, dict):
            return self._cbom_emitter.validate(cbom_or_path)
        path = Path(cbom_or_path)
        if not path.is_file():
            raise ConfigurationError(f"File not found: {path}")
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            return [f"Invalid JSON: {exc}"]
        return self._cbom_emitter.validate(doc)

    def validate_sarif(self, sarif: dict[str, Any]) -> list[str]:
        """Validate a SARIF 2.1.0 dict against the bundled SARIF schema."""
        return self._sarif_emitter.validate(sarif)

    def keygen(
        self,
        out_dir: str | Path,
        *,
        profile: SigningProfile = "nist-baseline",
        valid_days: int = 365,
        key_id: str | None = None,
    ) -> KeyBundleInfo:
        """Generate an offline root key, working key, and root attestation."""
        return self._provenance.generate_keys(
            Path(out_dir), profile=profile, valid_days=valid_days, key_id=key_id
        )

    def sign(
        self,
        cbom_path: str | Path,
        key_path: str | Path,
        out_path: str | Path | None = None,
        *,
        profile: SigningProfile | None = None,
        policy_id: str = "ir8547",
        policy_version: str = "1.0.0",
        as_of: str | None = None,
        chain_path: str | Path | None = None,
        attestation_path: str | Path | None = None,
    ) -> SignResult:
        """Sign a CycloneDX CBOM into a DSSE envelope using post-quantum signatures."""
        cbom_p = Path(cbom_path)
        key_p = Path(key_path)
        if not cbom_p.is_file() or not key_p.is_file():
            raise ConfigurationError("Missing CBOM or key file.")
        dest = Path(out_path) if out_path is not None else cbom_p.with_suffix(cbom_p.suffix + ".dsse.json")
        try:
            return self._provenance.sign(
                cbom_p,
                key_p,
                dest,
                profile=profile,
                policy_id=policy_id,
                policy_version=policy_version,
                as_of=as_of,
                chain_path=Path(chain_path) if chain_path is not None else None,
                attestation_path=Path(attestation_path) if attestation_path is not None else None,
            )
        except ProfileMismatchError:
            raise
        except Exception as exc:
            raise ProvenanceError(str(exc)) from exc

    def verify(
        self,
        envelope_path: str | Path,
        public_key_path: str | Path,
        *,
        required_profile: SigningProfile | None = None,
        cbom_path: str | Path | None = None,
        root_public_key_path: str | Path | None = None,
        attestation_path: str | Path | None = None,
        chain_path: str | Path | None = None,
    ) -> VerifyResult:
        """Verify a signed DSSE CBOM envelope, root attestation, and snapshot chain."""
        env_p = Path(envelope_path)
        key_p = Path(public_key_path)
        if not env_p.is_file() or not key_p.is_file():
            raise ConfigurationError("Missing envelope or public key file.")
        return self._provenance.verify(
            env_p,
            key_p,
            required_profile=required_profile,
            cbom_path=Path(cbom_path) if cbom_path is not None else None,
            root_public_key_path=Path(root_public_key_path) if root_public_key_path is not None else None,
            attestation_path=Path(attestation_path) if attestation_path is not None else None,
            chain_path=Path(chain_path) if chain_path is not None else None,
        )

    def profile_algorithms(self, profile: SigningProfile) -> tuple[str, str]:
        """Return `(working_algorithm, root_algorithm)` for a signing profile."""
        return self._provenance.profile_algorithms(profile)

    def list_rules(self) -> list[RuleInfo]:
        """Return metadata for all built-in assurance rules."""
        from qshield_pqc._internal.adapters import list_builtin_rules

        return list_builtin_rules()

    def list_policies(self) -> list[PolicyConfig]:
        """Return all bundled compliance policy profiles."""
        return self._policy_evaluator.list_builtin()

    def evaluate_corpus(
        self,
        manifest_path: str | Path,
        *,
        min_recall: float | None = None,
        max_fp_rate: float | None = None,
        enable_asm_check: bool = False,
    ) -> CorpusReport:
        """Evaluate detectors against an external labelled benchmark manifest."""
        mp = Path(manifest_path)
        if not mp.is_file():
            raise ConfigurationError(f"Corpus manifest not found: {mp}")
        return self._corpus_evaluator.evaluate(
            mp,
            min_recall=min_recall,
            max_fp_rate=max_fp_rate,
            enable_asm_check=enable_asm_check,
        )


__all__ = ["QShieldClient"]
