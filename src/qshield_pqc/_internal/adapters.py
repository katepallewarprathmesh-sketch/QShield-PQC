"""Concrete adapters binding internal engines to public abstract interfaces."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

from qshield_pqc._internal.catalog import RULE_CATALOG
from qshield_pqc._internal.collect.discovery import discover_units
from qshield_pqc._internal.collect.lockfiles import resolve_dependencies_and_flags
from qshield_pqc._internal.corpus import evaluate_corpus as _evaluate_corpus
from qshield_pqc._internal.detectors.advisory_matcher import load_advisories, match_advisories
from qshield_pqc._internal.detectors.asm_branch import run_asm_branch_detector
from qshield_pqc._internal.detectors.c_ast import CAstDetector
from qshield_pqc._internal.detectors.go_ast import GoAstDetector
from qshield_pqc._internal.detectors.python_ast import PythonAstDetector
from qshield_pqc._internal.detectors.repo_rules import (
    evaluate_rule_001,
    evaluate_rule_040,
    evaluate_rule_050,
    evaluate_rule_060,
)
from qshield_pqc._internal.emit.cbom import emit_cbom, validate_cbom_schema
from qshield_pqc._internal.emit.sarif import emit_sarif, validate_sarif_schema
from qshield_pqc._internal.policy.engine import (
    apply_policy_overrides,
    evaluate_gate,
    list_builtin_policies,
    load_policy,
)
from qshield_pqc._internal.provenance.dsse import (
    PROFILE_ALGORITHMS,
    generate_key_bundle,
    sign_cbom,
    verify_envelope,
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
    CollectionResult,
    CorpusReport,
    CryptoAsset,
    DependencyPackage,
    DetectorResult,
    Diagnostic,
    Environment,
    FailOnLevel,
    Finding,
    GateDecision,
    KeyBundleInfo,
    PolicyConfig,
    PolicyTier,
    RuleInfo,
    RuleMetrics,
    ScanUnit,
    SigningProfile,
    SignResult,
    SizeBudgets,
    VerifyResult,
)


class DefaultSourceCollector(SourceCollector):
    """Filesystem and git-diff source collector with lockfile resolution."""

    def collect(
        self,
        target: Path,
        *,
        default_env: Environment = "production",
        auto_env: bool = True,
        max_file_bytes: int = 2_097_152,
        excludes: list[str] | None = None,
        diff_base: str | None = None,
    ) -> CollectionResult:
        disc = discover_units(
            target,
            default_env=default_env,
            auto_env=auto_env,
            max_file_bytes=max_file_bytes,
            excludes=excludes,
            diff_base=diff_base,
        )
        dependencies, build_flags = resolve_dependencies_and_flags(disc.units)
        return CollectionResult(
            units=disc.units,
            dependencies=dependencies,
            build_flags=build_flags,
            build_configs=disc.build_configs,
            skipped_count=disc.skipped_count,
            diagnostics=disc.diagnostics,
        )


class _DetectorAdapter(CryptoDetector):
    """Adapts an internal language detector to the public CryptoDetector ABC."""

    def __init__(self, impl: Any) -> None:
        self._impl = impl

    @property
    def detector_id(self) -> str:
        return self._impl.detector_id

    @property
    def detector_version(self) -> str:
        return self._impl.detector_version

    @property
    def supported_languages(self) -> frozenset[str]:
        return self._impl.supported_languages

    def analyze(self, unit: ScanUnit) -> DetectorResult:
        return self._impl.analyze(unit)


def default_detectors() -> list[CryptoDetector]:
    return [
        _DetectorAdapter(PythonAstDetector()),
        _DetectorAdapter(GoAstDetector()),
        _DetectorAdapter(CAstDetector()),
    ]


def run_repository_rules(
    *,
    collected: CollectionResult,
    assets: list[CryptoAsset],
    agility_abstractions: list[str],
    policy: PolicyConfig,
    eval_date: date,
    tier: PolicyTier,
    budgets: SizeBudgets,
    enable_asm_check: bool,
    advisories_file: Path | None,
) -> tuple[list[Finding], list[Diagnostic]]:
    advisory_data = load_advisories(advisories_file, validate=True)
    findings: list[Finding] = []
    diagnostics: list[Diagnostic] = []

    findings.extend(match_advisories(collected.dependencies, collected.build_flags, advisory_data))
    asm_findings, asm_diags = run_asm_branch_detector(
        collected.units,
        collected.build_configs,
        collected.dependencies,
        advisory_data,
        enable_asm_check=enable_asm_check,
    )
    findings.extend(asm_findings)
    diagnostics.extend(asm_diags)

    findings.extend(evaluate_rule_001(assets, policy, eval_date, tier))
    findings.extend(evaluate_rule_040(assets, collected.units, budgets))
    findings.extend(evaluate_rule_050(assets, policy))
    findings.extend(evaluate_rule_060(assets, agility_abstractions, policy))
    return findings, diagnostics


class CycloneDXEmitter(CbomEmitter):
    """Default CycloneDX 1.6 CBOM emitter and offline validator."""

    def emit(
        self,
        *,
        target_name: str,
        assets: list[CryptoAsset],
        dependencies: list[DependencyPackage],
        findings: list[Finding],
        policy: PolicyConfig,
        as_of: date,
        deterministic: bool = False,
    ) -> dict[str, Any]:
        return emit_cbom(
            target_name=target_name,
            assets=assets,
            dependencies=dependencies,
            findings=findings,
            policy=policy,
            as_of=as_of,
            deterministic=deterministic,
        )

    def validate(self, cbom: dict[str, Any]) -> list[str]:
        return validate_cbom_schema(cbom)


class SarifReportEmitter(SarifEmitter):
    """Default SARIF 2.1.0 report emitter and offline validator."""

    def emit(
        self,
        findings: list[Finding],
        *,
        policy: PolicyConfig,
        as_of: str,
        tier: PolicyTier,
    ) -> dict[str, Any]:
        return emit_sarif(findings, policy=policy, as_of=as_of, tier=tier)

    def validate(self, sarif: dict[str, Any]) -> list[str]:
        return validate_sarif_schema(sarif)


class YamlPolicyEvaluator(PolicyEvaluator):
    """Default YAML policy loader with inheritance and gate evaluation."""

    def load(self, name_or_path: str | Path) -> PolicyConfig:
        return load_policy(name_or_path)

    def list_builtin(self) -> list[PolicyConfig]:
        return list_builtin_policies()

    def apply_overrides(
        self,
        findings: list[Finding],
        policy: PolicyConfig,
        *,
        tier: PolicyTier = "baseline",
    ) -> list[Finding]:
        return apply_policy_overrides(findings, policy, tier=tier)

    def evaluate_gate(
        self,
        findings: list[Finding],
        policy: PolicyConfig,
        *,
        fail_on: FailOnLevel = "error",
    ) -> GateDecision:
        passed, errors, warnings, notes = evaluate_gate(findings, policy, fail_on=fail_on)
        return GateDecision(passed=passed, errors=errors, warnings=warnings, notes=notes)


class DsseProvenanceProvider(ProvenanceProvider):
    """Default DSSE v1.0 provenance signer backed by ML-DSA and SLH-DSA."""

    def profile_algorithms(self, profile: SigningProfile) -> tuple[str, str]:
        return PROFILE_ALGORITHMS[profile]

    def generate_keys(
        self,
        out_dir: Path,
        *,
        profile: SigningProfile = "nist-baseline",
        valid_days: int = 365,
        key_id: str | None = None,
    ) -> KeyBundleInfo:
        raw = generate_key_bundle(out_dir, profile=profile, valid_days=valid_days, key_id=key_id)
        return KeyBundleInfo(
            profile=profile,
            root_algorithm=raw["root_algorithm"],
            root_key_id=raw["root_key_id"],
            working_algorithm=raw["working_algorithm"],
            working_key_id=raw["working_key_id"],
            out_dir=str(out_dir),
        )

    def sign(
        self,
        cbom_path: Path,
        key_path: Path,
        out_path: Path,
        *,
        profile: SigningProfile | None = None,
        policy_id: str = "ir8547",
        policy_version: str = "1.0.0",
        as_of: str | None = None,
        chain_path: Path | None = None,
        attestation_path: Path | None = None,
    ) -> SignResult:
        raw = sign_cbom(
            cbom_path,
            key_path,
            out_path,
            profile=profile,
            policy_id=policy_id,
            policy_version=policy_version,
            as_of=as_of,
            chain_path=chain_path,
            attestation_path=attestation_path,
        )
        return SignResult(
            envelope_path=str(raw["envelope_path"]),
            algorithm=raw["algorithm"],
            signing_profile=raw["signing_profile"],
            key_id=raw["key_id"],
            cbom_sha256=raw["cbom_sha256"],
            chain_seq=raw["chain_seq"],
        )

    def verify(
        self,
        envelope_path: Path,
        public_key_path: Path,
        *,
        required_profile: SigningProfile | None = None,
        cbom_path: Path | None = None,
        root_public_key_path: Path | None = None,
        attestation_path: Path | None = None,
        chain_path: Path | None = None,
    ) -> VerifyResult:
        raw = verify_envelope(
            envelope_path,
            public_key_path,
            required_profile=required_profile,
            cbom_path=cbom_path,
            root_pub_path=root_public_key_path,
            attestation_path=attestation_path,
            chain_path=chain_path,
        )
        return VerifyResult(
            valid=raw.valid,
            status=raw.status,
            exit_code=raw.exit_code,
            message=raw.message,
            details=dict(raw.details),
        )


class YamlCorpusEvaluator(CorpusEvaluator):
    """Evaluates detectors against an external YAML corpus manifest."""

    def evaluate(
        self,
        manifest_path: Path,
        *,
        min_recall: float | None = None,
        max_fp_rate: float | None = None,
        enable_asm_check: bool = False,
    ) -> CorpusReport:
        ev = _evaluate_corpus(
            manifest_path,
            min_recall_override=min_recall,
            max_fp_override=max_fp_rate,
            enable_asm_check=enable_asm_check,
        )
        metrics = {
            rid: RuleMetrics(
                rule_id=m.rule_id,
                tp=m.tp,
                fp=m.fp,
                tn=m.tn,
                fn=m.fn,
                recall=m.recall,
                precision=m.precision,
                fp_rate=m.fp_rate,
                min_recall=m.min_recall,
                max_fp_rate=m.max_fp_rate,
                experimental=m.experimental,
                passed=m.passed,
            )
            for rid, m in ev.metrics.items()
        }
        return CorpusReport(
            manifest_path=ev.manifest_path,
            total_units=ev.total_units,
            vulnerable_units=ev.vulnerable_units,
            clean_units=ev.clean_units,
            passed=ev.passed,
            metrics=metrics,
            raw=ev.to_dict(),
        )


def list_builtin_rules() -> list[RuleInfo]:
    return [
        RuleInfo(
            id=RULE_CATALOG[rid].id,
            slug=RULE_CATALOG[rid].slug,
            title=RULE_CATALOG[rid].title,
            cwe=RULE_CATALOG[rid].cwe,
            baseline=RULE_CATALOG[rid].default_level,
            strict=RULE_CATALOG[rid].strict_level,
            experimental=RULE_CATALOG[rid].experimental,
        )
        for rid in sorted(RULE_CATALOG.keys())
    ]
