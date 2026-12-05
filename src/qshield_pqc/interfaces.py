"""Abstract base interfaces decoupling QShield-PQC contracts from implementations."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import date
from pathlib import Path
from typing import Any

from qshield_pqc.models import (
    CollectionResult,
    CorpusReport,
    CryptoAsset,
    DependencyPackage,
    DetectorResult,
    Environment,
    FailOnLevel,
    Finding,
    GateDecision,
    KeyBundleInfo,
    PolicyConfig,
    PolicyTier,
    ScanUnit,
    SigningProfile,
    SignResult,
    VerifyResult,
)


class SourceCollector(ABC):
    """Discovers source files, dependency manifests, and build metadata."""

    @abstractmethod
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
        """Collect normalized scan units and resolved dependencies for `target`."""


class CryptoDetector(ABC):
    """Pure, per-unit cryptographic asset and assurance detector."""

    @property
    @abstractmethod
    def detector_id(self) -> str:
        """Unique identifier for this detector."""

    @property
    @abstractmethod
    def detector_version(self) -> str:
        """Semantic version of this detector."""

    @property
    @abstractmethod
    def supported_languages(self) -> frozenset[str]:
        """Set of ScanUnit language tags handled by this detector."""

    @abstractmethod
    def analyze(self, unit: ScanUnit) -> DetectorResult:
        """Inspect one normalized ScanUnit without mutating external state."""


class CbomEmitter(ABC):
    """Builds and validates CycloneDX CBOM documents."""

    @abstractmethod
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
        """Serialize scan results into a CBOM JSON structure."""

    @abstractmethod
    def validate(self, cbom: dict[str, Any]) -> list[str]:
        """Return schema validation errors (empty list when valid)."""


class SarifEmitter(ABC):
    """Builds and validates SARIF reports."""

    @abstractmethod
    def emit(
        self,
        findings: list[Finding],
        *,
        policy: PolicyConfig,
        as_of: str,
        tier: PolicyTier,
    ) -> dict[str, Any]:
        """Serialize findings into a SARIF JSON structure."""

    @abstractmethod
    def validate(self, sarif: dict[str, Any]) -> list[str]:
        """Return schema validation errors (empty list when valid)."""


class PolicyEvaluator(ABC):
    """Loads compliance profiles, applies severity overrides, and evaluates CI gates."""

    @abstractmethod
    def load(self, name_or_path: str | Path) -> PolicyConfig:
        """Load a built-in profile by ID or a custom YAML policy by path."""

    @abstractmethod
    def list_builtin(self) -> list[PolicyConfig]:
        """Return all bundled compliance policy profiles."""

    @abstractmethod
    def apply_overrides(
        self,
        findings: list[Finding],
        policy: PolicyConfig,
        *,
        tier: PolicyTier = "baseline",
    ) -> list[Finding]:
        """Apply policy rule enablement and tier severity rules."""

    @abstractmethod
    def evaluate_gate(
        self,
        findings: list[Finding],
        policy: PolicyConfig,
        *,
        fail_on: FailOnLevel = "error",
    ) -> GateDecision:
        """Compute gated severity counts and pass/fail decision."""


class ProvenanceProvider(ABC):
    """Generates post-quantum key bundles and signs/verifies CBOM envelopes."""

    @abstractmethod
    def profile_algorithms(self, profile: SigningProfile) -> tuple[str, str]:
        """Return the `(working_algorithm, root_algorithm)` pair for `profile`."""

    @abstractmethod
    def generate_keys(
        self,
        out_dir: Path,
        *,
        profile: SigningProfile = "nist-baseline",
        valid_days: int = 365,
        key_id: str | None = None,
    ) -> KeyBundleInfo:
        """Create offline root and working keys plus a signed working-key attestation."""

    @abstractmethod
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
        """Sign a CBOM artifact into a verifiable envelope."""

    @abstractmethod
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
        """Verify an envelope, optional root attestation, and optional snapshot chain."""


class CorpusEvaluator(ABC):
    """Evaluates detectors against an external labelled benchmark manifest."""

    @abstractmethod
    def evaluate(
        self,
        manifest_path: Path,
        *,
        min_recall: float | None = None,
        max_fp_rate: float | None = None,
        enable_asm_check: bool = False,
    ) -> CorpusReport:
        """Run the benchmark defined by `manifest_path` and return aggregated metrics."""


__all__ = [
    "CbomEmitter",
    "CorpusEvaluator",
    "CryptoDetector",
    "PolicyEvaluator",
    "ProvenanceProvider",
    "SarifEmitter",
    "SourceCollector",
]
