"""Public data models for QShield-PQC inputs, findings, policies, and reports."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

Language = Literal["python", "go", "c", "cpp", "cmake", "lockfile", "config", "unknown"]
Environment = Literal["production", "development", "test", "unknown"]
Severity = Literal["error", "warning", "note"]
PolicyRuleSeverity = Literal["error", "warning", "note", "off"]
FailOnLevel = Literal["error", "warning", "note", "none"]
PolicyTier = Literal["baseline", "strict"]
Confidence = Literal["high", "medium", "low"]
Exploitability = Literal["high", "medium", "low", "informational"]
SigningProfile = Literal["nist-baseline", "cnsa2"]
TransitionStatus = Literal[
    "approved",
    "approved-hybrid",
    "deprecated-after-2030",
    "disallowed-after-2035",
    "legacy-use",
    "unstandardized",
]
AnnotationKind = Literal["migrate", "legacy-use", "budget", "agility-provider"]
AssuranceState = Literal["pass", "warn", "fail", "unknown"]


class SourceAnnotation(BaseModel):
    kind: AnnotationKind
    line: int = Field(ge=1)
    target: str | None = None
    due: str | None = None
    ticket: str | None = None
    owner: str | None = None
    reason: str | None = None
    interface: str | None = None
    budgets: dict[str, int] = Field(default_factory=dict)
    raw: str


class ScanUnit(BaseModel):
    """Normalized representation of a single discovered source or config file."""

    schema_version: Literal["1.0"] = "1.0"
    unit_id: str
    rel_path: str
    language: Language
    environment: Environment = "production"
    content_sha256: str
    size_bytes: int = Field(ge=0)
    content: str
    compiler: str | None = None
    compiler_version: str | None = None
    build_flags: list[str] = Field(default_factory=list)
    annotations: list[SourceAnnotation] = Field(default_factory=list)


class FindingLocation(BaseModel):
    file: str
    start_line: int = Field(ge=1)
    end_line: int | None = None
    start_column: int | None = None
    end_column: int | None = None
    function: str | None = None
    snippet: str | None = None


class FindingProperties(BaseModel):
    cwe: str | None = None
    ir8547_mapping: TransitionStatus | None = None
    profile_mapping: str | None = None
    exploitability: Exploitability | None = None
    fix_hint: str
    confidence: Confidence = "high"
    detector_version: str
    experimental: bool = False
    advisory_id: str | None = None
    algorithm: str | None = None
    reason_code: str | None = None
    mode: str | None = None
    source_url: str | None = None


class Finding(BaseModel):
    """Normalized cryptographic assurance finding."""

    schema_version: Literal["1.0"] = "1.0"
    rule_id: str = Field(pattern=r"^QS-PQC-[0-9]{3}$")
    level: Severity
    message: str
    environment: Environment = "production"
    fingerprint: str | None = None
    locations: list[FindingLocation] = Field(min_length=1)
    properties: FindingProperties


class CryptoAsset(BaseModel):
    """Detected cryptographic algorithm or protocol occurrence."""

    algorithm: str
    family: str
    primitive: str
    file: str
    line: int = Field(ge=1)
    end_line: int | None = None
    function: str | None = None
    environment: Environment = "production"
    library: str | None = None
    library_version: str | None = None
    crypto_functions: list[str] = Field(default_factory=list)
    curve: str | None = None
    parameter_set: str | None = None
    mode: str | None = None
    in_approved_hybrid: bool = False
    annotation: SourceAnnotation | None = None
    snippet: str | None = None


class DependencyPackage(BaseModel):
    """Resolved cryptographic library dependency."""

    name: str
    canonical_name: str
    version: str | None = None
    version_spec: str | None = None
    ecosystem: Literal["python", "go", "c", "rust"]
    file: str
    line: int = Field(ge=1)
    environment: Environment = "production"
    vendored: bool = False
    build_flags: dict[str, str] = Field(default_factory=dict)


class BuildFlagOccurrence(BaseModel):
    flag: str
    value: str
    file: str
    line: int = Field(ge=1)
    environment: Environment = "production"
    raw: str = ""


class BuildConfig(BaseModel):
    """Optional compiler and toolchain metadata."""

    library: str | None = None
    library_version: str | None = None
    compiler: str | None = None
    compiler_version: str | None = None
    arch: str = "x86_64"
    flags: list[str] = Field(default_factory=list)
    units: list[str] = Field(default_factory=list)
    source_file: str | None = None


class Diagnostic(BaseModel):
    level: Literal["warning", "info"] = "warning"
    file: str
    message: str


class CollectionResult(BaseModel):
    """Output contract returned by a SourceCollector implementation."""

    units: list[ScanUnit] = Field(default_factory=list)
    dependencies: list[DependencyPackage] = Field(default_factory=list)
    build_flags: list[BuildFlagOccurrence] = Field(default_factory=list)
    build_configs: list[BuildConfig] = Field(default_factory=list)
    skipped_count: int = 0
    diagnostics: list[Diagnostic] = Field(default_factory=list)


class DetectorResult(BaseModel):
    """Output contract returned by a CryptoDetector implementation."""

    assets: list[CryptoAsset] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    agility_abstractions: list[str] = Field(default_factory=list)
    diagnostics: list[Diagnostic] = Field(default_factory=list)


class RuleInfo(BaseModel):
    """Public metadata descriptor for a built-in rule."""

    id: str
    slug: str
    title: str
    cwe: str | None = None
    baseline: Severity
    strict: Severity
    experimental: bool = False


class RuleOverride(BaseModel):
    enabled: bool = True
    baseline: PolicyRuleSeverity | None = None
    strict: PolicyRuleSeverity | None = None


class PolicyDeadlines(BaseModel):
    deprecated_after: str = "2030-12-31"
    disallowed_after: str = "2035-12-31"
    tls13_by: str | None = None
    key_establishment_by: str | None = None
    signatures_by: str | None = None


class ParameterRequirements(BaseModel):
    kem: list[str] = Field(default_factory=list)
    signature: list[str] = Field(default_factory=list)
    stateful_signature: list[str] = Field(default_factory=list)
    disallowed_algorithms: list[str] = Field(default_factory=list)
    symmetric: list[str] = Field(default_factory=list)
    hash: list[str] = Field(default_factory=list)


class SizeBudgets(BaseModel):
    max_sig_bytes: int | None = None
    max_pk_bytes: int | None = None
    max_ct_bytes: int | None = None
    max_sk_bytes: int | None = None


class PolicyConfig(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    id: str
    name: str
    version: str
    description: str = ""
    reference: str = ""
    extends: str | None = None
    signing_profile: SigningProfile = "nist-baseline"
    gated_environments: list[Environment] = Field(default_factory=lambda: ["production"])
    allow_hybrids: bool = True
    require_pqc_in_prod: bool = True
    strict_experimental_rules: bool = False
    deadlines: PolicyDeadlines = Field(default_factory=PolicyDeadlines)
    parameter_requirements: ParameterRequirements = Field(default_factory=ParameterRequirements)
    budgets: SizeBudgets = Field(default_factory=SizeBudgets)
    rules: dict[str, RuleOverride] = Field(default_factory=dict)


class ScanOptions(BaseModel):
    """Configuration options for QShieldClient.scan()."""

    profile: str = "ir8547"
    policy_path: Path | None = None
    tier: PolicyTier = "baseline"
    as_of: date | None = None
    default_env: Environment = "production"
    auto_env: bool = True
    fail_on: FailOnLevel = "error"
    diff_base: str | None = None
    excludes: list[str] = Field(default_factory=list)
    max_file_bytes: int = 2_097_152
    budgets: SizeBudgets | None = None
    enable_asm_check: bool = False
    advisories_path: Path | None = None
    deterministic: bool = False
    emit_cbom: bool = True
    emit_sarif: bool = True
    validate_schema: bool = True


class GateDecision(BaseModel):
    passed: bool
    errors: int
    warnings: int
    notes: int


class ScanSummary(BaseModel):
    target: str
    profile: str
    profile_version: str
    signing_profile: SigningProfile
    tier: PolicyTier
    as_of: str
    fail_on: FailOnLevel
    files_scanned: int
    files_skipped: int
    assets_detected: int
    unique_algorithms: int
    dependencies_resolved: int
    total_findings: int
    gated_errors: int
    gated_warnings: int
    gated_notes: int
    gate_passed: bool


class ScanReport(BaseModel):
    summary: ScanSummary
    assets: list[CryptoAsset]
    dependencies: list[DependencyPackage]
    findings: list[Finding]
    diagnostics: list[Diagnostic] = Field(default_factory=list)
    cbom: dict[str, Any] | None = None
    sarif: dict[str, Any] | None = None


class KeyBundleInfo(BaseModel):
    profile: SigningProfile
    root_algorithm: str
    root_key_id: str
    working_algorithm: str
    working_key_id: str
    out_dir: str


class SignResult(BaseModel):
    envelope_path: str
    algorithm: str
    signing_profile: SigningProfile
    key_id: str
    cbom_sha256: str
    chain_seq: int | None = None


class VerifyResult(BaseModel):
    valid: bool
    status: str
    exit_code: int
    message: str
    details: dict[str, Any] = Field(default_factory=dict)


class RuleMetrics(BaseModel):
    rule_id: str
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    recall: float = 1.0
    precision: float = 1.0
    fp_rate: float = 0.0
    min_recall: float = 0.90
    max_fp_rate: float = 0.05
    experimental: bool = False
    passed: bool = True


class CorpusReport(BaseModel):
    manifest_path: str
    total_units: int
    vulnerable_units: int
    clean_units: int
    passed: bool
    metrics: dict[str, RuleMetrics] = Field(default_factory=dict)
    raw: dict[str, Any] = Field(default_factory=dict, exclude=True)
