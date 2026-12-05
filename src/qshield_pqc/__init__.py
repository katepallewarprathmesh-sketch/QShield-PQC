"""QShield-PQC public package facade.

Only the high-level `QShieldClient`, abstract interfaces, public data models,
domain exceptions, and exit-code constants are exported as stable API.
Internal implementation details reside under `qshield_pqc._internal`.
"""

from __future__ import annotations

from qshield_pqc.client import QShieldClient
from qshield_pqc.errors import (
    ConfigurationError,
    ProfileMismatchError,
    ProvenanceError,
    QShieldError,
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
    CollectionResult,
    CorpusReport,
    CryptoAsset,
    DependencyPackage,
    DetectorResult,
    Diagnostic,
    Finding,
    FindingLocation,
    FindingProperties,
    GateDecision,
    KeyBundleInfo,
    PolicyConfig,
    RuleInfo,
    RuleMetrics,
    ScanOptions,
    ScanReport,
    ScanSummary,
    ScanUnit,
    SignResult,
    SizeBudgets,
    VerifyResult,
)

__version__ = "0.1.0"
DISCLAIMER = (
    "Automated static & compiler-artifact detection only — "
    "not formal verification or FIPS 140-3 module validation."
)

EXIT_OK = 0
EXIT_GATE_FAIL = 1
EXIT_PROFILE_MISMATCH = 2
EXIT_CONFIG_ERROR = 3
EXIT_RUNTIME_ERROR = 4

__all__ = [
    "DISCLAIMER",
    "EXIT_CONFIG_ERROR",
    "EXIT_GATE_FAIL",
    "EXIT_OK",
    "EXIT_PROFILE_MISMATCH",
    "EXIT_RUNTIME_ERROR",
    "CbomEmitter",
    "CollectionResult",
    "ConfigurationError",
    "CorpusEvaluator",
    "CorpusReport",
    "CryptoAsset",
    "CryptoDetector",
    "DependencyPackage",
    "DetectorResult",
    "Diagnostic",
    "Finding",
    "FindingLocation",
    "FindingProperties",
    "GateDecision",
    "KeyBundleInfo",
    "PolicyConfig",
    "PolicyEvaluator",
    "ProfileMismatchError",
    "ProvenanceError",
    "ProvenanceProvider",
    "QShieldClient",
    "QShieldError",
    "RuleInfo",
    "RuleMetrics",
    "SarifEmitter",
    "ScanOptions",
    "ScanReport",
    "ScanSummary",
    "ScanUnit",
    "SignResult",
    "SizeBudgets",
    "SourceCollector",
    "ValidationError",
    "VerifyResult",
    "__version__",
]
