"""Tests verifying abstraction boundaries, ABC contracts, and dependency injection."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

import qshield_pqc
from qshield_pqc import (
    CbomEmitter,
    CollectionResult,
    CorpusEvaluator,
    CryptoDetector,
    DetectorResult,
    Finding,
    FindingLocation,
    FindingProperties,
    PolicyEvaluator,
    ProvenanceProvider,
    QShieldClient,
    SarifEmitter,
    ScanOptions,
    ScanUnit,
    SourceCollector,
)

SRC_PKG = Path(__file__).resolve().parent.parent / "src" / "qshield_pqc"


def test_abstract_interfaces_cannot_be_instantiated_directly() -> None:
    for cls in (
        SourceCollector,
        CryptoDetector,
        CbomEmitter,
        SarifEmitter,
        PolicyEvaluator,
        ProvenanceProvider,
        CorpusEvaluator,
    ):
        with pytest.raises(TypeError):
            cls()  # type: ignore[abstract]


def test_public_package_exports_no_private_symbols() -> None:
    assert hasattr(qshield_pqc, "__all__")
    for name in qshield_pqc.__all__:
        if name == "__version__":
            continue
        assert not name.startswith("_"), f"Private symbol exported: {name}"
        assert hasattr(qshield_pqc, name), f"Missing export: {name}"
    assert "_internal" not in qshield_pqc.__all__


def test_public_modules_do_not_import_internal_directly() -> None:
    # Only client.py acts as the facade binding public interfaces to _internal.adapters.
    strict_public = ("__init__.py", "interfaces.py", "models.py", "errors.py", "cli.py")
    for fname in strict_public:
        tree = ast.parse((SRC_PKG / fname).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                assert "_internal" not in node.module, f"{fname} leaks {node.module}"
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "_internal" not in alias.name, f"{fname} leaks {alias.name}"


def test_custom_detector_dependency_injection(tmp_path: Path) -> None:
    class CustomRuleDetector(CryptoDetector):
        @property
        def detector_id(self) -> str:
            return "custom-rule-detector"

        @property
        def detector_version(self) -> str:
            return "1.0.0"

        @property
        def supported_languages(self) -> frozenset[str]:
            return frozenset({"python"})

        def analyze(self, unit: ScanUnit) -> DetectorResult:
            return DetectorResult(
                findings=[
                    Finding(
                        rule_id="QS-PQC-040",
                        level="warning",
                        message="Custom injected detector finding",
                        environment=unit.environment,
                        locations=[FindingLocation(file=unit.rel_path, start_line=1)],
                        properties=FindingProperties(
                            fix_hint="Replace with approved parameter set.",
                            detector_version=self.detector_version,
                        ),
                    )
                ]
            )

    (tmp_path / "sample.py").write_text("x = 1\n", encoding="utf-8")
    client = QShieldClient(extra_detectors=[CustomRuleDetector()])
    report = client.scan(tmp_path, ScanOptions(emit_cbom=False, emit_sarif=False))
    assert any(f.message == "Custom injected detector finding" for f in report.findings)


def test_custom_collector_dependency_injection() -> None:
    class InMemoryCollector(SourceCollector):
        def collect(self, target: Path, **kwargs) -> CollectionResult:
            content = "from pqcrypto import ml_kem_1024\nml_kem_1024.keygen()\n"
            return CollectionResult(
                units=[
                    ScanUnit(
                        unit_id="mem-1",
                        rel_path="virtual.py",
                        language="python",
                        environment="production",
                        content_sha256="0" * 64,
                        size_bytes=len(content),
                        content=content,
                    )
                ]
            )

    client = QShieldClient(collector=InMemoryCollector())
    report = client.scan(Path("virtual"), ScanOptions(profile="cnsa2", emit_cbom=False, emit_sarif=False))
    assert report.summary.files_scanned == 1
    assert any(a.algorithm == "ML-KEM-1024" for a in report.assets)


def test_no_internal_spec_traceability_ids_in_codebase() -> None:
    pattern = re.compile(r"\b(QS-SPEC-\d+|RV-\d{2}|FR-\d{3}|NFR-\d{3}|F-Q\d{2}|ADR-\d{3})\b")
    for pyfile in SRC_PKG.rglob("*.py"):
        text = pyfile.read_text(encoding="utf-8")
        matches = pattern.findall(text)
        assert not matches, f"Spec identifier leaked in {pyfile.name}: {matches}"
