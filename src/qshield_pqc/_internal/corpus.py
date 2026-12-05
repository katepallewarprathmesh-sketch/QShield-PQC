"""Labelled corpus evaluation harness and threshold gate."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from qshield_pqc._internal.assets import corpus_manifest_path
from qshield_pqc._internal.collect.discovery import discover_units
from qshield_pqc._internal.collect.lockfiles import resolve_dependencies_and_flags
from qshield_pqc._internal.detectors.advisory_matcher import load_advisories, match_advisories
from qshield_pqc._internal.detectors.asm_branch import run_asm_branch_detector
from qshield_pqc._internal.detectors.c_ast import CAstDetector
from qshield_pqc._internal.detectors.go_ast import GoAstDetector
from qshield_pqc._internal.detectors.python_ast import PythonAstDetector
from qshield_pqc.models import BuildConfig


@dataclass
class RuleMetrics:
    rule_id: str
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    experimental: bool = False
    min_recall: float = 0.90
    max_fp_rate: float = 0.05

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return (self.tp / denom) if denom > 0 else 1.0

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return (self.tp / denom) if denom > 0 else 1.0

    @property
    def fp_rate(self) -> float:
        denom = self.fp + self.tn
        return (self.fp / denom) if denom > 0 else 0.0

    @property
    def passed(self) -> bool:
        return self.recall >= self.min_recall and self.fp_rate <= self.max_fp_rate

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "recall": round(self.recall, 4),
            "precision": round(self.precision, 4),
            "fp_rate": round(self.fp_rate, 4),
            "min_recall": self.min_recall,
            "max_fp_rate": self.max_fp_rate,
            "experimental": self.experimental,
            "passed": self.passed,
        }


@dataclass
class CorpusUnitResult:
    unit_id: str
    path: str
    target_rule: str
    vulnerable: bool
    expected_rules: list[str]
    actual_rules: list[str]
    outcome: str  # TP | FP | TN | FN
    finding_count: int


@dataclass
class CorpusEvaluation:
    manifest_path: str
    total_units: int
    vulnerable_units: int
    clean_units: int
    metrics: dict[str, RuleMetrics] = field(default_factory=dict)
    unit_results: list[CorpusUnitResult] = field(default_factory=list)
    passed: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_path": self.manifest_path,
            "total_units": self.total_units,
            "vulnerable_units": self.vulnerable_units,
            "clean_units": self.clean_units,
            "passed": self.passed,
            "metrics": {k: v.to_dict() for k, v in sorted(self.metrics.items())},
            "unit_results": [
                {
                    "id": u.unit_id,
                    "path": u.path,
                    "target_rule": u.target_rule,
                    "vulnerable": u.vulnerable,
                    "expected_rules": u.expected_rules,
                    "actual_rules": u.actual_rules,
                    "outcome": u.outcome,
                    "finding_count": u.finding_count,
                }
                for u in self.unit_results
            ],
        }


def evaluate_corpus(
    manifest_file: Path | None = None,
    *,
    min_recall_override: float | None = None,
    max_fp_override: float | None = None,
    enable_asm_check: bool = False,
    advisories_file: Path | None = None,
) -> CorpusEvaluation:
    mf = (manifest_file or corpus_manifest_path()).resolve()
    corpus_root = mf.parent
    raw = yaml.safe_load(mf.read_text(encoding="utf-8"))
    advisory_data = load_advisories(advisories_file, validate=True)

    thresholds_raw: dict[str, dict[str, Any]] = raw.get("thresholds", {}) or {}
    units_spec: list[dict[str, Any]] = raw.get("units", []) or []

    py_det = PythonAstDetector()
    go_det = GoAstDetector()
    c_det = CAstDetector()

    metrics: dict[str, RuleMetrics] = {}
    unit_results: list[CorpusUnitResult] = []
    vuln_count = 0
    clean_count = 0

    for entry in units_spec:
        uid = entry["id"]
        rel = entry["path"]
        target_rule = entry["target_rule"]
        is_vuln = bool(entry["vulnerable"])
        expected = list(entry.get("expected_rules") or [])
        if is_vuln:
            vuln_count += 1
        else:
            clean_count += 1

        if target_rule not in metrics:
            th = thresholds_raw.get(target_rule, {})
            is_exp = bool(th.get("experimental", False))
            mr = float(th.get("min_recall", 0.90))
            mfpr = float(th.get("max_fp_rate", 0.05))
            if not is_exp and min_recall_override is not None:
                mr = min_recall_override
            if not is_exp and max_fp_override is not None:
                mfpr = max_fp_override
            metrics[target_rule] = RuleMetrics(
                rule_id=target_rule,
                experimental=is_exp,
                min_recall=mr,
                max_fp_rate=mfpr,
            )

        fp = corpus_root / rel
        disc = discover_units(fp, default_env="production", auto_env=False)
        deps, bflags = resolve_dependencies_and_flags(disc.units)

        build_cfgs: list[BuildConfig] = list(disc.build_configs)
        if bmeta := entry.get("build"):
            cfg = BuildConfig(
                library=bmeta.get("library"),
                library_version=bmeta.get("library_version"),
                compiler=bmeta.get("compiler"),
                compiler_version=bmeta.get("compiler_version"),
                arch=bmeta.get("arch", "x86_64"),
                flags=list(bmeta.get("flags", [])),
                units=[u.rel_path for u in disc.units],
                source_file=rel,
            )
            build_cfgs.append(cfg)
            for u in disc.units:
                u.compiler = cfg.compiler
                u.compiler_version = cfg.compiler_version
                u.build_flags = list(cfg.flags)

        findings = []
        for u in disc.units:
            for det in (py_det, go_det, c_det):
                if u.language in det.supported_languages:
                    findings.extend(det.analyze(u).findings)
        findings.extend(match_advisories(deps, bflags, advisory_data))
        asm_f, _ = run_asm_branch_detector(
            disc.units,
            build_cfgs,
            deps,
            advisory_data,
            enable_asm_check=enable_asm_check,
        )
        findings.extend(asm_f)

        actual_rules = sorted({f.rule_id for f in findings})
        fired = target_rule in actual_rules
        exp_fire = target_rule in expected
        rm = metrics[target_rule]
        if exp_fire and fired:
            rm.tp += 1
            outcome = "TP"
        elif exp_fire and not fired:
            rm.fn += 1
            outcome = "FN"
        elif not exp_fire and fired:
            rm.fp += 1
            outcome = "FP"
        else:
            rm.tn += 1
            outcome = "TN"

        unit_results.append(
            CorpusUnitResult(
                unit_id=uid,
                path=rel,
                target_rule=target_rule,
                vulnerable=is_vuln,
                expected_rules=expected,
                actual_rules=actual_rules,
                outcome=outcome,
                finding_count=sum(1 for f in findings if f.rule_id == target_rule),
            )
        )

    all_passed = all(rm.passed for rm in metrics.values())
    return CorpusEvaluation(
        manifest_path=str(mf),
        total_units=len(units_spec),
        vulnerable_units=vuln_count,
        clean_units=clean_count,
        metrics=metrics,
        unit_results=unit_results,
        passed=all_passed,
    )
