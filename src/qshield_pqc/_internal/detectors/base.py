"""Internal detector protocol and fingerprint helpers."""

from __future__ import annotations

import hashlib
from typing import Protocol

from qshield_pqc.models import DetectorResult, Finding, ScanUnit


class Detector(Protocol):
    detector_id: str
    detector_version: str
    supported_languages: frozenset[str]

    def analyze(self, unit: ScanUnit) -> DetectorResult:
        """Pure, side-effect-free analysis of one normalized ScanUnit."""
        ...


def compute_fingerprint(finding: Finding) -> str:
    loc = finding.locations[0]
    raw = f"{finding.rule_id}|{loc.file}|{loc.start_line}|{finding.properties.algorithm or ''}|{finding.properties.advisory_id or ''}|{finding.properties.reason_code or ''}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def find_nearest_annotation(unit: ScanUnit, line: int, kinds: tuple[str, ...] = ("migrate", "legacy-use")):
    """Match an inline comment or comment up to 2 lines above `line`."""
    best = None
    best_dist = 99
    for ann in unit.annotations:
        if ann.kind not in kinds:
            continue
        if 0 <= (line - ann.line) <= 2:
            dist = line - ann.line
            if dist < best_dist:
                best = ann
                best_dist = dist
    return best
