"""QS-PQC-030: Per-advisory PQC library matcher & OQS prototyping flag detector."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import yaml
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

from qshield_pqc._internal.assets import DETECTOR_VERSION, advisories_path, schemas_dir
from qshield_pqc._internal.detectors.base import compute_fingerprint
from qshield_pqc.models import (
    BuildFlagOccurrence,
    DependencyPackage,
    Finding,
    FindingLocation,
    FindingProperties,
)


def load_advisories(path: Path | None = None, *, validate: bool = True) -> dict[str, Any]:
    target = path or advisories_path()
    data = yaml.safe_load(target.read_text(encoding="utf-8"))
    if validate:
        schema_file = schemas_dir() / "advisories.schema.json"
        if schema_file.is_file():
            schema = json.loads(schema_file.read_text(encoding="utf-8"))
            jsonschema.validate(instance=data, schema=schema)
    return data


def _version_matches(version_str: str, spec_str: str) -> bool:
    try:
        v = Version(version_str.lstrip("vV"))
        spec = SpecifierSet(spec_str)
        return v in spec
    except (InvalidVersion, ValueError):
        return False


def match_advisories(
    dependencies: list[DependencyPackage],
    build_flags: list[BuildFlagOccurrence],
    advisory_data: dict[str, Any],
) -> list[Finding]:
    """Produce QS-PQC-030 findings for vulnerable library versions & OQS prototyping flags."""
    findings: list[Finding] = []
    advisories = advisory_data.get("advisories", []) or []
    proto_flags = advisory_data.get("prototyping_flags", []) or []

    for dep in dependencies:
        if not dep.version:
            continue
        dep_names = {dep.canonical_name.lower(), dep.name.lower()}
        for adv in advisories:
            adv_eco = adv.get("ecosystem", "").lower()
            if adv_eco and dep.ecosystem != adv_eco:
                continue
            pkg_names = {adv["library"].lower()} | {p.lower() for p in (adv.get("package_names") or [])}
            if not (dep_names & pkg_names):
                continue
            if not _version_matches(dep.version, adv["affected_range"]):
                continue
            aliases = "/".join(adv.get("aliases") or [])
            alias_str = f" ({aliases})" if aliases else ""
            fixed = adv.get("fixed_version")
            fixed_str = f"; fixed in {fixed}" if fixed else "; no fixed upstream version"
            f = Finding(
                rule_id="QS-PQC-030",
                level=adv["severity"],
                message=(
                    f"{dep.name} {dep.version} matches {adv['id']}{alias_str}: "
                    f"{adv['title']} (affected {adv['affected_range']}{fixed_str})."
                ),
                environment=dep.environment,
                locations=[
                    FindingLocation(
                        file=dep.file,
                        start_line=dep.line,
                        snippet=f"{dep.name} {dep.version_spec or dep.version}",
                    )
                ],
                properties=FindingProperties(
                    cwe=adv.get("cwe", "CWE-937"),
                    exploitability=adv.get("exploitability", "high"),
                    fix_hint=adv["fix_hint"],
                    confidence="high",
                    detector_version=DETECTOR_VERSION,
                    advisory_id=adv["id"],
                    algorithm=dep.canonical_name,
                    reason_code="vulnerable-library-version",
                    source_url=adv["source_url"],
                ),
            )
            f.fingerprint = compute_fingerprint(f)
            findings.append(f)

    # Check OQS prototyping / non-production build flags
    flag_index = {pf["flag"].upper(): pf for pf in proto_flags}
    for occ in build_flags:
        if occ.environment == "test":
            continue
        rule = flag_index.get(occ.flag.upper())
        if not rule:
            continue
        if occ.value.upper() == rule["bad_value"].upper():
            f = Finding(
                rule_id="QS-PQC-030",
                level=rule["severity"],
                message=f"Unsafe OQS build flag {occ.flag}={occ.value} ({rule['id']}): {rule['title']}.",
                environment=occ.environment,
                locations=[FindingLocation(file=occ.file, start_line=occ.line, snippet=occ.raw[:180])],
                properties=FindingProperties(
                    cwe=rule.get("cwe", "CWE-937"),
                    exploitability="medium",
                    fix_hint=rule["fix_hint"],
                    confidence="high",
                    detector_version=DETECTOR_VERSION,
                    advisory_id=rule["id"],
                    reason_code="unsafe-build-flag",
                    source_url=rule["source_url"],
                ),
            )
            f.fingerprint = compute_fingerprint(f)
            findings.append(f)

    return findings
