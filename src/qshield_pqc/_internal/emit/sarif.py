"""SARIF 2.1.0 emitter and schema validator."""

from __future__ import annotations

import json
from functools import lru_cache
from typing import Any

from jsonschema.validators import validator_for

from qshield_pqc._internal.assets import TOOL_DESCRIPTION, __version__, schemas_dir
from qshield_pqc._internal.catalog import RULE_CATALOG
from qshield_pqc.models import Finding, PolicyConfig

SARIF_210_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"


def emit_sarif(
    findings: list[Finding],
    *,
    policy: PolicyConfig,
    as_of: str,
    tier: str,
) -> dict[str, Any]:
    rules = []
    for rid in sorted(RULE_CATALOG.keys()):
        meta = RULE_CATALOG[rid]
        rule_obj: dict[str, Any] = {
            "id": meta.id,
            "name": "".join(part.capitalize() for part in meta.slug.split("-")),
            "shortDescription": {"text": meta.title},
            "fullDescription": {"text": meta.description},
            "helpUri": f"{meta.help_uri}/{meta.id.lower()}",
            "defaultConfiguration": {"level": meta.strict_level if tier == "strict" else meta.default_level},
            "properties": {
                "tags": ["security", "cryptography", "post-quantum", "nist-ir-8547"]
                + ([meta.cwe] if meta.cwe else [])
                + (["experimental"] if meta.experimental else []),
                "experimental": meta.experimental,
            },
        }
        rules.append(rule_obj)

    sorted_findings = sorted(
        findings,
        key=lambda f: (
            f.rule_id,
            f.locations[0].file,
            f.locations[0].start_line,
            f.fingerprint or "",
            f.message,
        ),
    )

    results = []
    for f in sorted_findings:
        sarif_locs = []
        for loc in f.locations:
            region: dict[str, Any] = {"startLine": loc.start_line}
            if loc.end_line and loc.end_line >= loc.start_line:
                region["endLine"] = loc.end_line
            if loc.start_column:
                region["startColumn"] = loc.start_column
            if loc.end_column:
                region["endColumn"] = loc.end_column
            if loc.snippet:
                region["snippet"] = {"text": loc.snippet}
            sarif_locs.append(
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": loc.file},
                        "region": region,
                    }
                }
            )
        props = f.properties.model_dump(mode="json")
        props["environment"] = f.environment
        res_obj: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": f.level,
            "message": {"text": f.message},
            "locations": sarif_locs,
            "properties": props,
        }
        if f.fingerprint:
            res_obj["partialFingerprints"] = {"qshield/v1": f.fingerprint}
        results.append(res_obj)

    return {
        "$schema": SARIF_210_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "QShield-PQC",
                        "version": __version__,
                        "informationUri": "https://github.com/katepallewarprathmesh-sketch/QShield-PQC",
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "policy_id": policy.id,
                            "policy_version": policy.version,
                            "signing_profile": policy.signing_profile,
                            "tier": tier,
                            "as_of": as_of,
                            "scope": TOOL_DESCRIPTION,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


@lru_cache(maxsize=1)
def _load_sarif_validator():
    schema = json.loads((schemas_dir() / "sarif-2.1.0-subset.schema.json").read_text(encoding="utf-8"))
    cls = validator_for(schema)
    return cls(schema)


def validate_sarif_schema(sarif: dict[str, Any]) -> list[str]:
    validator = _load_sarif_validator()
    return [
        f"{'.'.join(str(p) for p in err.path) or '<root>'}: {err.message}"
        for err in sorted(validator.iter_errors(sarif), key=lambda e: list(e.path))
    ]
