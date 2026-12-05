"""YAML policy engine with `extends:` inheritance, schema validation, tiers, and gate decisions."""

from __future__ import annotations

import json
import re
from copy import deepcopy
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from qshield_pqc._internal.assets import policies_dir, schemas_dir
from qshield_pqc.models import Finding, PolicyConfig

SEVERITY_RANK = {"note": 1, "warning": 2, "error": 3}
_RE_POLICY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


def _deep_merge(base: dict[str, Any], child: dict[str, Any]) -> dict[str, Any]:
    out = deepcopy(base)
    for k, v in child.items():
        if k == "extends":
            out[k] = v
        elif isinstance(v, dict) and isinstance(out.get(k), dict):
            if k == "parameter_requirements":
                # Child overrides individual lists cleanly when specified
                merged_pr = deepcopy(out[k])
                merged_pr.update(v)
                out[k] = merged_pr
            else:
                out[k] = _deep_merge(out[k], v)
        else:
            out[k] = deepcopy(v)
    return out


def _validate_policy_dict(data: dict[str, Any]) -> None:
    schema_path = schemas_dir() / "policy.schema.json"
    if schema_path.is_file():
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        jsonschema.validate(instance=data, schema=schema)


def _resolve_raw(path_or_id: str | Path, seen: set[str]) -> dict[str, Any]:
    if isinstance(path_or_id, str) and _RE_POLICY_ID.fullmatch(path_or_id):
        candidate = (policies_dir() / f"{path_or_id}.yaml").resolve()
        if candidate.parent == policies_dir().resolve() and candidate.is_file():
            p = candidate
        else:
            raise FileNotFoundError(f"Unknown built-in policy profile '{path_or_id}'.")
    else:
        p = Path(path_or_id)
        if not p.is_file():
            raise FileNotFoundError(f"Policy file not found: '{path_or_id}'.")
    key = str(p.resolve())
    if key in seen:
        raise ValueError(f"Circular policy inheritance detected at {p}")
    seen.add(key)

    raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Policy file {p} must be a YAML mapping.")
    _validate_policy_dict(raw)

    parent_ref = raw.get("extends")
    if parent_ref:
        parent_raw = _resolve_raw(parent_ref, seen)
        merged = _deep_merge(parent_raw, raw)
        return merged
    return raw


def load_policy(profile_or_path: str | Path = "ir8547") -> PolicyConfig:
    """Load, validate, and resolve inheritance for a built-in or custom YAML policy."""
    raw = _resolve_raw(profile_or_path, set())
    return PolicyConfig.model_validate(raw)


def list_builtin_policies() -> list[PolicyConfig]:
    pdir = policies_dir()
    out: list[PolicyConfig] = []
    if not pdir.is_dir():
        return out
    for fp in sorted(pdir.glob("*.yaml")):
        out.append(load_policy(fp))
    return out


def apply_policy_overrides(
    findings: list[Finding],
    policy: PolicyConfig,
    *,
    tier: str = "baseline",
) -> list[Finding]:
    """Apply per-rule enabled flags and baseline/strict tier severity overrides.

    Notes:
    - QS-PQC-001 date-indexed severities (migration waivers, legacy-use, post-2030/2035
      escalations, disallowed algorithms, CNSA 2.0 mismatches) are computed by
      `evaluate_rule_001` and preserved rather than flattened by baseline=warning.
    - QS-PQC-011 remains `warning` unless `strict_experimental_rules: true` under strict.
    """
    out: list[Finding] = []
    for f in findings:
        override = policy.rules.get(f.rule_id)
        if override and not override.enabled:
            continue
        target_level = None
        if override:
            target_level = override.strict if tier == "strict" else override.baseline
        if target_level == "off":
            continue

        updated = f.model_copy(deep=True)
        if f.rule_id == "QS-PQC-001":
            # Respect active waivers/notes and escalated errors from --as-of; escalate warning under strict if policy specifies error
            if target_level == "error" and updated.level == "warning":
                updated.level = "error"
        elif f.rule_id == "QS-PQC-011":
            if tier == "strict" and policy.strict_experimental_rules:
                updated.level = "error"
            else:
                updated.level = "warning"
        elif f.rule_id == "QS-PQC-030":
            # Preserve per-advisory severity unless downgraded/off; escalate warning in strict
            if tier == "strict" and target_level == "error" and updated.level == "warning":
                updated.level = "error"
        elif target_level in ("error", "warning", "note"):
            updated.level = target_level  # type: ignore[assignment]
        out.append(updated)

    out.sort(
        key=lambda x: (
            -SEVERITY_RANK.get(x.level, 0),
            x.rule_id,
            x.locations[0].file,
            x.locations[0].start_line,
            x.fingerprint or "",
        )
    )
    return out


def evaluate_gate(
    findings: list[Finding],
    policy: PolicyConfig,
    *,
    fail_on: str = "error",
) -> tuple[bool, int, int, int]:
    """Return (gate_passed, gated_errors, gated_warnings, gated_notes)."""
    gated_envs = set(policy.gated_environments)
    gated = [f for f in findings if f.environment in gated_envs]
    errors = sum(1 for f in gated if f.level == "error")
    warnings = sum(1 for f in gated if f.level == "warning")
    notes = sum(1 for f in gated if f.level == "note")

    if fail_on == "none":
        return True, errors, warnings, notes
    threshold = SEVERITY_RANK.get(fail_on, 3)
    failed = any(SEVERITY_RANK.get(f.level, 0) >= threshold for f in gated)
    return (not failed), errors, warnings, notes
