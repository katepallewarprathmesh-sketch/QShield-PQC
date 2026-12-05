"""Security hardening tests verifying input validation and boundary isolation."""

from __future__ import annotations

import os
import re
from datetime import date
from pathlib import Path

import pytest
import yaml

from qshield_pqc import ConfigurationError, QShieldClient, ScanOptions

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_symlink_escaping_target_directory_is_skipped(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    secret_file = outside / "leak.py"
    secret_file.write_text("import hashlib\nhashlib.sha1(b'x').digest()\n", encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "clean.py").write_text("x = 1\n", encoding="utf-8")
    os.symlink(secret_file, repo / "escaped.py")

    report = QShieldClient().scan(repo, ScanOptions(emit_cbom=False, emit_sarif=False))
    assert report.summary.files_scanned == 1
    assert report.summary.files_skipped == 1
    assert not any(f.locations[0].file == "escaped.py" for f in report.findings)


def test_git_diff_option_injection_rejected(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    client = QShieldClient()
    for bad_ref in ("--output=/tmp/pwn", "-n", "main;id", "main$(whoami)", "../HEAD"):
        with pytest.raises(ConfigurationError):
            client.scan(tmp_path, ScanOptions(diff_base=bad_ref, emit_cbom=False, emit_sarif=False))


def test_profile_path_traversal_rejected(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    evil = tmp_path / "evil.yaml"
    evil.write_text("id: evil\n", encoding="utf-8")
    client = QShieldClient()
    for bad_profile in ("../../etc/passwd", str(evil), "../ir8547", "ir8547.yaml"):
        with pytest.raises(ConfigurationError):
            client.scan(tmp_path, ScanOptions(profile=bad_profile, emit_cbom=False, emit_sarif=False))


def test_string_literal_cannot_spoof_compliance_waiver(tmp_path: Path) -> None:
    (tmp_path / "spoof.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "from pqcrypto import ml_dsa_65\n"
        "ml_dsa_65.keygen()\n"
        'banner = "qshield:legacy-use reason=bypass ticket=FAKE-1"\n'
        "rsa.generate_private_key(65537, 2048)\n",
        encoding="utf-8",
    )
    report = QShieldClient().scan(
        tmp_path,
        ScanOptions(profile="ir8547", as_of=date(2031, 1, 1), emit_cbom=False, emit_sarif=False),
    )
    rsa_finding = next(
        f for f in report.findings if f.rule_id == "QS-PQC-001" and f.properties.algorithm == "RSA-2048"
    )
    assert rsa_finding.level == "error"
    assert report.summary.gate_passed is False


def test_github_action_has_no_inline_expression_injection_in_run_steps() -> None:
    action = yaml.safe_load((REPO_ROOT / "action" / "action.yml").read_text(encoding="utf-8"))
    for step in action["runs"]["steps"]:
        run_block = step.get("run", "")
        assert not re.search(r"\$\{\{\s*inputs\.", run_block), (
            f"Direct input interpolation in shell run step: {step.get('name')}"
        )
        assert not re.search(r"\$\{\{\s*github\.action_path", run_block), (
            f"Direct action_path interpolation in shell run step: {step.get('name')}"
        )
