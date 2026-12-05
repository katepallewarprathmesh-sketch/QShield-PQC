"""End-to-end CLI tests and GitHub Action contract checks."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "qshield_pqc.cli", *args],
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_cli_scan_validate_sign_verify_flow(tmp_path: Path) -> None:
    proj = tmp_path / "svc"
    proj.mkdir()
    (proj / "kem.py").write_text(
        "from typing import Protocol\n"
        "from pqcrypto import ml_kem_1024, ml_dsa_87\n"
        "class KEM(Protocol):\n"
        "    def encapsulate(self, pk: bytes): ...\n"
        "ml_kem_1024.keygen()\n"
        "ml_dsa_87.keygen()\n",
        encoding="utf-8",
    )
    cbom = tmp_path / "cbom.json"
    sarif = tmp_path / "results.sarif"
    summary = tmp_path / "summary.json"

    r_scan = _run_cli(
        "scan", str(proj),
        "--profile", "cnsa2",
        "--as-of", "2026-12-05",
        "--deterministic",
        "--cbom-out", str(cbom),
        "--sarif-out", str(sarif),
        "--json-out", str(summary),
        "--quiet",
    )
    assert r_scan.returncode == 0, r_scan.stdout + r_scan.stderr
    assert json.loads(summary.read_text(encoding="utf-8"))["summary"]["total_findings"] == 0
    assert _run_cli("validate-cbom", str(cbom)).returncode == 0

    kdir = tmp_path / "keys"
    assert _run_cli("keygen", "--out-dir", str(kdir), "--profile", "nist-baseline").returncode == 0

    env = tmp_path / "cbom.dsse.json"
    chain = tmp_path / "chain.jsonl"
    assert _run_cli(
        "sign", str(cbom),
        "--key", str(kdir / "working.priv.json"),
        "--out", str(env),
        "--chain", str(chain),
    ).returncode == 0

    r_ok = _run_cli(
        "verify", str(env),
        "--key", str(kdir / "working.pub.json"),
        "--profile", "nist-baseline",
        "--cbom", str(cbom),
        "--chain", str(chain),
        "--json",
    )
    assert r_ok.returncode == 0
    assert json.loads(r_ok.stdout)["status"] == "verified"

    r_mis = _run_cli(
        "verify", str(env),
        "--key", str(kdir / "working.pub.json"),
        "--profile", "cnsa2",
        "--json",
    )
    assert r_mis.returncode == 2
    assert json.loads(r_mis.stdout)["status"] == "profile-mismatch"


def test_cli_gate_failure_and_bad_date(tmp_path: Path) -> None:
    (tmp_path / "weak.py").write_text(
        "import hashlib\nhashlib.sha1(b'x').digest()\n",
        encoding="utf-8",
    )
    assert _run_cli("scan", str(tmp_path), "--quiet").returncode == 1
    assert _run_cli("scan", str(tmp_path), "--as-of", "bad-date").returncode == 3


def test_cli_metadata_commands_and_action_yaml() -> None:
    r_rules = _run_cli("rules", "--json")
    assert r_rules.returncode == 0 and len(json.loads(r_rules.stdout)) == 8
    r_pols = _run_cli("policies", "--json")
    assert r_pols.returncode == 0 and len(json.loads(r_pols.stdout)) == 3
    assert _run_cli("version").returncode == 0

    action = yaml.safe_load((REPO_ROOT / "action" / "action.yml").read_text(encoding="utf-8"))
    assert action["runs"]["using"] == "composite"
    assert {"cbom-path", "sarif-path", "finding-count", "error-count", "gate-status"} <= set(
        action["outputs"]
    )
