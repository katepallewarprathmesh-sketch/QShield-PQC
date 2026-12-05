"""Black-box public API tests exercising QShieldClient scanning and policy evaluation."""

from __future__ import annotations

import subprocess
from datetime import date
from pathlib import Path

import pytest

from qshield_pqc import ConfigurationError, QShieldClient, ScanOptions, SizeBudgets


def test_list_rules_and_policies() -> None:
    client = QShieldClient()
    rules = client.list_rules()
    assert len(rules) == 8
    assert {r.id for r in rules} == {
        "QS-PQC-001",
        "QS-PQC-010",
        "QS-PQC-011",
        "QS-PQC-020",
        "QS-PQC-030",
        "QS-PQC-040",
        "QS-PQC-050",
        "QS-PQC-060",
    }
    policies = client.list_policies()
    assert {p.id for p in policies} == {"ir8547", "eo14412-hva", "cnsa2"}


def test_clean_cnsa2_project_passes(tmp_path: Path) -> None:
    (tmp_path / "provider.py").write_text(
        "from typing import Protocol\n"
        "from pqcrypto import ml_kem_1024, ml_dsa_87\n"
        "class KEMProvider(Protocol):\n"
        "    def encapsulate(self, pk: bytes): ...\n"
        "def init_keys():\n"
        "    return ml_kem_1024.keygen(), ml_dsa_87.keygen()\n",
        encoding="utf-8",
    )
    (tmp_path / "CMakeLists.txt").write_text("find_package(liboqs 0.16.0 REQUIRED)\n", encoding="utf-8")

    report = QShieldClient().scan(
        tmp_path,
        ScanOptions(profile="cnsa2", as_of=date(2032, 1, 1), deterministic=True),
    )
    assert report.summary.gate_passed is True
    assert report.summary.total_findings == 0


def test_as_of_timeline_transitions_rsa_warning_to_error(tmp_path: Path) -> None:
    (tmp_path / "svc.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "from pqcrypto import ml_dsa_65\n"
        "rsa.generate_private_key(65537, 2048)\n"
        "ml_dsa_65.keygen()\n",
        encoding="utf-8",
    )
    client = QShieldClient()

    r2026 = client.scan(tmp_path, ScanOptions(profile="ir8547", as_of=date(2026, 12, 5)))
    f2026 = next(f for f in r2026.findings if f.rule_id == "QS-PQC-001")
    assert f2026.level == "warning"
    assert f2026.properties.ir8547_mapping == "deprecated-after-2030"
    assert r2026.summary.gate_passed is True

    r2031 = client.scan(tmp_path, ScanOptions(profile="ir8547", as_of=date(2031, 1, 1)))
    f2031 = next(f for f in r2031.findings if f.rule_id == "QS-PQC-001")
    assert f2031.level == "error"
    assert r2031.summary.gate_passed is False

    r2036 = client.scan(tmp_path, ScanOptions(profile="ir8547", as_of=date(2036, 1, 1)))
    f2036 = next(f for f in r2036.findings if f.rule_id == "QS-PQC-001")
    assert f2036.properties.ir8547_mapping == "disallowed-after-2035"


def test_eo14412_hva_staggered_deadlines(tmp_path: Path) -> None:
    (tmp_path / "fed.py").write_text(
        "import ssl\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\n"
        "from pqcrypto import ml_dsa_65\n"
        "v = ssl.TLSVersion.TLSv1_2\n"
        "X25519PrivateKey.generate()\n"
        "rsa.generate_private_key(65537, 3072)\n"
        "ml_dsa_65.keygen()\n",
        encoding="utf-8",
    )
    client = QShieldClient()
    r1 = client.scan(tmp_path, ScanOptions(profile="eo14412-hva", as_of=date(2030, 1, 3)))
    lvls1 = {f.properties.algorithm: f.level for f in r1.findings if f.rule_id == "QS-PQC-001"}
    assert lvls1["TLSv1.2"] == "error"
    assert lvls1["X25519"] == "warning"
    assert lvls1["RSA-3072"] == "warning"

    r2 = client.scan(tmp_path, ScanOptions(profile="eo14412-hva", as_of=date(2031, 6, 1)))
    lvls2 = {f.properties.algorithm: f.level for f in r2.findings if f.rule_id == "QS-PQC-001"}
    assert lvls2["X25519"] == "error"
    assert lvls2["RSA-3072"] == "warning"

    r3 = client.scan(tmp_path, ScanOptions(profile="eo14412-hva", as_of=date(2032, 1, 1)))
    lvls3 = {f.properties.algorithm: f.level for f in r3.findings if f.rule_id == "QS-PQC-001"}
    assert lvls3["RSA-3072"] == "error"


def test_cnsa2_parameter_and_stateful_signature_rules(tmp_path: Path) -> None:
    (tmp_path / "svc.py").write_text(
        "from pqcrypto import ml_kem_768, ml_dsa_44\n"
        "ml_kem_768.keygen()\n"
        "ml_dsa_44.keygen()\n"
        "BAD_1 = 'HSS'\n"
        "BAD_2 = 'XMSSMT'\n"
        "GOOD = 'LMS'\n",
        encoding="utf-8",
    )
    rep = QShieldClient().scan(tmp_path, ScanOptions(profile="cnsa2", as_of=date(2026, 12, 5)))
    by_alg = {f.properties.algorithm: f for f in rep.findings if f.rule_id == "QS-PQC-001"}
    assert by_alg["ML-KEM-768"].level == "error"
    assert by_alg["ML-DSA-44"].level == "error"
    assert by_alg["HSS"].level == "error"
    assert by_alg["XMSSMT"].level == "error"
    assert "LMS" not in by_alg


def test_kyberslash_and_barrett_constant_distinction(tmp_path: Path) -> None:
    (tmp_path / "vuln.c").write_text(
        "#include <stdint.h>\n#define KYBER_Q 3329\n"
        "uint16_t poly_tomsg_div(uint16_t u) { return ((u << 1) + KYBER_Q/2) / KYBER_Q; }\n",
        encoding="utf-8",
    )
    (tmp_path / "clean.c").write_text(
        "#include <stdint.h>\n#define KYBER_Q 3329\n"
        "int16_t barrett_reduce(int16_t a) {\n"
        "  const int16_t v = ((1 << 26) + KYBER_Q / 2) / KYBER_Q;\n"
        "  int16_t t = ((int32_t)v * a + (1 << 25)) >> 26;\n"
        "  return a - t * KYBER_Q;\n"
        "}\n",
        encoding="utf-8",
    )
    rep = QShieldClient().scan(tmp_path, ScanOptions(tier="strict", as_of=date(2026, 12, 5)))
    r10 = [f for f in rep.findings if f.rule_id == "QS-PQC-010"]
    assert len(r10) == 1
    assert r10[0].locations[0].file == "vuln.c"
    assert r10[0].level == "error"


def test_hybrid_combiner_safe_vs_xor(tmp_path: Path) -> None:
    (tmp_path / "safe.py").write_text(
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\n"
        "from cryptography.hazmat.primitives.kdf.hkdf import HKDF\n"
        "from pqcrypto import ml_kem_768\n"
        "def ok(peer_x, peer_pq):\n"
        "    ss_cl = X25519PrivateKey.generate().exchange(peer_x)\n"
        "    ct, ss_pq = ml_kem_768.encrypt(peer_pq)\n"
        "    return ct, HKDF(hashes.SHA256(), 32, None, b'ctx').derive(ss_cl + ss_pq)\n",
        encoding="utf-8",
    )
    (tmp_path / "broken.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey\n"
        "from pqcrypto import ml_kem_768\n"
        "def bad(peer_x, peer_pq):\n"
        "    ss_cl = X25519PrivateKey.generate().exchange(peer_x)\n"
        "    ct, ss_pq = ml_kem_768.encrypt(peer_pq)\n"
        "    return ct, bytes(a ^ b for a, b in zip(ss_cl, ss_pq))\n",
        encoding="utf-8",
    )
    rep = QShieldClient().scan(tmp_path, ScanOptions(as_of=date(2026, 12, 5)))
    r20 = [f for f in rep.findings if f.rule_id == "QS-PQC-020"]
    assert len(r20) == 1 and r20[0].locations[0].file == "broken.py"


def test_per_advisory_liboqs_version_matching(tmp_path: Path) -> None:
    client = QShieldClient()
    for ver, expect_any in [("0.9.0", True), ("0.10.0", True), ("0.10.1", True), ("0.16.0", False)]:
        d = tmp_path / f"v_{ver}"
        d.mkdir()
        (d / "CMakeLists.txt").write_text(f"find_package(liboqs {ver} REQUIRED)\n", encoding="utf-8")
        rep = client.scan(d, ScanOptions(as_of=date(2026, 12, 5), emit_cbom=False, emit_sarif=False))
        r30 = [f for f in rep.findings if f.rule_id == "QS-PQC-030"]
        assert bool(r30) is expect_any, ver


def test_opt_in_asm_branch_detection(tmp_path: Path) -> None:
    (tmp_path / "poly_frommsg.c").write_text(
        "#include <stdint.h>\n"
        "extern void side_effect(int v);\n"
        "typedef struct { int16_t coeffs[256]; } poly;\n"
        "void poly_frommsg(poly *r, const uint8_t msg[32]) {\n"
        "  for (int i = 0; i < 32; i++) {\n"
        "    for (int j = 0; j < 8; j++) {\n"
        "      if ((msg[i] >> j) & 1) { r->coeffs[8*i+j] = 1665; side_effect(1); }\n"
        "      else { r->coeffs[8*i+j] = 0; }\n"
        "    }\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    rep = QShieldClient().scan(
        tmp_path,
        ScanOptions(enable_asm_check=True, emit_cbom=False, emit_sarif=False),
    )
    r11 = [f for f in rep.findings if f.rule_id == "QS-PQC-011"]
    assert len(r11) == 1
    assert r11[0].properties.experimental is True


def test_migration_annotation_budget_and_test_env_isolation(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "app" / "mig.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "from pqcrypto import ml_dsa_65\n"
        "ml_dsa_65.keygen()\n"
        "# qshield:migrate target=ML-DSA-65 due=2029-06-30 ticket=SEC-42\n"
        "rsa.generate_private_key(65537, 2048)\n",
        encoding="utf-8",
    )
    (tmp_path / "tests" / "test_key.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "rsa.generate_private_key(65537, 2048)\n",
        encoding="utf-8",
    )
    client = QShieldClient()
    before = client.scan(tmp_path, ScanOptions(as_of=date(2028, 1, 1)))
    assert before.summary.gate_passed is True
    assert any(f.environment == "test" for f in before.findings)

    after = client.scan(
        tmp_path,
        ScanOptions(as_of=date(2029, 7, 1), budgets=SizeBudgets(max_sig_bytes=2500)),
    )
    assert after.summary.gate_passed is False
    assert any(f.properties.reason_code == "migration-deadline-expired" for f in after.findings)
    assert any(f.rule_id == "QS-PQC-040" for f in after.findings)


def test_crash_isolation_and_git_diff_and_custom_policy(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=tmp_path, check=True)
    (tmp_path / "old.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=tmp_path, check=True)

    (tmp_path / "broken.py").write_text("def bad(:\n", encoding="utf-8")
    (tmp_path / "new.go").write_text(
        'package main\nimport "crypto/rsa"\nfunc f(){ _ = rsa.GenerateKey }\n',
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "change"], cwd=tmp_path, check=True)

    pol = tmp_path / "custom.yaml"
    pol.write_text(
        'schema_version: "1.0"\nid: corp\nname: Corp\nversion: "1.0.0"\n'
        "extends: ir8547\nsigning_profile: nist-baseline\nrequire_pqc_in_prod: false\n",
        encoding="utf-8",
    )
    rep = QShieldClient().scan(
        tmp_path,
        ScanOptions(policy_path=pol, diff_base="HEAD~1", emit_cbom=False, emit_sarif=False),
    )
    assert rep.summary.profile == "corp"
    assert rep.summary.files_scanned == 2
    assert any("syntax error" in d.message.lower() for d in rep.diagnostics)


def test_unknown_profile_raises_configuration_error(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        QShieldClient().scan(tmp_path, ScanOptions(profile="nonexistent"))
