"""C/C++ tree-sitter cryptographic extractor, QS-PQC-010 (KyberSlash1/2), and QS-PQC-020."""

from __future__ import annotations

import re

import tree_sitter_c
from tree_sitter import Language, Node, Parser

from qshield_pqc._internal.assets import DETECTOR_VERSION
from qshield_pqc._internal.catalog import lookup_algorithm
from qshield_pqc._internal.detectors.base import compute_fingerprint, find_nearest_annotation
from qshield_pqc.models import (
    CryptoAsset,
    DetectorResult,
    Diagnostic,
    Finding,
    FindingLocation,
    FindingProperties,
    ScanUnit,
)

_C_LANG = Language(tree_sitter_c.language())

_KNOWN_Q_MACROS = frozenset({"KYBER_Q", "MLKEM_Q", "MLK_Q", "PQCLEAN_Q"})
_HIGH_CONF_KYBERSLASH_FN = re.compile(
    r"(poly_tomsg|poly_compress|polyvec_compress|indcpa_dec|indcpa_enc|kem_dec|mlkem.*compress|mlkem.*tomsg|kyber.*compress|kyber.*tomsg)",
    re.IGNORECASE,
)
_RE_DEFINE_INT = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+\(?\s*([0-9]+|0x[0-9a-fA-F]+)\s*[uUlL]*\s*\)?\b")

_C_ALG_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"\bOQS_KEM_alg_ml_kem_512\b|\bPQCLEAN_MLKEM512_"), "ML-KEM-512", "liboqs"),
    (re.compile(r"\bOQS_KEM_alg_ml_kem_768\b|\bPQCLEAN_MLKEM768_"), "ML-KEM-768", "liboqs"),
    (re.compile(r"\bOQS_KEM_alg_ml_kem_1024\b|\bPQCLEAN_MLKEM1024_"), "ML-KEM-1024", "liboqs"),
    (re.compile(r"\bOQS_KEM_alg_kyber_512\b|\bPQCLEAN_KYBER512_"), "Kyber-512", "liboqs"),
    (re.compile(r"\bOQS_KEM_alg_kyber_768\b|\bPQCLEAN_KYBER768_"), "Kyber-768", "liboqs"),
    (re.compile(r"\bOQS_KEM_alg_kyber_1024\b|\bPQCLEAN_KYBER1024_"), "Kyber-1024", "liboqs"),
    (re.compile(r"\bOQS_SIG_alg_ml_dsa_44\b|\bPQCLEAN_MLDSA44_"), "ML-DSA-44", "liboqs"),
    (re.compile(r"\bOQS_SIG_alg_ml_dsa_65\b|\bPQCLEAN_MLDSA65_"), "ML-DSA-65", "liboqs"),
    (re.compile(r"\bOQS_SIG_alg_ml_dsa_87\b|\bPQCLEAN_MLDSA87_"), "ML-DSA-87", "liboqs"),
    (re.compile(r"\bOQS_SIG_alg_dilithium_2\b|\bPQCLEAN_DILITHIUM2_"), "Dilithium2", "liboqs"),
    (re.compile(r"\bOQS_SIG_alg_dilithium_3\b|\bPQCLEAN_DILITHIUM3_"), "Dilithium3", "liboqs"),
    (re.compile(r"\bOQS_SIG_alg_dilithium_5\b|\bPQCLEAN_DILITHIUM5_"), "Dilithium5", "liboqs"),
    (re.compile(r"\bOQS_SIG_alg_falcon_512\b|\bPQCLEAN_FALCON512_"), "Falcon-512", "liboqs"),
    (re.compile(r"\bOQS_SIG_alg_falcon_1024\b|\bPQCLEAN_FALCON1024_"), "Falcon-1024", "liboqs"),
    (re.compile(r"\bOQS_KEM_alg_hqc_128\b"), "HQC-128", "liboqs"),
    (re.compile(r"\bOQS_KEM_alg_hqc_192\b"), "HQC-192", "liboqs"),
    (re.compile(r"\bOQS_KEM_alg_hqc_256\b"), "HQC-256", "liboqs"),
    (re.compile(r"\bEVP_PKEY_RSA\b|\bRSA_generate_key(?:_ex)?\b"), "RSA-2048", "openssl"),
    (re.compile(r"\bEVP_PKEY_EC\b|\bECDSA_sign\b"), "ECDSA-P256", "openssl"),
    (re.compile(r"\bEVP_PKEY_ED25519\b"), "Ed25519", "openssl"),
    (re.compile(r"\bEVP_PKEY_X25519\b"), "X25519", "openssl"),
    (re.compile(r"\bEVP_PKEY_DH\b|\bDH_generate_key\b"), "DH", "openssl"),
    (re.compile(r"\bEVP_md5\b|\bMD5_Init\b"), "MD5", "openssl"),
    (re.compile(r"\bEVP_sha1\b|\bSHA1_Init\b"), "SHA-1", "openssl"),
    (re.compile(r"\bhss_generate_working_key\b|\bhss_validate_signature\b"), "HSS", "hash-sigs"),
    (re.compile(r"\bxmssmt_sign\b|\bxmssmt_core_sign\b"), "XMSSMT", "xmss-reference"),
    (re.compile(r"\blms_sign\b|\blms_verify\b"), "LMS", "hash-sigs"),
    (re.compile(r"\bxmss_sign\b|\bxmss_verify\b"), "XMSS", "xmss-reference"),
]


def _text(node: Node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _walk(node: Node):
    yield node
    for child in node.children:
        yield from _walk(child)


def _snippet(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()[:180]
    return ""


def _unwrap_parens_and_casts(node: Node) -> Node:
    cur = node
    while cur.type in ("parenthesized_expression", "cast_expression"):
        if cur.type == "cast_expression":
            val = cur.child_by_field_name("value")
            if val is None:
                break
            cur = val
        else:
            inner = [c for c in cur.children if c.type not in ("(", ")")]
            if len(inner) != 1:
                break
            cur = inner[0]
    return cur


def _extract_const_macros(content: str) -> dict[str, int]:
    macros: dict[str, int] = {
        "KYBER_Q": 3329,
        "MLKEM_Q": 3329,
        "MLK_Q": 3329,
        "KYBER_N": 256,
        "MLKEM_N": 256,
    }
    for line in content.splitlines():
        if m := _RE_DEFINE_INT.match(line):
            name, raw_val = m.group(1), m.group(2)
            try:
                macros[name] = int(raw_val, 0)
            except ValueError:
                continue
    return macros


def _is_rhs_kyber_q(node: Node, src: bytes, const_macros: dict[str, int]) -> tuple[bool, str]:
    inner = _unwrap_parens_and_casts(node)
    txt = _text(inner, src).strip()
    if inner.type == "number_literal":
        cleaned = re.sub(r"[uUlL]+$", "", txt)
        try:
            if int(cleaned, 0) == 3329:
                return True, txt
        except ValueError:
            return False, txt
    if inner.type == "identifier":
        if txt in _KNOWN_Q_MACROS or const_macros.get(txt) == 3329:
            return True, txt
    return False, txt


def _is_compile_time_constant_expr(node: Node, src: bytes, const_macros: dict[str, int]) -> bool:
    """Return True if EVERY leaf identifier in `node` is a known integer macro / literal / sizeof."""
    for sub in _walk(node):
        if sub.type == "sizeof_expression":
            return True
        if sub.type in ("subscript_expression", "field_expression", "call_expression", "pointer_expression"):
            return False
        if sub.type == "identifier":
            ident = _text(sub, src).strip()
            if ident not in const_macros:
                return False
    return True


def _func_name(fn_node: Node, src: bytes) -> str:
    decl = fn_node.child_by_field_name("declarator")
    if decl is None:
        return "<anonymous>"
    for sub in _walk(decl):
        if sub.type == "function_declarator":
            inner = sub.child_by_field_name("declarator")
            if inner is not None:
                return _text(inner, src).strip().lstrip("*")
    return _text(decl, src).split("(")[0].strip().lstrip("*")


def _analyze_c_hybrid(fn_node: Node, fn_name: str, src: bytes, unit: ScanUnit, lines: list[str]) -> tuple[list[Finding], bool]:
    txt = _node_text = _text(fn_node, src)
    has_pq = bool(re.search(r"\bOQS_KEM_(?:encaps|decaps)\b|\bPQCLEAN_(?:MLKEM|KYBER)\w+_(?:enc|dec)\b", txt))
    has_cl = bool(re.search(r"\bEVP_PKEY_derive\b|\bECDH_compute_key\b|\bss_ecdh\b|\bss_x25519\b|\bss_cl\b", txt))
    if not (has_pq and has_cl):
        return [], False

    line_no = fn_node.start_point[0] + 1
    has_kdf = bool(re.search(r"\bEVP_KDF_derive\b|\bHKDF\b|\bEVP_PKEY_HKDF\b|\bSHA3_256\b|\bEVP_sha3_256\b|\bKMAC\b", txt))
    has_xor = bool(re.search(r"ss_\w+\s*\[[^\]]+\]\s*\^\s*ss_\w+|out\w*\s*\[[^\]]+\]\s*=\s*\w+\s*\^\s*\w+", txt))
    has_trunc = bool(re.search(r"memcpy\s*\([^,]+,\s*ss_(?:pq|ecdh|cl|x25519)\s*,\s*(?:[1-9]|1[0-9]|2[0-4])\s*\)", txt))

    findings: list[Finding] = []
    if has_trunc:
        f = Finding(
            rule_id="QS-PQC-020",
            level="error",
            message=f"Hybrid KEM combiner in C function '{fn_name}' copies fewer than 32 bytes of a shared secret (truncation).",
            environment=unit.environment,
            locations=[FindingLocation(file=unit.rel_path, start_line=line_no, function=fn_name, snippet=_snippet(lines, line_no))],
            properties=FindingProperties(
                cwe="CWE-326",
                exploitability="high",
                fix_hint="Copy the complete shared secrets into the KDF input buffer and derive keys via EVP_KDF HKDF.",
                confidence="high",
                detector_version=DETECTOR_VERSION,
                reason_code="truncated-secret",
                algorithm="X25519MLKEM768",
            ),
        )
        f.fingerprint = compute_fingerprint(f)
        findings.append(f)

    if has_xor and not has_kdf:
        f = Finding(
            rule_id="QS-PQC-020",
            level="error",
            message=f"Hybrid KEM combiner in C function '{fn_name}' XORs shared secrets without an approved KDF.",
            environment=unit.environment,
            locations=[FindingLocation(file=unit.rel_path, start_line=line_no, function=fn_name, snippet=_snippet(lines, line_no))],
            properties=FindingProperties(
                cwe="CWE-326",
                exploitability="high",
                fix_hint="Concatenate both complete shared secrets and feed into OpenSSL EVP_KDF (HKDF) or SP 800-108.",
                confidence="high",
                detector_version=DETECTOR_VERSION,
                reason_code="xor-or-add",
                algorithm="X25519MLKEM768",
            ),
        )
        f.fingerprint = compute_fingerprint(f)
        findings.append(f)
    elif not has_kdf and not findings:
        f = Finding(
            rule_id="QS-PQC-020",
            level="error",
            message=f"Hybrid KEM function '{fn_name}' does not feed both shared secrets into an approved KDF.",
            environment=unit.environment,
            locations=[FindingLocation(file=unit.rel_path, start_line=line_no, function=fn_name, snippet=_snippet(lines, line_no))],
            properties=FindingProperties(
                cwe="CWE-326",
                exploitability="high",
                fix_hint="Use EVP_KDF (HKDF / KMAC) or X-Wing SHA3-256 over both complete shared secrets.",
                confidence="medium",
                detector_version=DETECTOR_VERSION,
                reason_code="missing-kdf",
                algorithm="X25519MLKEM768",
            ),
        )
        f.fingerprint = compute_fingerprint(f)
        findings.append(f)

    return findings, (len(findings) == 0 and has_kdf)


class CAstDetector:
    detector_id = "qshield-c-treesitter"
    detector_version = DETECTOR_VERSION
    supported_languages = frozenset({"c", "cpp"})

    def __init__(self) -> None:
        self._parser = Parser(_C_LANG)

    def analyze(self, unit: ScanUnit) -> DetectorResult:
        res = DetectorResult()
        if unit.language not in ("c", "cpp"):
            return res

        src = unit.content.encode("utf-8", errors="replace")
        tree = self._parser.parse(src)
        if tree.root_node.has_error:
            res.diagnostics.append(
                Diagnostic(level="warning", file=unit.rel_path, message="C tree-sitter reported syntax error; partial AST analyzed.")
            )
        lines = unit.content.splitlines()
        const_macros = _extract_const_macros(unit.content)

        for ann in unit.annotations:
            if ann.kind == "agility-provider":
                res.agility_abstractions.append(f"{unit.rel_path}:{ann.interface}")

        # Walk structs for vtable agility abstraction
        for node in _walk(tree.root_node):
            if node.type == "struct_specifier":
                st = _text(node, src)
                if "(*encaps" in st and "(*decaps" in st:
                    res.agility_abstractions.append(f"{unit.rel_path}:kem-vtable")

        # Strip comments when matching algorithm symbols so docs don't trigger false assets
        code_nodes_seen_lines: set[tuple[str, int]] = set()
        for node in _walk(tree.root_node):
            if node.type in ("identifier", "string_literal"):
                nt = _text(node, src)
                ln = node.start_point[0] + 1
                for pat, alg, lib in _C_ALG_PATTERNS:
                    if pat.search(nt):
                        key = (alg, ln)
                        if key not in code_nodes_seen_lines:
                            code_nodes_seen_lines.add(key)
                            spec = lookup_algorithm(alg)
                            res.assets.append(
                                CryptoAsset(
                                    algorithm=spec.name,
                                    family=spec.family,
                                    primitive=spec.primitive,
                                    file=unit.rel_path,
                                    line=ln,
                                    environment=unit.environment,
                                    library=lib,
                                    crypto_functions=list(spec.default_functions),
                                    curve=spec.curve,
                                    parameter_set=spec.parameter_set,
                                    annotation=find_nearest_annotation(unit, ln),
                                    snippet=_snippet(lines, ln),
                                )
                            )

        # Function-level checks: QS-PQC-010 (KyberSlash1/2) & QS-PQC-020 (hybrid combiner)
        for node in _walk(tree.root_node):
            if node.type != "function_definition":
                continue
            fn_name = _func_name(node, src)
            body = node.child_by_field_name("body")
            if body is None:
                continue

            # Local const int q = 3329; aliases inside the function
            local_macros = dict(const_macros)
            for sub in _walk(body):
                if sub.type == "init_declarator":
                    decl = sub.child_by_field_name("declarator")
                    val = sub.child_by_field_name("value")
                    if decl and val and val.type == "number_literal":
                        cleaned = re.sub(r"[uUlL]+$", "", _text(val, src).strip())
                        try:
                            if int(cleaned, 0) == 3329:
                                local_macros[_text(decl, src).strip()] = 3329
                        except ValueError:
                            pass

            # QS-PQC-010: binary_expression `/` or `%`, and assignment_expression `/=` or `%=`
            for sub in _walk(body):
                op_txt = None
                lhs = None
                rhs = None
                if sub.type == "binary_expression":
                    op_node = sub.child_by_field_name("operator")
                    op_txt = _text(op_node, src).strip() if op_node else ""
                    if op_txt in ("/", "%"):
                        lhs = sub.child_by_field_name("left")
                        rhs = sub.child_by_field_name("right")
                elif sub.type == "assignment_expression":
                    op_node = sub.child_by_field_name("operator")
                    op_txt = _text(op_node, src).strip() if op_node else ""
                    if op_txt in ("/=", "%="):
                        lhs = sub.child_by_field_name("left")
                        rhs = sub.child_by_field_name("right")

                if lhs is None or rhs is None or op_txt is None:
                    continue

                rhs_is_q, rhs_tok = _is_rhs_kyber_q(rhs, src, local_macros)
                if not rhs_is_q:
                    continue

                # Skip pure compile-time constant divisions like Barrett's ((1 << 26) + KYBER_Q / 2) / KYBER_Q
                if _is_compile_time_constant_expr(lhs, src, local_macros):
                    continue

                line_no = sub.start_point[0] + 1
                is_high = bool(_HIGH_CONF_KYBERSLASH_FN.search(fn_name))
                variant = "KyberSlash1" if "tomsg" in fn_name.lower() or "dec" in fn_name.lower() else "KyberSlash2"
                finding = Finding(
                    rule_id="QS-PQC-010",
                    level="warning",  # Policy engine escalates to error in strict tier / eo14412 / cnsa2
                    message=(
                        f"Potential {variant} timing leak: secret-dependent '{op_txt} {rhs_tok}' "
                        f"(q=3329) inside C function '{fn_name}'."
                    ),
                    environment=unit.environment,
                    locations=[
                        FindingLocation(
                            file=unit.rel_path,
                            start_line=line_no,
                            end_line=sub.end_point[0] + 1,
                            start_column=sub.start_point[1] + 1,
                            function=fn_name,
                            snippet=_snippet(lines, line_no),
                        )
                    ],
                    properties=FindingProperties(
                        cwe="CWE-385",
                        exploitability="high" if is_high else "medium",
                        fix_hint=(
                            "Replace division/modulo by q=3329 with constant-time Barrett multiplicative "
                            "inverse + right shift (e.g. `((uint32_t)x * 80635) >> 28`; see pq-crystals/kyber@11d00ff)."
                        ),
                        confidence="high" if is_high else "medium",
                        detector_version=DETECTOR_VERSION,
                        algorithm="ML-KEM-768",
                        reason_code="kyberslash-div-q",
                        source_url="https://kyberslash.cr.yp.to/",
                    ),
                )
                finding.fingerprint = compute_fingerprint(finding)
                res.findings.append(finding)

            # QS-PQC-020: C hybrid combiner
            h_findings, is_clean = _analyze_c_hybrid(node, fn_name, src, unit, lines)
            res.findings.extend(h_findings)
            if is_clean:
                spec = lookup_algorithm("X25519MLKEM768")
                res.assets.append(
                    CryptoAsset(
                        algorithm=spec.name,
                        family=spec.family,
                        primitive=spec.primitive,
                        file=unit.rel_path,
                        line=node.start_point[0] + 1,
                        function=fn_name,
                        environment=unit.environment,
                        library="liboqs",
                        crypto_functions=list(spec.default_functions),
                        snippet=_snippet(lines, node.start_point[0] + 1),
                    )
                )

        return res
