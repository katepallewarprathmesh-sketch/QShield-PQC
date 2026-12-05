"""Python AST cryptographic extractor & QS-PQC-020 hybrid combiner analyzer.

Strictly read-only via stdlib `ast` — never imports or executes target code.
"""

from __future__ import annotations

import ast
import re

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

_APPROVED_KDF_NAMES = frozenset(
    {
        "hkdf",
        "hkdfexpand",
        "kbkdfhmac",
        "kbkdfcmac",
        "concatkdfhash",
        "concatkdfhmac",
        "kmac128",
        "kmac256",
        "shake_128",
        "shake_256",
        "shake128",
        "shake256",
        "derive_secret",
        "tls13_derive",
        "hkdf_extract",
        "hkdf_expand",
        "sp800_108",
    }
)

_COMBINER_HASH_NAMES = frozenset(
    {
        "sha3_256",
        "sha3_384",
        "sha3_512",
        "sha256",
        "sha384",
        "sha512",
        "blake2b",
        "blake2s",
        "blake3",
    }
)

_PQ_KEM_MODULE_MAP = {
    "ml_kem_512": ("ML-KEM-512", "pqcrypto"),
    "ml_kem_768": ("ML-KEM-768", "pqcrypto"),
    "ml_kem_1024": ("ML-KEM-1024", "pqcrypto"),
    "ml_dsa_44": ("ML-DSA-44", "pqcrypto"),
    "ml_dsa_65": ("ML-DSA-65", "pqcrypto"),
    "ml_dsa_87": ("ML-DSA-87", "pqcrypto"),
    "slh_dsa_sha2_128s": ("SLH-DSA-SHA2-128s", "pqcrypto"),
    "slh_dsa_sha2_128f": ("SLH-DSA-SHA2-128f", "pqcrypto"),
    "slh_dsa_sha2_256f": ("SLH-DSA-SHA2-256f", "pqcrypto"),
    "slh_dsa_shake_128f": ("SLH-DSA-SHAKE-128f", "pqcrypto"),
    "hqc_128": ("HQC-128", "pqcrypto"),
    "hqc_192": ("HQC-192", "pqcrypto"),
    "hqc_256": ("HQC-256", "pqcrypto"),
    "ML_DSA_44": ("ML-DSA-44", "dilithium-py"),
    "ML_DSA_65": ("ML-DSA-65", "dilithium-py"),
    "ML_DSA_87": ("ML-DSA-87", "dilithium-py"),
    "ML_KEM_512": ("ML-KEM-512", "kyber-py"),
    "ML_KEM_768": ("ML-KEM-768", "kyber-py"),
    "ML_KEM_1024": ("ML-KEM-1024", "kyber-py"),
    "Kyber512": ("Kyber-512", "kyber-py"),
    "Kyber768": ("Kyber-768", "kyber-py"),
    "Kyber1024": ("Kyber-1024", "kyber-py"),
    "Dilithium2": ("Dilithium2", "dilithium-py"),
    "Dilithium3": ("Dilithium3", "dilithium-py"),
    "Dilithium5": ("Dilithium5", "dilithium-py"),
}

_OQS_STR_MAP = {
    "ml-kem-512": "ML-KEM-512",
    "ml-kem-768": "ML-KEM-768",
    "ml-kem-1024": "ML-KEM-1024",
    "ml-dsa-44": "ML-DSA-44",
    "ml-dsa-65": "ML-DSA-65",
    "ml-dsa-87": "ML-DSA-87",
    "kyber512": "Kyber-512",
    "kyber768": "Kyber-768",
    "kyber1024": "Kyber-1024",
    "dilithium2": "Dilithium2",
    "dilithium3": "Dilithium3",
    "dilithium5": "Dilithium5",
    "falcon-512": "Falcon-512",
    "falcon-1024": "Falcon-1024",
    "hqc-128": "HQC-128",
    "hqc-192": "HQC-192",
    "hqc-256": "HQC-256",
    "x25519mlkem768": "X25519MLKEM768",
    "secp256r1mlkem768": "SecP256r1MLKEM768",
    "x-wing": "X-Wing",
    "xwing": "X-Wing",
    "lms": "LMS",
    "xmss": "XMSS",
    "hss": "HSS",
    "xmssmt": "XMSSMT",
}


def _call_name(node: ast.Call) -> str:
    fn = node.func
    if isinstance(fn, ast.Name):
        return fn.id
    if isinstance(fn, ast.Attribute):
        parts = [fn.attr]
        cur = fn.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        elif isinstance(cur, ast.Call):
            parts.append(_call_name(cur))
        return ".".join(reversed(parts))
    return ""


def _const_int(node: ast.AST | None) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    return None


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _collect_names(node: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _snippet(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()[:180]
    return ""


def _rsa_variant(bits: int | None) -> str:
    if bits is None:
        return "RSA-2048"
    if bits <= 1024:
        return "RSA-1024"
    if bits <= 2048:
        return "RSA-2048"
    if bits <= 3072:
        return "RSA-3072"
    return "RSA-4096"


def _ec_curve_from_args(call: ast.Call) -> str:
    src = ast.dump(call).upper()
    if "SECP384" in src or "P384" in src or "P-384" in src:
        return "ECDSA-P384"
    if "SECP521" in src or "P521" in src or "P-521" in src:
        return "ECDSA-P521"
    return "ECDSA-P256"


def _make_asset(
    unit: ScanUnit,
    lines: list[str],
    alg: str,
    line: int,
    *,
    function: str | None = None,
    library: str | None = None,
    crypto_functions: list[str] | None = None,
    in_approved_hybrid: bool = False,
) -> CryptoAsset:
    spec = lookup_algorithm(alg)
    ann = find_nearest_annotation(unit, line, ("migrate", "legacy-use"))
    return CryptoAsset(
        algorithm=spec.name,
        family=spec.family,
        primitive=spec.primitive,
        file=unit.rel_path,
        line=line,
        function=function,
        environment=unit.environment,
        library=library,
        crypto_functions=crypto_functions or list(spec.default_functions),
        curve=spec.curve,
        parameter_set=spec.parameter_set,
        in_approved_hybrid=in_approved_hybrid,
        annotation=ann,
        snippet=_snippet(lines, line),
    )


def _analyze_hybrid_function(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    unit: ScanUnit,
    lines: list[str],
) -> tuple[list[Finding], bool, int | None]:
    """Check QS-PQC-020 inside a single Python function.

    Returns (findings, is_clean_hybrid, hybrid_line).
    """
    classical_vars: set[str] = set()
    pq_vars: set[str] = set()
    truncated_vars: dict[str, int] = {}
    alias_deps: dict[str, set[str]] = {}
    xor_or_add_line: int | None = None
    kdf_calls: list[tuple[int, set[str], bool]] = []  # (line, referenced_vars, is_strict_kdf)
    hash_updates: dict[str, tuple[int, set[str]]] = {}  # hash_obj -> (line, updated_vars)

    def _expand_vars(names: set[str]) -> set[str]:
        seen = set(names)
        stack = list(names)
        while stack:
            cur = stack.pop()
            for dep in alias_deps.get(cur, ()):
                if dep not in seen:
                    seen.add(dep)
                    stack.append(dep)
        return seen

    # Check parameters with explicit names (e.g. def combine(ss_x25519, ss_mlkem))
    for arg in fn.args.args:
        low = arg.arg.lower()
        if any(k in low for k in ("ss_cl", "ss_x25519", "ss_ecdh", "ss_x", "classical_ss", "ecdh_secret")):
            classical_vars.add(arg.arg)
        elif any(k in low for k in ("ss_pq", "ss_mlkem", "ss_kyber", "ss_m", "kem_ss", "pq_secret")):
            pq_vars.add(arg.arg)

    for node in ast.walk(fn):
        # Assignments: track shared-secret producers and aliases
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            cname = _call_name(node.value).lower()
            target_names: list[str] = []
            for t in node.targets:
                if isinstance(t, ast.Name):
                    target_names.append(t.id)
                elif isinstance(t, (ast.Tuple, ast.List)):
                    for elt in t.elts:
                        if isinstance(elt, ast.Name):
                            target_names.append(elt.id)
            # Classical KEX shared secret
            if cname.endswith(".exchange") or "ecdh" in cname or "x25519" in cname and "exchange" in cname:
                for tn in target_names:
                    classical_vars.add(tn)
            # PQC KEM shared secret (encap/decap/encrypt/decrypt on ml_kem/kyber/oqs)
            elif any(
                k in cname
                for k in (
                    "ml_kem",
                    "kyber",
                    "encap_secret",
                    "decap_secret",
                    "encapsulate",
                    "decapsulate",
                )
            ) and any(op in cname for op in ("encrypt", "decrypt", "encap", "decap")):
                if len(target_names) == 2:
                    # pqcrypto: ct, ss = ml_kem_768.encrypt(pk)  |  oqs: ct, ss = kem.encap_secret(pk)
                    pick = next((t for t in target_names if any(s in t.lower() for s in ("ss", "secret", "shared", "key"))), target_names[1])
                    pq_vars.add(pick)
                elif target_names:
                    pq_vars.add(target_names[0])

        # Propagate aliases & detect slicing/truncation
        if isinstance(node, ast.Assign):
            rhs_names = _collect_names(node.value)
            for t in node.targets:
                if isinstance(t, ast.Name):
                    alias_deps.setdefault(t.id, set()).update(rhs_names)
            for sub in ast.walk(node.value):
                if isinstance(sub, ast.Subscript) and isinstance(sub.value, ast.Name) and isinstance(sub.slice, ast.Slice):
                    upper = _const_int(sub.slice.upper)
                    lower = _const_int(sub.slice.lower)
                    if (upper is not None and upper < 32) or (lower is not None and lower > 0):
                        truncated_vars[sub.value.id] = sub.lineno

        # Detect raw XOR (BitXor) over secret vars (including generator `bytes(a ^ b for a, b in zip(ss1, ss2))`)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitXor):
            xor_or_add_line = xor_or_add_line or node.lineno

        # Detect zip(ss_cl, ss_pq) paired with ^ or arithmetic + on byte elements
        if isinstance(node, ast.GeneratorExp):
            elt = node.elt
            if isinstance(elt, ast.BinOp) and isinstance(elt.op, (ast.BitXor, ast.Add)):
                gen_names = _collect_names(node)
                exp = _expand_vars(gen_names)
                if (exp & classical_vars) and (exp & pq_vars):
                    xor_or_add_line = xor_or_add_line or node.lineno

        # Detect `int.from_bytes(ss_cl) + int.from_bytes(ss_pq)` arithmetic add
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            if "from_bytes" in ast.dump(node):
                exp = _expand_vars(_collect_names(node))
                if (exp & classical_vars) and (exp & pq_vars):
                    xor_or_add_line = xor_or_add_line or node.lineno

        # Track KDF & hash calls
        if isinstance(node, ast.Call):
            cname = _call_name(node)
            low = cname.lower()
            base = low.split(".")[-1]
            # HKDF(...).derive(ikm)
            if base in ("derive", "derive_key") and isinstance(node.func, ast.Attribute):
                parent_name = _call_name(node.func.value).lower() if isinstance(node.func.value, ast.Call) else ""
                parent_base = parent_name.split(".")[-1]
                if any(k in parent_name for k in _APPROVED_KDF_NAMES) or parent_base in _APPROVED_KDF_NAMES:
                    kdf_calls.append((node.lineno, _collect_names(node), True))
                else:
                    # KDF assigned to variable `kdf = HKDF(...); kdf.derive(ikm)`
                    kdf_calls.append((node.lineno, _collect_names(node), True))
            elif base in _APPROVED_KDF_NAMES:
                # Only count if it takes secret material as arg (otherwise `.derive()` covers it)
                arg_names = set()
                for a in node.args:
                    arg_names |= _collect_names(a)
                for kw in node.keywords:
                    arg_names |= _collect_names(kw.value)
                if arg_names:
                    kdf_calls.append((node.lineno, arg_names, True))
            elif base in _COMBINER_HASH_NAMES:
                arg_names = set()
                for a in node.args:
                    arg_names |= _collect_names(a)
                if arg_names:
                    kdf_calls.append((node.lineno, arg_names, False))
            elif base == "update" and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                obj = node.func.value.id
                prev_line, prev_vars = hash_updates.get(obj, (node.lineno, set()))
                for a in node.args:
                    prev_vars |= _collect_names(a)
                hash_updates[obj] = (prev_line, prev_vars)

    if not (classical_vars and pq_vars):
        return [], False, None

    findings: list[Finding] = []

    def _emit(reason_code: str, msg: str, line: int, fix: str) -> None:
        f = Finding(
            rule_id="QS-PQC-020",
            level="error",
            message=msg,
            environment=unit.environment,
            locations=[
                FindingLocation(
                    file=unit.rel_path,
                    start_line=line,
                    function=fn.name,
                    snippet=_snippet(lines, line),
                )
            ],
            properties=FindingProperties(
                cwe="CWE-326",
                exploitability="high",
                fix_hint=fix,
                confidence="high",
                detector_version=DETECTOR_VERSION,
                reason_code=reason_code,
                algorithm="X25519MLKEM768",
            ),
        )
        f.fingerprint = compute_fingerprint(f)
        findings.append(f)

    # 1. Check truncation of either shared secret before KDF
    for sv in sorted((classical_vars | pq_vars) & set(truncated_vars.keys())):
        _emit(
            "truncated-secret",
            f"Hybrid KEM combiner in '{fn.name}' truncates shared secret '{sv}' before key derivation.",
            truncated_vars[sv],
            "Feed the full un-truncated classical and PQC shared secrets into an approved KDF (HKDF, SP 800-108, or X-Wing SHA3-256).",
        )

    # Merge multi-step hash.update() into kdf_calls
    for _, (uline, uvars) in hash_updates.items():
        kdf_calls.append((uline, uvars, False))

    # Evaluate KDF calls with expanded variable sets
    both_in_kdf = False
    single_secret_line: int | None = None
    kdf_line: int | None = None
    for cline, ref_vars, is_strict_kdf in kdf_calls:
        exp = _expand_vars(ref_vars)
        has_cl = bool(exp & classical_vars)
        has_pq = bool(exp & pq_vars)
        if has_cl and has_pq:
            # Either approved KDF (HKDF/SP800-108/TLS 1.3) or multi-secret hash combiner (e.g. X-Wing SHA3-256)
            both_in_kdf = True
            kdf_line = cline
        elif (has_cl or has_pq) and single_secret_line is None:
            single_secret_line = cline

    # 2. Check XOR / arithmetic addition combiner
    if xor_or_add_line is not None and not both_in_kdf:
        _emit(
            "xor-or-add",
            f"Hybrid KEM combiner in '{fn.name}' combines classical and PQC shared secrets with XOR/addition instead of an approved KDF.",
            xor_or_add_line,
            "Concatenate both full shared secrets (either order per SP 800-56Cr2) and derive keys via HKDF, SP 800-108, TLS 1.3 key schedule, or X-Wing SHA3-256.",
        )
    elif single_secret_line is not None and not both_in_kdf:
        _emit(
            "single-secret-kdf",
            f"Hybrid KEM combiner in '{fn.name}' passes only one shared secret into key derivation; the second secret is omitted.",
            single_secret_line,
            "Include both the classical KEX and ML-KEM shared secrets in the KDF input key material (IKM).",
        )
    elif not both_in_kdf and not findings:
        _emit(
            "missing-kdf",
            f"Hybrid KEM function '{fn.name}' computes both classical and PQC shared secrets without feeding both into an approved KDF.",
            fn.lineno,
            "Derive the final symmetric key by passing concatenated classical + PQC shared secrets through HKDF, SP 800-108, or X-Wing SHA3-256.",
        )

    is_clean = len(findings) == 0 and both_in_kdf
    return findings, is_clean, kdf_line or fn.lineno


class PythonAstDetector:
    detector_id = "qshield-python-ast"
    detector_version = DETECTOR_VERSION
    supported_languages = frozenset({"python"})

    def analyze(self, unit: ScanUnit) -> DetectorResult:
        res = DetectorResult()
        if unit.language != "python":
            return res
        try:
            tree = ast.parse(unit.content, filename=unit.rel_path)
        except SyntaxError as exc:
            res.diagnostics.append(
                Diagnostic(level="warning", file=unit.rel_path, message=f"Python AST syntax error at line {exc.lineno}: {exc.msg}")
            )
            return res

        lines = unit.content.splitlines()
        # Annotation-declared agility providers
        for ann in unit.annotations:
            if ann.kind == "agility-provider":
                res.agility_abstractions.append(f"{unit.rel_path}:{ann.interface}")

        # Track imported symbol bindings to infer library origin
        imports: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports[alias.asname or alias.name] = alias.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    imports[alias.asname or alias.name] = f"{node.module}.{alias.name}"

        # Track clean hybrid functions so constituent X25519/ML-KEM can be tagged
        clean_hybrid_fns: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                bases = {
                    (b.id if isinstance(b, ast.Name) else b.attr if isinstance(b, ast.Attribute) else "")
                    for b in node.bases
                }
                methods = {n.name.lower() for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
                if (bases & {"Protocol", "ABC"}) and (methods & {"encapsulate", "encap", "decapsulate", "decap"}):
                    res.agility_abstractions.append(f"{unit.rel_path}:{node.name}")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                h_findings, is_clean, h_line = _analyze_hybrid_function(node, unit, lines)
                res.findings.extend(h_findings)
                if is_clean and h_line is not None:
                    clean_hybrid_fns.add(node.name)
                    alg_name = "X-Wing" if "xwing" in node.name.lower() else "X25519MLKEM768"
                    res.assets.append(
                        _make_asset(unit, lines, alg_name, h_line, function=node.name, library="pqcrypto")
                    )

        # Recursive walk with enclosing function name
        def _visit(node: ast.AST, cur_fn: str | None = None) -> None:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cur_fn = node.name
            if isinstance(node, ast.Call):
                cname = _call_name(node)
                low = cname.lower()
                in_hybrid = cur_fn in clean_hybrid_fns if cur_fn else False

                # RSA key generation
                if "rsa.generate_private_key" in low or low in ("rsa.generate", "rsa.newkeys"):
                    bits = None
                    for kw in node.keywords:
                        if kw.arg in ("key_size", "bits", "nbits"):
                            bits = _const_int(kw.value)
                    if bits is None:
                        if "generate_private_key" in low and len(node.args) >= 2:
                            bits = _const_int(node.args[1])
                        elif node.args:
                            bits = _const_int(node.args[0])
                    lib = "cryptography" if "generate_private_key" in low else "rsa"
                    res.assets.append(_make_asset(unit, lines, _rsa_variant(bits), node.lineno, function=cur_fn, library=lib))

                # ECDSA key generation
                elif "ec.generate_private_key" in low or "signingkey.generate" in low:
                    alg = _ec_curve_from_args(node)
                    res.assets.append(_make_asset(unit, lines, alg, node.lineno, function=cur_fn, library="cryptography"))

                # Ed25519 / Ed448
                elif "ed25519privatekey" in low or "ed25519.ed25519" in low or "nacl.signing.signingkey" in low:
                    res.assets.append(_make_asset(unit, lines, "Ed25519", node.lineno, function=cur_fn, library="cryptography"))
                elif "ed448privatekey" in low:
                    res.assets.append(_make_asset(unit, lines, "Ed448", node.lineno, function=cur_fn, library="cryptography"))

                # X25519 / X448 / DH / DSA
                elif "x25519privatekey" in low:
                    res.assets.append(
                        _make_asset(unit, lines, "X25519", node.lineno, function=cur_fn, library="cryptography", in_approved_hybrid=in_hybrid)
                    )
                elif "x448privatekey" in low:
                    res.assets.append(
                        _make_asset(unit, lines, "X448", node.lineno, function=cur_fn, library="cryptography", in_approved_hybrid=in_hybrid)
                    )
                elif "dh.generate_parameters" in low:
                    res.assets.append(_make_asset(unit, lines, "DH", node.lineno, function=cur_fn, library="cryptography"))
                elif "dsa.generate_private_key" in low:
                    res.assets.append(_make_asset(unit, lines, "DSA", node.lineno, function=cur_fn, library="cryptography"))

                # pqcrypto / dilithium-py / kyber-py calls
                else:
                    parts = cname.split(".")
                    matched_pq = False
                    for part in parts:
                        if part in _PQ_KEM_MODULE_MAP:
                            alg, lib = _PQ_KEM_MODULE_MAP[part]
                            res.assets.append(
                                _make_asset(unit, lines, alg, node.lineno, function=cur_fn, library=lib, in_approved_hybrid=in_hybrid)
                            )
                            matched_pq = True
                            break
                    if not matched_pq and ("keyencapsulation" in low or "signature" in low) and node.args:
                        s = _const_str(node.args[0])
                        if s and s.lower().strip() in _OQS_STR_MAP:
                            res.assets.append(
                                _make_asset(
                                    unit,
                                    lines,
                                    _OQS_STR_MAP[s.lower().strip()],
                                    node.lineno,
                                    function=cur_fn,
                                    library="liboqs-python",
                                    in_approved_hybrid=in_hybrid,
                                )
                            )

                # Hashes & KDFs
                if low in ("hashlib.md5", "hashes.md5") or (low == "hashlib.new" and node.args and (_const_str(node.args[0]) or "").lower() == "md5"):
                    res.assets.append(_make_asset(unit, lines, "MD5", node.lineno, function=cur_fn, library="stdlib"))
                elif low in ("hashlib.sha1", "hashes.sha1") or (low == "hashlib.new" and node.args and (_const_str(node.args[0]) or "").lower() == "sha1"):
                    res.assets.append(_make_asset(unit, lines, "SHA-1", node.lineno, function=cur_fn, library="stdlib"))
                elif low in ("hashlib.sha256", "hashes.sha256"):
                    res.assets.append(_make_asset(unit, lines, "SHA-256", node.lineno, function=cur_fn, library="stdlib"))
                elif low in ("hashlib.sha384", "hashes.sha384"):
                    res.assets.append(_make_asset(unit, lines, "SHA-384", node.lineno, function=cur_fn, library="stdlib"))
                elif low in ("hashlib.sha512", "hashes.sha512"):
                    res.assets.append(_make_asset(unit, lines, "SHA-512", node.lineno, function=cur_fn, library="stdlib"))
                elif low in ("hashlib.sha3_256", "hashes.sha3_256"):
                    res.assets.append(_make_asset(unit, lines, "SHA3-256", node.lineno, function=cur_fn, library="stdlib"))
                elif low in ("hashlib.sha3_384", "hashes.sha3_384"):
                    res.assets.append(_make_asset(unit, lines, "SHA3-384", node.lineno, function=cur_fn, library="stdlib"))
                elif low in ("hashlib.sha3_512", "hashes.sha3_512"):
                    res.assets.append(_make_asset(unit, lines, "SHA3-512", node.lineno, function=cur_fn, library="stdlib"))
                elif low.endswith("hkdf") or low == "hkdf":
                    res.assets.append(_make_asset(unit, lines, "HKDF", node.lineno, function=cur_fn, library="cryptography"))
                elif low.endswith("aesgcm") or low.endswith("algorithms.aes"):
                    res.assets.append(_make_asset(unit, lines, "AES-256", node.lineno, function=cur_fn, library="cryptography"))

            # TLS version constants (ssl.TLSVersion.TLSv1_2, PROTOCOL_TLSv1, etc.)
            elif isinstance(node, ast.Attribute):
                attr = node.attr
                if attr in ("TLSv1", "PROTOCOL_TLSv1"):
                    res.assets.append(_make_asset(unit, lines, "TLSv1.0", node.lineno, function=cur_fn, library="stdlib"))
                elif attr in ("TLSv1_1", "PROTOCOL_TLSv1_1"):
                    res.assets.append(_make_asset(unit, lines, "TLSv1.1", node.lineno, function=cur_fn, library="stdlib"))
                elif attr in ("TLSv1_2", "PROTOCOL_TLSv1_2"):
                    res.assets.append(_make_asset(unit, lines, "TLSv1.2", node.lineno, function=cur_fn, library="stdlib"))
                elif attr == "TLSv1_3":
                    res.assets.append(_make_asset(unit, lines, "TLSv1.3", node.lineno, function=cur_fn, library="stdlib"))

            # SP 800-208 explicit string constants (LMS, XMSS, HSS, XMSSMT)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                tok = node.value.strip()
                if re.fullmatch(r"(HSS|XMSSMT|XMSS|LMS|LMS-SHA256-M24-H\d+)", tok):
                    canon = "LMS" if tok.startswith("LMS") else tok
                    res.assets.append(_make_asset(unit, lines, canon, node.lineno, function=cur_fn, library="sp800-208"))

            for child in ast.iter_child_nodes(node):
                _visit(child, cur_fn)

        _visit(tree)

        # Deduplicate identical (algorithm, line) pairs
        seen: set[tuple[str, int]] = set()
        deduped: list[CryptoAsset] = []
        for a in res.assets:
            key = (a.algorithm, a.line)
            if key not in seen:
                seen.add(key)
                deduped.append(a)
        res.assets = deduped
        return res
