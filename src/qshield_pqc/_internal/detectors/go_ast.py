"""Go tree-sitter cryptographic extractor & QS-PQC-020 hybrid combiner analyzer."""

from __future__ import annotations

import re

import tree_sitter_go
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

_GO_LANG = Language(tree_sitter_go.language())

_GO_IMPORT_MAP: dict[str, tuple[str, str]] = {
    "crypto/dsa": ("DSA", "stdlib"),
    "crypto/md5": ("MD5", "stdlib"),
    "crypto/sha1": ("SHA-1", "stdlib"),
    "filippo.io/mlkem768": ("ML-KEM-768", "filippo-mlkem768"),
    "github.com/cloudflare/circl/kem/kyber/kyber512": ("Kyber-512", "circl"),
    "github.com/cloudflare/circl/kem/kyber/kyber768": ("Kyber-768", "circl"),
    "github.com/cloudflare/circl/kem/kyber/kyber1024": ("Kyber-1024", "circl"),
    "github.com/cloudflare/circl/kem/mlkem/mlkem512": ("ML-KEM-512", "circl"),
    "github.com/cloudflare/circl/kem/mlkem/mlkem768": ("ML-KEM-768", "circl"),
    "github.com/cloudflare/circl/kem/mlkem/mlkem1024": ("ML-KEM-1024", "circl"),
    "github.com/cloudflare/circl/kem/xwing": ("X-Wing", "circl"),
    "github.com/cloudflare/circl/sign/mldsa/mldsa44": ("ML-DSA-44", "circl"),
    "github.com/cloudflare/circl/sign/mldsa/mldsa65": ("ML-DSA-65", "circl"),
    "github.com/cloudflare/circl/sign/mldsa/mldsa87": ("ML-DSA-87", "circl"),
    "github.com/cloudflare/circl/sign/dilithium": ("Dilithium3", "circl"),
    "github.com/cloudflare/circl/sign/ed25519": ("Ed25519", "circl"),
    "github.com/cloudflare/circl/sign/ed448": ("Ed448", "circl"),
    "github.com/cloudflare/circl/dh/x25519": ("X25519", "circl"),
    "github.com/cloudflare/circl/dh/x448": ("X448", "circl"),
}


def _node_text(node: Node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _walk(node: Node):
    yield node
    for child in node.children:
        yield from _walk(child)


def _snippet(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()[:180]
    return ""


def _make_asset(
    unit: ScanUnit,
    lines: list[str],
    alg: str,
    line: int,
    *,
    function: str | None = None,
    library: str = "stdlib",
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
        crypto_functions=list(spec.default_functions),
        curve=spec.curve,
        parameter_set=spec.parameter_set,
        in_approved_hybrid=in_approved_hybrid,
        annotation=ann,
        snippet=_snippet(lines, line),
    )


def _analyze_go_hybrid(fn_node: Node, src: bytes, unit: ScanUnit, lines: list[str]) -> tuple[list[Finding], bool]:
    fn_text = _node_text(fn_node, src)
    name_node = fn_node.child_by_field_name("name")
    fn_name = _node_text(name_node, src) if name_node else "<anonymous>"
    start_line = fn_node.start_point[0] + 1

    has_classical_kex = bool(re.search(r"\.ECDH\s*\(|x25519\.SharedKey|ecdh\.X25519", fn_text))
    has_pq_kem = bool(re.search(r"\.Encapsulate\s*\(|\.Decapsulate\s*\(|mlkem\.|circl.*kem", fn_text))
    if not (has_classical_kex and has_pq_kem):
        return [], False

    # Capture secret variable names from short_var_declaration
    cl_vars = set(re.findall(r"(\w+)\s*(?:,\s*\w+)?\s*:=\s*[\w.]+\.ECDH\s*\(", fn_text))
    pq_vars = set(re.findall(r"(\w+)\s*(?:,\s*\w+)?\s*:=\s*[\w.]+\.(?:Encapsulate|Decapsulate)\s*\(", fn_text))

    has_xor = bool(re.search(r"subtle\.XORBytes\s*\(|\^", fn_text))
    has_kdf = bool(re.search(r"hkdf\.(?:New|Key|Extract|Expand)\s*\(|sha3\.Sum256|tls13|kmac|shake", fn_text, re.IGNORECASE))
    has_trunc = False
    for v in cl_vars | pq_vars:
        if re.search(rf"\b{re.escape(v)}\s*\[\s*(?:\d+\s*:\s*|\s*:\s*(?:[0-9]|1[0-9]|2[0-9]|3[01]))\s*\]", fn_text):
            has_trunc = True

    findings: list[Finding] = []
    if has_trunc:
        f = Finding(
            rule_id="QS-PQC-020",
            level="error",
            message=f"Hybrid KEM combiner in Go function '{fn_name}' truncates a shared secret before key derivation.",
            environment=unit.environment,
            locations=[FindingLocation(file=unit.rel_path, start_line=start_line, function=fn_name, snippet=_snippet(lines, start_line))],
            properties=FindingProperties(
                cwe="CWE-326",
                exploitability="high",
                fix_hint="Pass both complete shared secrets into hkdf.New/hkdf.Key (or SHA3-256 X-Wing combiner).",
                confidence="high",
                detector_version=DETECTOR_VERSION,
                reason_code="truncated-secret",
                algorithm="X25519MLKEM768",
            ),
        )
        f.fingerprint = compute_fingerprint(f)
        findings.append(f)

    if has_xor and not has_kdf:
        xor_line = start_line
        for i, ln in enumerate(fn_text.splitlines(), start=start_line):
            if "XORBytes" in ln or "^" in ln:
                xor_line = i
                break
        f = Finding(
            rule_id="QS-PQC-020",
            level="error",
            message=f"Hybrid KEM combiner in Go function '{fn_name}' XORs classical and PQC shared secrets without an approved KDF.",
            environment=unit.environment,
            locations=[FindingLocation(file=unit.rel_path, start_line=xor_line, function=fn_name, snippet=_snippet(lines, xor_line))],
            properties=FindingProperties(
                cwe="CWE-326",
                exploitability="high",
                fix_hint="Concatenate full shared secrets (`append(ssCl, ssPQ...)`) and pass them to `hkdf.New` / `crypto/hkdf`.",
                confidence="high",
                detector_version=DETECTOR_VERSION,
                reason_code="xor-or-add",
                algorithm="X25519MLKEM768",
            ),
        )
        f.fingerprint = compute_fingerprint(f)
        findings.append(f)
    elif has_kdf:
        # Check if both secret vars appear in concat/append or KDF call
        if cl_vars and pq_vars:
            uses_cl = any(len(re.findall(rf"\b{re.escape(v)}\b", fn_text)) >= 2 for v in cl_vars)
            uses_pq = any(len(re.findall(rf"\b{re.escape(v)}\b", fn_text)) >= 2 for v in pq_vars)
            if not (uses_cl and uses_pq):
                f = Finding(
                    rule_id="QS-PQC-020",
                    level="error",
                    message=f"Hybrid KEM combiner in Go function '{fn_name}' omits one shared secret from the KDF.",
                    environment=unit.environment,
                    locations=[FindingLocation(file=unit.rel_path, start_line=start_line, function=fn_name, snippet=_snippet(lines, start_line))],
                    properties=FindingProperties(
                        cwe="CWE-326",
                        exploitability="high",
                        fix_hint="Concatenate both ECDH and ML-KEM shared secrets into the HKDF input key material.",
                        confidence="high",
                        detector_version=DETECTOR_VERSION,
                        reason_code="single-secret-kdf",
                        algorithm="X25519MLKEM768",
                    ),
                )
                f.fingerprint = compute_fingerprint(f)
                findings.append(f)
    elif not findings:
        f = Finding(
            rule_id="QS-PQC-020",
            level="error",
            message=f"Hybrid KEM function '{fn_name}' does not pass combined shared secrets through an approved KDF.",
            environment=unit.environment,
            locations=[FindingLocation(file=unit.rel_path, start_line=start_line, function=fn_name, snippet=_snippet(lines, start_line))],
            properties=FindingProperties(
                cwe="CWE-326",
                exploitability="high",
                fix_hint="Feed concatenated classical and PQC shared secrets into hkdf.New / hkdf.Key / SP 800-108.",
                confidence="medium",
                detector_version=DETECTOR_VERSION,
                reason_code="missing-kdf",
                algorithm="X25519MLKEM768",
            ),
        )
        f.fingerprint = compute_fingerprint(f)
        findings.append(f)

    return findings, (len(findings) == 0 and has_kdf)


class GoAstDetector:
    detector_id = "qshield-go-treesitter"
    detector_version = DETECTOR_VERSION
    supported_languages = frozenset({"go"})

    def __init__(self) -> None:
        self._parser = Parser(_GO_LANG)

    def analyze(self, unit: ScanUnit) -> DetectorResult:
        res = DetectorResult()
        if unit.language != "go":
            return res
        src = unit.content.encode("utf-8", errors="replace")
        tree = self._parser.parse(src)
        if tree.root_node.has_error:
            res.diagnostics.append(
                Diagnostic(level="warning", file=unit.rel_path, message="Go tree-sitter reported syntax error; partial AST analyzed.")
            )
        lines = unit.content.splitlines()

        for ann in unit.annotations:
            if ann.kind == "agility-provider":
                res.agility_abstractions.append(f"{unit.rel_path}:{ann.interface}")

        imported_paths: set[str] = set()
        for node in _walk(tree.root_node):
            if node.type == "import_spec":
                path_node = node.child_by_field_name("path")
                if path_node:
                    imp = _node_text(path_node, src).strip('"`')
                    imported_paths.add(imp)
                    if imp in _GO_IMPORT_MAP:
                        alg, lib = _GO_IMPORT_MAP[imp]
                        res.assets.append(_make_asset(unit, lines, alg, node.start_point[0] + 1, library=lib))

            elif node.type == "type_spec":
                txt = _node_text(node, src)
                if "interface" in txt and ("Encapsulate" in txt or "Decapsulate" in txt):
                    tname = node.child_by_field_name("name")
                    res.agility_abstractions.append(f"{unit.rel_path}:{_node_text(tname, src) if tname else 'interface'}")

            elif node.type == "function_declaration":
                h_findings, is_clean = _analyze_go_hybrid(node, src, unit, lines)
                res.findings.extend(h_findings)
                name_node = node.child_by_field_name("name")
                fn_name = _node_text(name_node, src) if name_node else None
                fn_line = node.start_point[0] + 1
                if is_clean:
                    res.assets.append(_make_asset(unit, lines, "X25519MLKEM768", fn_line, function=fn_name, library="stdlib"))

                fn_txt = _node_text(node, src)
                # Detect ML-KEM parameter types in signature/body
                if "mlkem768" in fn_txt.lower() or "Key768" in fn_txt:
                    res.assets.append(
                        _make_asset(unit, lines, "ML-KEM-768", fn_line, function=fn_name, library="stdlib", in_approved_hybrid=is_clean)
                    )
                if "mlkem1024" in fn_txt.lower() or "Key1024" in fn_txt:
                    res.assets.append(
                        _make_asset(unit, lines, "ML-KEM-1024", fn_line, function=fn_name, library="stdlib", in_approved_hybrid=is_clean)
                    )

                for sub in _walk(node):
                    if sub.type == "call_expression":
                        call_txt = _node_text(sub, src)
                        line_no = sub.start_point[0] + 1
                        if call_txt.startswith("rsa.GenerateKey"):
                            m = re.search(r",\s*(\d+)\s*\)", call_txt)
                            bits = int(m.group(1)) if m else 2048
                            alg = "RSA-1024" if bits <= 1024 else ("RSA-2048" if bits <= 2048 else ("RSA-3072" if bits <= 3072 else "RSA-4096"))
                            res.assets.append(_make_asset(unit, lines, alg, line_no, function=fn_name))
                        elif call_txt.startswith("ecdsa.GenerateKey"):
                            alg = "ECDSA-P384" if "P384" in call_txt else ("ECDSA-P521" if "P521" in call_txt else "ECDSA-P256")
                            res.assets.append(_make_asset(unit, lines, alg, line_no, function=fn_name))
                        elif call_txt.startswith("ed25519.GenerateKey") or call_txt.startswith("ed25519.Sign"):
                            res.assets.append(_make_asset(unit, lines, "Ed25519", line_no, function=fn_name))
                        elif ".ECDH(" in call_txt or call_txt.startswith("ecdh.X25519"):
                            res.assets.append(_make_asset(unit, lines, "X25519", line_no, function=fn_name, in_approved_hybrid=is_clean))
                        elif call_txt.startswith("sha1."):
                            res.assets.append(_make_asset(unit, lines, "SHA-1", line_no, function=fn_name))
                        elif call_txt.startswith("md5."):
                            res.assets.append(_make_asset(unit, lines, "MD5", line_no, function=fn_name))
                        elif call_txt.startswith("sha256."):
                            res.assets.append(_make_asset(unit, lines, "SHA-256", line_no, function=fn_name))
                        elif call_txt.startswith("sha512.Sum384") or call_txt.startswith("sha512.New384"):
                            res.assets.append(_make_asset(unit, lines, "SHA-384", line_no, function=fn_name))
                        elif call_txt.startswith("sha512."):
                            res.assets.append(_make_asset(unit, lines, "SHA-512", line_no, function=fn_name))
                        elif call_txt.startswith("hkdf."):
                            res.assets.append(_make_asset(unit, lines, "HKDF", line_no, function=fn_name, library="golang-x-crypto"))
                    elif sub.type == "selector_expression":
                        st = _node_text(sub, src)
                        line_no = sub.start_point[0] + 1
                        if st == "tls.VersionTLS10":
                            res.assets.append(_make_asset(unit, lines, "TLSv1.0", line_no, function=fn_name))
                        elif st == "tls.VersionTLS11":
                            res.assets.append(_make_asset(unit, lines, "TLSv1.1", line_no, function=fn_name))
                        elif st == "tls.VersionTLS12":
                            res.assets.append(_make_asset(unit, lines, "TLSv1.2", line_no, function=fn_name))
                        elif st == "tls.VersionTLS13":
                            res.assets.append(_make_asset(unit, lines, "TLSv1.3", line_no, function=fn_name))
                        elif st == "tls.X25519MLKEM768":
                            res.assets.append(_make_asset(unit, lines, "X25519MLKEM768", line_no, function=fn_name))

        # Deduplicate (algorithm, line)
        seen: set[tuple[str, int]] = set()
        deduped: list[CryptoAsset] = []
        for a in res.assets:
            key = (a.algorithm, a.line)
            if key not in seen:
                seen.add(key)
                deduped.append(a)
        res.assets = deduped
        return res
