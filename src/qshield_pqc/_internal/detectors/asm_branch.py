"""QS-PQC-011: Compiler-introduced secret-dependent branch detector.

Dual-mode branch analysis:
- Mode A (disassembly): Opt-in via --enable-asm-check. Compiles only allow-listed C
  functions (-c, no linking, no executing, 10s timeout), disassembles with objdump -d,
  and checks forward conditional branches fed by secret argument registers (def-depth <= 3).
  Loop induction back-edges and constant-time cmov/masking are excluded.
- Mode B (toolchain-matrix fallback): Offline match of (library, version, compiler,
  compiler_version, flags) against advisories.yaml compiler_matrix.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

from qshield_pqc._internal.assets import DETECTOR_VERSION
from qshield_pqc._internal.detectors.base import compute_fingerprint
from qshield_pqc.models import (
    BuildConfig,
    DependencyPackage,
    Diagnostic,
    Finding,
    FindingLocation,
    FindingProperties,
    ScanUnit,
)

DEFAULT_ALLOWLIST_FUNCS = (
    "poly_frommsg",
    "vect_set_random_fixed_weight",
    "code_decode",
)

_X86_REG_CANON = {
    "rax": "ax", "eax": "ax", "ax": "ax", "al": "ax", "ah": "ax",
    "rbx": "bx", "ebx": "bx", "bx": "bx", "bl": "bx", "bh": "bx",
    "rcx": "cx", "ecx": "cx", "cx": "cx", "cl": "cx", "ch": "cx",
    "rdx": "dx", "edx": "dx", "dx": "dx", "dl": "dx", "dh": "dx",
    "rsi": "si", "esi": "si", "si": "si", "sil": "si",
    "rdi": "di", "edi": "di", "di": "di", "dil": "di",
    "rbp": "bp", "ebp": "bp", "bp": "bp", "bpl": "bp",
    "r8": "r8", "r8d": "r8", "r8w": "r8", "r8b": "r8",
    "r9": "r9", "r9d": "r9", "r9w": "r9", "r9b": "r9",
    "r10": "r10", "r10d": "r10", "r10w": "r10", "r10b": "r10",
    "r11": "r11", "r11d": "r11", "r11w": "r11", "r11b": "r11",
    "r12": "r12", "r12d": "r12", "r12w": "r12", "r12b": "r12",
    "r13": "r13", "r13d": "r13", "r13w": "r13", "r13b": "r13",
    "r14": "r14", "r14d": "r14", "r14w": "r14", "r14b": "r14",
    "r15": "r15", "r15d": "r15", "r15w": "r15", "r15b": "r15",
}

_X86_COND_JMPS = frozenset(
    {"je", "jne", "jz", "jnz", "jb", "jbe", "ja", "jae", "jl", "jle", "jg", "jge", "js", "jns", "jc", "jnc"}
)
_ARM_COND_JMPS = frozenset({"cbz", "cbnz", "tbz", "tbnz", "b.eq", "b.ne", "b.lt", "b.gt", "b.mi", "b.pl"})
_RE_ASM_LINE = re.compile(r"^\s*([0-9a-fA-F]+):\s+(?:[0-9a-fA-F]{2}\s+)+([a-zA-Z][a-zA-Z0-9.]*)\s*(.*)$")
_RE_TARGET_ADDR = re.compile(r"\b([0-9a-fA-F]+)\s+<")
_RE_X86_REG = re.compile(r"%([a-z0-9]+)")
_RE_ARM_REG = re.compile(r"\b([xw](?:[0-9]|[12][0-9]|30))\b")


def _canon_x86(reg: str) -> str | None:
    return _X86_REG_CANON.get(reg.lower())


def _split_operands(ops: str) -> list[str]:
    """Split AT&T assembly operands respecting parentheses like `(%rsi,%rax,1)`."""
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in ops.split("#", 1)[0]:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def analyze_objdump_x86(disasm: str, *, max_depth: int = 3) -> list[tuple[str, str]]:
    """Inspect x86_64 AT&T objdump disassembly for secret-dependent conditional branches.

    Tracks secret pointer/value loaded from SysV arg2 (`%rsi`, i.e., `msg` in
    `poly_frommsg(poly *r, const uint8_t msg[32])`). Pointer arithmetic registers that
    merely hold a copy of the base pointer (`%rsi`) are tracked separately from *loaded*
    secret byte registers (`(%rsi...)` -> dst) so loop counter/pointer comparisons NEVER
    false-positive. Runs 2 passes to follow compiler-rotated bottom-tested loops.
    """
    instrs: list[tuple[int, str, str, list[str]]] = []
    for line in disasm.splitlines():
        m = _RE_ASM_LINE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        mnem = m.group(2).lower()
        ops_raw = m.group(3).strip()
        instrs.append((addr, mnem, ops_raw, _split_operands(ops_raw)))

    ptr_regs: set[str] = {"si"}
    secret_regs: dict[str, int] = {}
    hits: list[tuple[str, str]] = []
    seen_addrs: set[int] = set()

    for pass_idx in range(2):
        flags_tainted = False
        for addr, mnem, ops_raw, ops in instrs:
            # Conditional branch driven by flags tainted by a secret memory load
            if mnem in _X86_COND_JMPS:
                if pass_idx == 1 and flags_tainted and addr not in seen_addrs:
                    seen_addrs.add(addr)
                    hits.append((hex(addr), f"{mnem} {ops_raw}"))
                flags_tainted = False
                continue

            if mnem in ("jmp", "jmpq", "call", "callq", "ret", "retq"):
                flags_tainted = False
                continue

            # Constant-time cmov consumes flags without branching
            if mnem.startswith("cmov"):
                flags_tainted = False
                continue

            # Memory load or reg-to-reg move
            if mnem.startswith("mov") and len(ops) == 2:
                src_op, dst_op = ops[0], ops[1]
                dst_regs = [_canon_x86(r) for r in _RE_X86_REG.findall(dst_op)]
                dst = dst_regs[0] if dst_regs and "(" not in dst_op else None
                if dst is None:
                    continue
                src_regs = {c for r in _RE_X86_REG.findall(src_op) if (c := _canon_x86(r))}
                if "(" in src_op:
                    if src_regs & ptr_regs:
                        secret_regs[dst] = 0
                    elif pass_idx == 0:
                        secret_regs.pop(dst, None)
                else:
                    if src_regs & ptr_regs:
                        ptr_regs.add(dst)
                    elif any(r in secret_regs and secret_regs[r] < max_depth for r in src_regs):
                        d = min(secret_regs[r] for r in src_regs if r in secret_regs)
                        secret_regs[dst] = min(secret_regs.get(dst, max_depth), d + 1)
                    elif not src_regs:
                        # Constant immediate load e.g. `mov $0, %ebx` clears loop-counter taint
                        secret_regs.pop(dst, None)
                continue

            # `lea 0x20(%rsi), %r8` computes an address/end-pointer, not secret data
            if mnem.startswith("lea") and len(ops) == 2:
                dst_regs = [_canon_x86(r) for r in _RE_X86_REG.findall(ops[1])]
                if dst_regs and dst_regs[0]:
                    secret_regs.pop(dst_regs[0], None)
                continue

            # Bitwise/shift propagation (depth <= max_depth)
            if any(mnem.startswith(p) for p in ("shr", "sar", "shl", "sal", "and", "or", "xor", "neg", "not", "rol", "ror")) and ops:
                dst_op = ops[-1]
                dst_regs = [_canon_x86(r) for r in _RE_X86_REG.findall(dst_op)]
                dst = dst_regs[0] if dst_regs and "(" not in dst_op else None
                if mnem.startswith("xor") and len(ops) == 2 and ops[0] == ops[1] and dst:
                    secret_regs.pop(dst, None)
                    flags_tainted = False
                    continue
                src_regs = {c for op in ops for r in _RE_X86_REG.findall(op) if (c := _canon_x86(r))}
                tainted_src = [secret_regs[r] for r in src_regs if r in secret_regs and secret_regs[r] <= max_depth]
                if dst and tainted_src:
                    nd = min(tainted_src) + 1
                    if nd <= max_depth:
                        secret_regs[dst] = min(secret_regs.get(dst, max_depth), nd)
                    flags_tainted = mnem.startswith(("and", "or", "xor", "shr", "sar"))
                else:
                    flags_tainted = False
                continue

            # Flag-setting test / cmp / bt instructions (including `bt %ebx, %r12d`)
            if any(mnem.startswith(p) for p in ("test", "cmp", "bt")):
                mem_secret = any(
                    "(" in op and ({c for r in _RE_X86_REG.findall(op) if (c := _canon_x86(r))} & ptr_regs)
                    for op in ops
                )
                reg_secret = any(
                    "(" not in op
                    and any(
                        (c := _canon_x86(r)) in secret_regs and secret_regs[c] <= max_depth
                        for r in _RE_X86_REG.findall(op)
                    )
                    for op in ops
                )
                flags_tainted = mem_secret or reg_secret
                continue

            # Loop counter arithmetic clears transient flags
            if any(mnem.startswith(p) for p in ("add", "sub", "inc", "dec")):
                flags_tainted = False

    return hits


def analyze_objdump_arm64(disasm: str, *, max_depth: int = 3) -> list[tuple[str, str]]:
    """Lightweight aarch64 disassembly inspector for secret arg `x1` -> `cbz`/`tbnz`/`b.eq`."""
    ptr_regs: set[str] = {"1"}
    secret_regs: dict[str, int] = {}
    flags_tainted = False
    hits: list[tuple[str, str]] = []

    def _num(r: str) -> str:
        return r[1:]

    for line in disasm.splitlines():
        m = _RE_ASM_LINE.match(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        mnem = m.group(2).lower()
        ops = m.group(3).strip()
        regs = [_num(r) for r in _RE_ARM_REG.findall(ops)]
        if mnem in _ARM_COND_JMPS:
            tm = _RE_TARGET_ADDR.search(ops)
            target = int(tm.group(1), 16) if tm else addr + 1
            cond_secret = flags_tainted
            if mnem in ("cbz", "cbnz", "tbz", "tbnz") and regs:
                cond_secret = regs[0] in secret_regs and secret_regs[regs[0]] <= max_depth
            if cond_secret and target > addr:
                hits.append((hex(addr), f"{mnem} {ops}"))
            flags_tainted = False
        elif mnem.startswith("ldr") and len(regs) >= 2:
            if any(r in ptr_regs for r in regs[1:]):
                secret_regs[regs[0]] = 0
            else:
                secret_regs.pop(regs[0], None)
        elif mnem in ("lsr", "asr", "and", "ubfx", "mov") and len(regs) >= 2:
            tainted = [secret_regs[r] for r in regs[1:] if r in secret_regs and secret_regs[r] < max_depth]
            if tainted:
                secret_regs[regs[0]] = min(tainted) + 1
            else:
                secret_regs.pop(regs[0], None)
        elif mnem in ("tst", "cmp", "ands") and regs:
            flags_tainted = any(r in secret_regs and secret_regs[r] <= max_depth for r in regs)
    return hits


def _find_allowlisted_funcs(content: str, allowlist: tuple[str, ...]) -> list[tuple[str, int]]:
    hits: list[tuple[str, int]] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        for fn in allowlist:
            m = re.search(rf"\b([A-Za-z0-9_]*{re.escape(fn)}[A-Za-z0-9_]*)\s*\(", line)
            if m and not line.strip().startswith(("//", "/*", "*")) and "{" in line:
                hits.append((m.group(1), idx))
    return hits


def _safe_version_match(ver_str: str | None, spec_str: str) -> bool:
    if not ver_str:
        return False
    try:
        return Version(ver_str.lstrip("vV")) in SpecifierSet(spec_str)
    except (InvalidVersion, ValueError):
        return False


def _flags_match_set(actual_flags: list[str], required_set: list[str]) -> bool:
    norm = {f.strip() for f in actual_flags}
    return all(req in norm for req in required_set)


def run_asm_branch_detector(
    units: list[ScanUnit],
    build_configs: list[BuildConfig],
    dependencies: list[DependencyPackage],
    advisory_data: dict[str, Any],
    *,
    enable_asm_check: bool = False,
) -> tuple[list[Finding], list[Diagnostic]]:
    """Run QS-PQC-011 across C units via Mode A (opt-in disasm) + Mode B (matrix fallback)."""
    findings: list[Finding] = []
    diagnostics: list[Diagnostic] = []
    seen_matrix: set[tuple[str, str]] = set()

    # Build allow-list from advisories.yaml + defaults
    allow_set = list(DEFAULT_ALLOWLIST_FUNCS)
    for adv in advisory_data.get("advisories", []):
        for fn in adv.get("target_functions", []) or []:
            if fn not in allow_set and adv.get("compiler_matrix"):
                allow_set.append(fn)
    allowlist = tuple(allow_set)

    # Index resolved dependency versions by canonical name
    dep_versions: dict[str, list[DependencyPackage]] = {}
    for d in dependencies:
        dep_versions.setdefault(d.canonical_name, []).append(d)

    # Mode A: Compile-and-disassemble (opt-in only, strictly compile-only `-c`, 10s timeout)
    disasm_checked_units: set[str] = set()
    if enable_asm_check:
        objdump_bin = shutil.which("objdump")
        for unit in units:
            if unit.language != "c":
                continue
            target_fns = _find_allowlisted_funcs(unit.content, allowlist)
            if not target_fns:
                continue
            declared_comp = (unit.compiler or "gcc").lower()
            comp_bin = shutil.which(declared_comp) or shutil.which("clang") or shutil.which("gcc")
            if not comp_bin or not objdump_bin:
                diagnostics.append(
                    Diagnostic(
                        level="info",
                        file=unit.rel_path,
                        message="QS-PQC-011 disassembly skipped (compiler/objdump unavailable); using matrix fallback.",
                    )
                )
                continue
            # Filter to safe optimization flags only (no -o/-I arbitrary injection)
            safe_flags = [
                f for f in (unit.build_flags or ["-O1"])
                if re.fullmatch(r"-O[0123szg]|-f(?:no-)?vectorize|-f(?:no-)?tree-vectorize|-march=[a-z0-9_-]+|-mcpu=[a-z0-9_-]+", f)
            ]
            if not safe_flags:
                safe_flags = ["-O1"]
            # Avoid passing clang-only -fno-vectorize to gcc
            if Path(comp_bin).name.startswith("gcc"):
                safe_flags = [("-fno-tree-vectorize" if f == "-fno-vectorize" else f) for f in safe_flags]

            try:
                with tempfile.TemporaryDirectory(prefix="qshield_asm_") as td:
                    src_file = Path(td) / "unit.c"
                    obj_file = Path(td) / "unit.o"
                    src_file.write_text(unit.content, encoding="utf-8")
                    comp = subprocess.run(
                        [comp_bin, "-c", *safe_flags, str(src_file), "-o", str(obj_file)],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                    )
                    if comp.returncode != 0 or not obj_file.exists():
                        diagnostics.append(
                            Diagnostic(
                                level="info",
                                file=unit.rel_path,
                                message=f"QS-PQC-011 compile-only skipped ({Path(comp_bin).name} exit {comp.returncode}); falling back to matrix.",
                            )
                        )
                        continue
                    disasm_checked_units.add(unit.rel_path)
                    for fn_name, fn_line in target_fns:
                        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", fn_name):
                            continue
                        od = subprocess.run(
                            [objdump_bin, "-d", f"--disassemble={fn_name}", "--", str(obj_file)],
                            capture_output=True,
                            text=True,
                            timeout=10,
                            check=False,
                        )
                        if od.returncode != 0 or not od.stdout:
                            continue
                        is_arm = "aarch64" in od.stdout.lower()
                        hits = analyze_objdump_arm64(od.stdout) if is_arm else analyze_objdump_x86(od.stdout)
                        if hits:
                            addr_hex, instr = hits[0]
                            f = Finding(
                                rule_id="QS-PQC-011",
                                level="warning",
                                message=(
                                    f"Compiler-emitted secret-dependent branch in '{fn_name}' "
                                    f"at {addr_hex} (`{instr}`) under {Path(comp_bin).name} {' '.join(safe_flags)}."
                                ),
                                environment=unit.environment,
                                locations=[
                                    FindingLocation(
                                        file=unit.rel_path,
                                        start_line=fn_line,
                                        function=fn_name,
                                        snippet=instr[:180],
                                    )
                                ],
                                properties=FindingProperties(
                                    cwe="CWE-385",
                                    exploitability="high",
                                    fix_hint=(
                                        "Use an explicit constant-time value barrier / cmov mask and upgrade to "
                                        "liboqs >=0.10.1 (recommended >=0.16.0 with mlkem-native)."
                                    ),
                                    confidence="medium",
                                    detector_version=DETECTOR_VERSION,
                                    experimental=True,
                                    algorithm="ML-KEM-768",
                                    reason_code="asm-secret-branch",
                                    mode="disassembly",
                                    source_url="https://github.com/open-quantum-safe/liboqs/security/advisories/GHSA-f2v9-5498-2vpp",
                                ),
                            )
                            f.fingerprint = compute_fingerprint(f)
                            findings.append(f)
            except subprocess.TimeoutExpired:
                diagnostics.append(
                    Diagnostic(level="warning", file=unit.rel_path, message="QS-PQC-011 compilation timed out (>10s).")
                )

    # Index unit contents by rel_path/name so Mode B scopes advisories to matching target_functions
    unit_by_ref: dict[str, ScanUnit] = {}
    for u in units:
        unit_by_ref[u.rel_path] = u
        unit_by_ref.setdefault(Path(u.rel_path).name, u)

    # Mode B: Toolchain + flags + library-version matrix fallback
    already_flagged_files = {f.locations[0].file for f in findings}
    for cfg in build_configs:
        if not cfg.compiler:
            continue
        comp = cfg.compiler.lower()
        for adv in advisory_data.get("advisories", []):
            matrix = adv.get("compiler_matrix") or []
            if not matrix:
                continue
            lib = adv["library"].lower()
            affected_range = adv["affected_range"]
            # Check library version from BuildConfig or resolved dependencies
            ver_candidates: list[str] = []
            if cfg.library and cfg.library.lower() == lib and cfg.library_version:
                ver_candidates.append(cfg.library_version)
            else:
                for dp in dep_versions.get(lib, []):
                    if dp.version:
                        ver_candidates.append(dp.version)
            matched_ver = next((v for v in ver_candidates if _safe_version_match(v, affected_range)), None)
            if not matched_ver:
                continue

            # Scope advisory to files defining one of its target_functions when specific C units are listed
            adv_target_fns = tuple(adv.get("target_functions") or ())
            if cfg.units and adv_target_fns:
                matched_units = [unit_by_ref[r] for r in cfg.units if r in unit_by_ref]
                if matched_units and not any(_find_allowlisted_funcs(mu.content, adv_target_fns) for mu in matched_units):
                    continue

            for entry in matrix:
                if entry["compiler"].lower() != comp:
                    continue
                if cfg.compiler_version and not _safe_version_match(cfg.compiler_version, entry["version_range"]):
                    continue
                matched_flag_set = next((fs for fs in entry["flag_sets"] if _flags_match_set(cfg.flags, fs)), None)
                if not matched_flag_set:
                    continue
                target_file = cfg.units[0] if cfg.units else (cfg.source_file or "qshield-build.json")
                if target_file in already_flagged_files:
                    continue
                dedup_key = (target_file, adv["id"])
                if dedup_key in seen_matrix:
                    continue
                seen_matrix.add(dedup_key)
                aliases = ", ".join(adv.get("aliases", [])) or adv["id"]
                f = Finding(
                    rule_id="QS-PQC-011",
                    level="warning",
                    message=(
                        f"Toolchain matrix match ({aliases}): {lib} {matched_ver} compiled with "
                        f"{cfg.compiler} {cfg.compiler_version or ''} {' '.join(matched_flag_set)} is known to "
                        f"emit secret-dependent branches."
                    ),
                    environment="production",
                    locations=[FindingLocation(file=target_file, start_line=1, snippet=" ".join(cfg.flags))],
                    properties=FindingProperties(
                        cwe=adv.get("cwe", "CWE-385"),
                        exploitability=adv.get("exploitability", "medium"),
                        fix_hint=adv["fix_hint"],
                        confidence="low",
                        detector_version=DETECTOR_VERSION,
                        experimental=True,
                        advisory_id=adv["id"],
                        reason_code="toolchain-matrix-match",
                        mode="toolchain-matrix",
                        source_url=adv["source_url"],
                    ),
                )
                f.fingerprint = compute_fingerprint(f)
                findings.append(f)

    return findings, diagnostics
