"""Lockfile, CMake, pkg-config, vcpkg, conan, and vendored header dependency resolvers."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from qshield_pqc.models import BuildFlagOccurrence, DependencyPackage, ScanUnit

CRYPTO_PACKAGE_ALIASES: dict[str, str] = {
    "cryptography": "cryptography",
    "pycryptodome": "pycryptodome",
    "pycryptodomex": "pycryptodome",
    "pynacl": "pynacl",
    "rsa": "rsa",
    "ecdsa": "ecdsa",
    "pypqc": "pypqc",
    "pqcrypto": "pqcrypto",
    "liboqs": "liboqs",
    "liboqs-python": "liboqs-python",
    "oqs": "liboqs",
    "oqs-provider": "oqs-provider",
    "oqsprovider": "oqs-provider",
    "dilithium-py": "dilithium-py",
    "kyber-py": "kyber-py",
    "slh-dsa": "slh-dsa",
    "pyspx": "pyspx",
    "pyopenssl": "pyopenssl",
    "openssl": "openssl",
    "wolfssl": "wolfssl",
    "mbedtls": "mbedtls",
    "botan": "botan",
    "boringssl": "boringssl",
    "aws-lc": "aws-lc",
    "pqclean": "pqclean",
    "github.com/cloudflare/circl": "circl",
    "filippo.io/mlkem768": "filippo-mlkem768",
    "golang.org/x/crypto": "golang-x-crypto",
    "github.com/open-quantum-safe/liboqs-go": "liboqs",
}

_RE_REQ_LINE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([0-9][A-Za-z0-9._+-]*)?"
)
_RE_GO_REQ = re.compile(r"^\s*([A-Za-z0-9._/-]+)\s+v?([0-9]+\.[0-9]+\.[0-9]+(?:[A-Za-z0-9._+-]*)?)")
_RE_CMAKE_FIND = re.compile(
    r"find_package\s*\(\s*([A-Za-z0-9_+-]+)(?:\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?))?",
    re.IGNORECASE,
)
_RE_CMAKE_FETCH = re.compile(
    r"GIT_TAG\s+v?([0-9]+\.[0-9]+\.[0-9]+)",
    re.IGNORECASE,
)
_RE_CMAKE_SET_FLAG = re.compile(
    r"set\s*\(\s*(OQS_[A-Z0-9_]+)\s+\"?(ON|OFF|TRUE|FALSE|1|0)\"?",
    re.IGNORECASE,
)
_RE_CMAKE_DASH_D = re.compile(
    r"-D(OQS_[A-Z0-9_]+)=(ON|OFF|TRUE|FALSE|1|0)\b",
    re.IGNORECASE,
)
_RE_OQS_HEADER_VER = re.compile(r'#\s*define\s+OQS_VERSION_TEXT\s+"v?([0-9]+\.[0-9]+\.[0-9]+[^"]*)"')
_RE_OQS_HEADER_FLAG = re.compile(r"#\s*define\s+(OQS_[A-Z0-9_]+)\s+([01])\b")
_RE_PC_NAME = re.compile(r"^\s*Name:\s*(.+)$", re.IGNORECASE)
_RE_PC_VER = re.compile(r"^\s*Version:\s*v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)
_RE_CONAN_REQ = re.compile(r"^\s*([A-Za-z0-9_+-]+)/([0-9]+\.[0-9]+(?:\.[0-9]+)?)")


def _norm_bool(val: str) -> str:
    u = val.strip().upper()
    if u in ("ON", "TRUE", "1"):
        return "ON"
    if u in ("OFF", "FALSE", "0"):
        return "OFF"
    return u


def _canonical_pkg(name: str) -> str | None:
    low = name.strip().lower().replace("_", "-")
    if low in CRYPTO_PACKAGE_ALIASES:
        return CRYPTO_PACKAGE_ALIASES[low]
    raw_low = name.strip().lower()
    if raw_low in CRYPTO_PACKAGE_ALIASES:
        return CRYPTO_PACKAGE_ALIASES[raw_low]
    return None


def _clean_version(ver: str | None) -> str | None:
    if not ver:
        return None
    v = ver.strip().lstrip("vV")
    m = re.match(r"([0-9]+(?:\.[0-9]+){1,3})", v)
    return m.group(1) if m else v


def _parse_requirements(unit: ScanUnit) -> list[DependencyPackage]:
    pkgs: list[DependencyPackage] = []
    for idx, line in enumerate(unit.content.splitlines(), start=1):
        stripped = line.split("#", 1)[0].strip()
        if not stripped or stripped.startswith(("-", "git+", "http://", "https://")):
            continue
        m = _RE_REQ_LINE.match(stripped)
        if not m:
            continue
        name, op, ver = m.group(1), m.group(2), m.group(3)
        canon = _canonical_pkg(name)
        if not canon:
            continue
        pkgs.append(
            DependencyPackage(
                name=name,
                canonical_name=canon,
                version=_clean_version(ver) if ver else None,
                version_spec=f"{op or ''}{ver or ''}" or None,
                ecosystem="python",
                file=unit.rel_path,
                line=idx,
                environment=unit.environment,
            )
        )
    return pkgs


def _parse_pyproject(unit: ScanUnit) -> list[DependencyPackage]:
    pkgs: list[DependencyPackage] = []
    try:
        data = tomllib.loads(unit.content)
    except Exception:
        return pkgs
    deps: list[str] = list(data.get("project", {}).get("dependencies", []) or [])
    for opt_list in (data.get("project", {}).get("optional-dependencies", {}) or {}).values():
        if isinstance(opt_list, list):
            deps.extend(opt_list)
    poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}
    for dep_name, spec in poetry_deps.items():
        if isinstance(spec, str):
            deps.append(f"{dep_name}{spec.replace('^', '>=')}")
    lines = unit.content.splitlines()
    for dep in deps:
        m = _RE_REQ_LINE.match(dep.strip())
        if not m:
            continue
        name, op, ver = m.group(1), m.group(2), m.group(3)
        canon = _canonical_pkg(name)
        if not canon:
            continue
        line_no = 1
        for i, ln in enumerate(lines, start=1):
            if name.lower() in ln.lower():
                line_no = i
                break
        pkgs.append(
            DependencyPackage(
                name=name,
                canonical_name=canon,
                version=_clean_version(ver) if ver else None,
                version_spec=f"{op or ''}{ver or ''}" or None,
                ecosystem="python",
                file=unit.rel_path,
                line=line_no,
                environment=unit.environment,
            )
        )
    return pkgs


def _parse_toml_lock(unit: ScanUnit) -> list[DependencyPackage]:
    pkgs: list[DependencyPackage] = []
    try:
        data = tomllib.loads(unit.content)
    except Exception:
        return pkgs
    entries = data.get("package", []) or []
    lines = unit.content.splitlines()
    for pkg in entries:
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name", ""))
        canon = _canonical_pkg(name)
        if not canon:
            continue
        ver = _clean_version(str(pkg.get("version", "")))
        line_no = 1
        for i, ln in enumerate(lines, start=1):
            if f'"{name}"' in ln or f"'{name}'" in ln:
                line_no = i
                break
        pkgs.append(
            DependencyPackage(
                name=name,
                canonical_name=canon,
                version=ver,
                version_spec=f"=={ver}" if ver else None,
                ecosystem="python",
                file=unit.rel_path,
                line=line_no,
                environment=unit.environment,
            )
        )
    return pkgs


def _parse_go_mod(unit: ScanUnit) -> list[DependencyPackage]:
    pkgs: list[DependencyPackage] = []
    in_block = False
    for idx, line in enumerate(unit.content.splitlines(), start=1):
        clean = line.split("//", 1)[0].strip()
        if not clean:
            continue
        if clean.startswith("require (") or clean == "require(":
            in_block = True
            continue
        if in_block and clean == ")":
            in_block = False
            continue
        target_text = None
        if clean.startswith("require "):
            target_text = clean[len("require ") :].strip()
        elif in_block:
            target_text = clean
        if not target_text:
            continue
        m = _RE_GO_REQ.match(target_text)
        if not m:
            continue
        mod, ver = m.group(1), m.group(2)
        canon = _canonical_pkg(mod)
        if not canon:
            continue
        pkgs.append(
            DependencyPackage(
                name=mod,
                canonical_name=canon,
                version=_clean_version(ver),
                version_spec=f"v{ver}",
                ecosystem="go",
                file=unit.rel_path,
                line=idx,
                environment=unit.environment,
            )
        )
    return pkgs


def _parse_cmake(unit: ScanUnit) -> tuple[list[DependencyPackage], list[BuildFlagOccurrence]]:
    pkgs: list[DependencyPackage] = []
    flags: list[BuildFlagOccurrence] = []
    lines = unit.content.splitlines()
    for idx, line in enumerate(lines, start=1):
        clean = line.split("#", 1)[0]
        for m in _RE_CMAKE_FIND.finditer(clean):
            name, ver = m.group(1), m.group(2)
            canon = _canonical_pkg(name)
            if canon:
                pkgs.append(
                    DependencyPackage(
                        name=name,
                        canonical_name=canon,
                        version=_clean_version(ver),
                        version_spec=ver,
                        ecosystem="c",
                        file=unit.rel_path,
                        line=idx,
                        environment=unit.environment,
                    )
                )
        for m in _RE_CMAKE_SET_FLAG.finditer(clean):
            flags.append(
                BuildFlagOccurrence(
                    flag=m.group(1).upper(),
                    value=_norm_bool(m.group(2)),
                    file=unit.rel_path,
                    line=idx,
                    environment=unit.environment,
                    raw=line.strip(),
                )
            )
        for m in _RE_CMAKE_DASH_D.finditer(clean):
            flags.append(
                BuildFlagOccurrence(
                    flag=m.group(1).upper(),
                    value=_norm_bool(m.group(2)),
                    file=unit.rel_path,
                    line=idx,
                    environment=unit.environment,
                    raw=line.strip(),
                )
            )
    # Detect FetchContent_Declare(liboqs ... GIT_TAG 0.x.y)
    if "liboqs" in unit.content.lower() and not any(p.canonical_name == "liboqs" for p in pkgs):
        for idx, line in enumerate(lines, start=1):
            if m := _RE_CMAKE_FETCH.search(line):
                ver = _clean_version(m.group(1))
                pkgs.append(
                    DependencyPackage(
                        name="liboqs",
                        canonical_name="liboqs",
                        version=ver,
                        version_spec=f"v{ver}",
                        ecosystem="c",
                        file=unit.rel_path,
                        line=idx,
                        environment=unit.environment,
                    )
                )
                break
    return pkgs, flags


def _parse_pkg_config(unit: ScanUnit) -> list[DependencyPackage]:
    name = None
    ver = None
    ver_line = 1
    for idx, line in enumerate(unit.content.splitlines(), start=1):
        if m := _RE_PC_NAME.match(line):
            name = m.group(1).strip()
        elif m := _RE_PC_VER.match(line):
            ver = _clean_version(m.group(1))
            ver_line = idx
    if not name:
        name = Path(unit.rel_path).stem
    canon = _canonical_pkg(name)
    if not canon:
        return []
    return [
        DependencyPackage(
            name=name,
            canonical_name=canon,
            version=ver,
            version_spec=ver,
            ecosystem="c",
            file=unit.rel_path,
            line=ver_line,
            environment=unit.environment,
        )
    ]


def _parse_vcpkg(unit: ScanUnit) -> list[DependencyPackage]:
    pkgs: list[DependencyPackage] = []
    try:
        data = json.loads(unit.content)
    except Exception:
        return pkgs
    overrides = {
        str(o.get("name", "")).lower(): _clean_version(str(o.get("version", "") or o.get("version-semver", "")))
        for o in (data.get("overrides", []) or [])
        if isinstance(o, dict)
    }
    for dep in data.get("dependencies", []) or []:
        if isinstance(dep, str):
            name, ver = dep, overrides.get(dep.lower())
        elif isinstance(dep, dict):
            name = str(dep.get("name", ""))
            ver = _clean_version(str(dep.get("version>=", "") or "")) or overrides.get(name.lower())
        else:
            continue
        canon = _canonical_pkg(name)
        if canon:
            pkgs.append(
                DependencyPackage(
                    name=name,
                    canonical_name=canon,
                    version=ver,
                    version_spec=ver,
                    ecosystem="c",
                    file=unit.rel_path,
                    line=1,
                    environment=unit.environment,
                )
            )
    return pkgs


def _parse_conan(unit: ScanUnit) -> list[DependencyPackage]:
    pkgs: list[DependencyPackage] = []
    for idx, line in enumerate(unit.content.splitlines(), start=1):
        if m := _RE_CONAN_REQ.match(line.strip()):
            name, ver = m.group(1), _clean_version(m.group(2))
            canon = _canonical_pkg(name)
            if canon:
                pkgs.append(
                    DependencyPackage(
                        name=name,
                        canonical_name=canon,
                        version=ver,
                        version_spec=ver,
                        ecosystem="c",
                        file=unit.rel_path,
                        line=idx,
                        environment=unit.environment,
                    )
                )
    return pkgs


def _parse_vendored_oqs_header(unit: ScanUnit) -> tuple[list[DependencyPackage], list[BuildFlagOccurrence]]:
    pkgs: list[DependencyPackage] = []
    flags: list[BuildFlagOccurrence] = []
    for idx, line in enumerate(unit.content.splitlines(), start=1):
        if m := _RE_OQS_HEADER_VER.search(line):
            ver = _clean_version(m.group(1))
            pkgs.append(
                DependencyPackage(
                    name="liboqs",
                    canonical_name="liboqs",
                    version=ver,
                    version_spec=ver,
                    ecosystem="c",
                    file=unit.rel_path,
                    line=idx,
                    environment=unit.environment,
                    vendored=True,
                )
            )
        if m := _RE_OQS_HEADER_FLAG.search(line):
            flag_name = m.group(1).upper()
            if flag_name in (
                "OQS_DIST_BUILD",
                "OQS_ENABLE_TEST_CONSTANT_TIME",
                "OQS_ENABLE_KEM_KYBER",
                "OQS_ENABLE_SIG_DILITHIUM",
                "OQS_ENABLE_KEM_HQC",
                "OQS_ALLOW_UNSAFE_PROTOTYPING",
            ):
                flags.append(
                    BuildFlagOccurrence(
                        flag=flag_name,
                        value=_norm_bool(m.group(2)),
                        file=unit.rel_path,
                        line=idx,
                        environment=unit.environment,
                        raw=line.strip(),
                    )
                )
    return pkgs, flags


def resolve_dependencies_and_flags(
    units: list[ScanUnit],
) -> tuple[list[DependencyPackage], list[BuildFlagOccurrence]]:
    """Extract all cryptographic packages and build flags across discovered units."""
    pkgs: list[DependencyPackage] = []
    flags: list[BuildFlagOccurrence] = []

    for unit in units:
        name = Path(unit.rel_path).name
        lower = name.lower()
        if lower.startswith("requirements") and lower.endswith(".txt"):
            pkgs.extend(_parse_requirements(unit))
        elif lower == "pyproject.toml":
            pkgs.extend(_parse_pyproject(unit))
        elif lower in ("poetry.lock", "uv.lock"):
            pkgs.extend(_parse_toml_lock(unit))
        elif lower == "go.mod":
            pkgs.extend(_parse_go_mod(unit))
        elif unit.language == "cmake":
            cp, cf = _parse_cmake(unit)
            pkgs.extend(cp)
            flags.extend(cf)
        elif lower.endswith(".pc"):
            pkgs.extend(_parse_pkg_config(unit))
        elif lower == "vcpkg.json":
            pkgs.extend(_parse_vcpkg(unit))
        elif lower in ("conanfile.txt", "conanfile.py"):
            pkgs.extend(_parse_conan(unit))
        elif unit.language in ("c", "cpp") and ("OQS_VERSION_TEXT" in unit.content or lower == "oqsconfig.h"):
            hp, hf = _parse_vendored_oqs_header(unit)
            pkgs.extend(hp)
            flags.extend(hf)
        elif name == "VERSION" and "oqs" in unit.rel_path.lower():
            ver = _clean_version(unit.content.strip())
            if ver:
                pkgs.append(
                    DependencyPackage(
                        name="liboqs",
                        canonical_name="liboqs",
                        version=ver,
                        version_spec=ver,
                        ecosystem="c",
                        file=unit.rel_path,
                        line=1,
                        environment=unit.environment,
                        vendored=True,
                    )
                )

    pkgs.sort(key=lambda p: (p.file, p.line, p.canonical_name, p.version or ""))
    flags.sort(key=lambda f: (f.file, f.line, f.flag))
    return pkgs, flags
