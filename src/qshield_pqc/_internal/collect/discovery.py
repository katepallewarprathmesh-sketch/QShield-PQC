"""File discovery, git-diff filtering, environment tagging, and annotation parsing."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from qshield_pqc.models import (
    BuildConfig,
    Diagnostic,
    Environment,
    Language,
    ScanUnit,
    SourceAnnotation,
)

EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "env",
        "dist",
        "build",
        "out",
        "target",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        ".next",
        ".cache",
        ".arena",
        "coverage",
    }
)

TEST_DIR_NAMES = frozenset(
    {"test", "tests", "__tests__", "spec", "specs", "fixtures", "examples", "benchmarks", "testdata"}
)

LOCKFILE_NAMES = frozenset(
    {
        "pyproject.toml",
        "poetry.lock",
        "uv.lock",
        "go.mod",
        "go.sum",
        "vcpkg.json",
        "conanfile.txt",
        "conanfile.py",
        "oqsconfig.h",
        "VERSION",
    }
)

_RE_MIGRATE = re.compile(r"qshield:migrate\b(?P<body>[^\n*]*)", re.IGNORECASE)
_RE_LEGACY = re.compile(r"qshield:legacy-use\b(?P<body>[^\n*]*)", re.IGNORECASE)
_RE_BUDGET = re.compile(r"qshield:budget\b(?P<body>[^\n*]*)", re.IGNORECASE)
_RE_AGILITY = re.compile(r"qshield:agility-provider\b(?P<body>[^\n*]*)", re.IGNORECASE)
_RE_KV = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)=("([^"]*)"|\'([^\']*)\'|([^\s,;]+))')
_RE_COMMENT_PREFIX = re.compile(r"^\s*(?:#|//|/\*|\*)")
_RE_INLINE_COMMENT = re.compile(r"(?:#|//|/\*).*?qshield:", re.IGNORECASE)
_RE_SAFE_GIT_REF = re.compile(r"^[A-Za-z0-9._/^~@{}-]+$")


def _is_comment_annotation(line: str) -> bool:
    """Ensure annotations appear inside comments, never inside executable string literals."""
    if _RE_COMMENT_PREFIX.match(line):
        return True
    idx = line.lower().find("qshield:")
    if idx <= 0:
        return False
    prefix = line[:idx]
    # Reject lines where qshield: is quoted without a preceding comment marker
    for marker in ("#", "//", "/*"):
        mpos = prefix.rfind(marker)
        if mpos != -1:
            before = prefix[:mpos]
            if before.count('"') % 2 == 0 and before.count("'") % 2 == 0:
                return True
    return False


def _parse_kv(body: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for m in _RE_KV.finditer(body):
        key = m.group(1).lower()
        val = m.group(3) if m.group(3) is not None else (m.group(4) if m.group(4) is not None else m.group(5))
        out[key] = val.strip()
    return out


def parse_annotations(content: str) -> list[SourceAnnotation]:
    """Parse qshield:migrate, qshield:legacy-use, qshield:budget, and qshield:agility-provider."""
    annotations: list[SourceAnnotation] = []
    for idx, line in enumerate(content.splitlines(), start=1):
        if "qshield:" not in line.lower() or not _is_comment_annotation(line):
            continue
        raw = line.strip()
        if m := _RE_MIGRATE.search(line):
            kv = _parse_kv(m.group("body"))
            due = kv.get("due")
            if due and not re.match(r"^\d{4}-\d{2}-\d{2}$", due):
                due = None
            annotations.append(
                SourceAnnotation(
                    kind="migrate",
                    line=idx,
                    target=kv.get("target"),
                    due=due,
                    ticket=kv.get("ticket"),
                    owner=kv.get("owner"),
                    raw=raw,
                )
            )
        elif m := _RE_LEGACY.search(line):
            kv = _parse_kv(m.group("body"))
            annotations.append(
                SourceAnnotation(
                    kind="legacy-use",
                    line=idx,
                    reason=kv.get("reason") or "legacy-use waiver",
                    ticket=kv.get("ticket"),
                    raw=raw,
                )
            )
        elif m := _RE_BUDGET.search(line):
            kv = _parse_kv(m.group("body"))
            budgets: dict[str, int] = {}
            for k in ("max_sig_bytes", "max_pk_bytes", "max_ct_bytes", "max_sk_bytes"):
                if k in kv and kv[k].isdigit() and int(kv[k]) > 0:
                    budgets[k] = int(kv[k])
            if budgets:
                annotations.append(SourceAnnotation(kind="budget", line=idx, budgets=budgets, raw=raw))
        elif m := _RE_AGILITY.search(line):
            kv = _parse_kv(m.group("body"))
            annotations.append(
                SourceAnnotation(
                    kind="agility-provider",
                    line=idx,
                    interface=kv.get("interface") or "declared",
                    raw=raw,
                )
            )
    return annotations


def classify_language(path: Path) -> Language | None:
    name = path.name
    lower = name.lower()
    if lower == "cmakelists.txt" or lower.endswith(".cmake"):
        return "cmake"
    if lower.startswith("requirements") and lower.endswith(".txt"):
        return "lockfile"
    if name in LOCKFILE_NAMES or lower.endswith(".pc"):
        if lower == "oqsconfig.h":
            return "c"
        return "lockfile"
    if lower in ("qshield-build.json", "compile_commands.json"):
        return "config"
    suffix = path.suffix.lower()
    if suffix == ".py":
        return "python"
    if suffix == ".go":
        return "go"
    if suffix in (".c", ".h"):
        return "c"
    if suffix in (".cc", ".cpp", ".cxx", ".hpp", ".hh"):
        return "cpp"
    return None


def is_lockfile_or_build(path: Path) -> bool:
    name = path.name
    lower = name.lower()
    return (
        lower == "cmakelists.txt"
        or lower.endswith(".cmake")
        or lower.endswith(".pc")
        or (lower.startswith("requirements") and lower.endswith(".txt"))
        or name in LOCKFILE_NAMES
        or lower in ("qshield-build.json", "compile_commands.json")
    )


def infer_environment(rel_path: str, default_env: Environment, auto_env: bool) -> Environment:
    if not auto_env:
        return default_env
    parts = Path(rel_path).parts
    lower_parts = {p.lower() for p in parts[:-1]}
    if lower_parts & TEST_DIR_NAMES:
        return "test"
    fname = parts[-1].lower() if parts else ""
    if fname.startswith("test_") or fname.endswith("_test.py") or fname.endswith("_test.go") or fname.endswith("_test.c"):
        return "test"
    return default_env


def _is_excluded(rel_path: str, excludes: list[str]) -> bool:
    for pattern in excludes:
        if fnmatch.fnmatch(rel_path, pattern) or fnmatch.fnmatch(Path(rel_path).name, pattern):
            return True
    return False


def _git_changed_files(root: Path, diff_base: str) -> set[str]:
    if not diff_base or diff_base.startswith("-") or not _RE_SAFE_GIT_REF.fullmatch(diff_base) or ".." in diff_base.replace("...", ""):
        raise ValueError(f"Invalid git diff ref: '{diff_base}'")
    proc = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=ACMR", diff_base, "--"],
        cwd=str(root),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(f"git diff failed ({proc.returncode}): {proc.stderr.strip()}")
    return {line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()}


def _is_binary(raw: bytes) -> bool:
    return b"\x00" in raw[:8192]


@dataclass
class DiscoveryResult:
    units: list[ScanUnit] = field(default_factory=list)
    skipped_count: int = 0
    diagnostics: list[Diagnostic] = field(default_factory=list)
    build_configs: list[BuildConfig] = field(default_factory=list)


def load_build_configs(root: Path, units: list[ScanUnit]) -> list[BuildConfig]:
    """Load optional qshield-build.json or compile_commands.json entries."""
    configs: list[BuildConfig] = []
    for unit in units:
        fname = Path(unit.rel_path).name.lower()
        if fname == "qshield-build.json":
            try:
                data = json.loads(unit.content)
                entries = data if isinstance(data, list) else [data]
                for entry in entries:
                    if isinstance(entry, dict):
                        configs.append(
                            BuildConfig(
                                library=entry.get("library"),
                                library_version=entry.get("library_version"),
                                compiler=entry.get("compiler"),
                                compiler_version=entry.get("compiler_version"),
                                arch=entry.get("arch", "x86_64"),
                                flags=list(entry.get("flags", [])),
                                units=list(entry.get("units", [])),
                                source_file=unit.rel_path,
                            )
                        )
            except Exception:
                continue
        elif fname == "compile_commands.json":
            try:
                data = json.loads(unit.content)
                if isinstance(data, list):
                    for item in data:
                        if not isinstance(item, dict):
                            continue
                        cmd = item.get("command", "")
                        tokens = item.get("arguments") or cmd.split()
                        if not tokens:
                            continue
                        comp_bin = Path(tokens[0]).name.lower()
                        compiler = "clang" if "clang" in comp_bin else ("gcc" if "gcc" in comp_bin or comp_bin == "cc" else comp_bin)
                        flags = [t for t in tokens[1:] if t.startswith("-")]
                        file_ref = str(item.get("file", ""))
                        if file_ref:
                            try:
                                file_ref = Path(file_ref).resolve().relative_to(root.resolve()).as_posix()
                            except Exception:
                                file_ref = Path(file_ref).name
                        configs.append(
                            BuildConfig(
                                compiler=compiler,
                                flags=flags,
                                units=[file_ref] if file_ref else [],
                                source_file=unit.rel_path,
                            )
                        )
            except Exception:
                continue
    return configs


def discover_units(
    target: Path,
    *,
    default_env: Environment = "production",
    auto_env: bool = True,
    max_file_bytes: int = 2_097_152,
    excludes: list[str] | None = None,
    diff_base: str | None = None,
) -> DiscoveryResult:
    """Discover and normalize supported files into ScanUnit objects (canonically sorted)."""
    result = DiscoveryResult()
    excludes = list(excludes or [])
    target = target.resolve()

    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")

    candidate_files: list[tuple[Path, str]] = []
    if target.is_file():
        root = target.parent
        candidate_files.append((target, target.name))
    else:
        root = target
        changed: set[str] | None = None
        if diff_base:
            changed = _git_changed_files(root, diff_base)
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in EXCLUDED_DIRS and not (Path(dirpath) / d).is_symlink()
            )
            for fn in sorted(filenames):
                fp = Path(dirpath) / fn
                if fp.is_symlink():
                    try:
                        resolved_fp = fp.resolve(strict=True)
                        resolved_fp.relative_to(root)
                    except (OSError, ValueError):
                        result.skipped_count += 1
                        continue
                rel = fp.relative_to(root).as_posix()
                if _is_excluded(rel, excludes):
                    continue
                if changed is not None and rel not in changed and not is_lockfile_or_build(fp):
                    continue
                candidate_files.append((fp, rel))

    for fp, rel in sorted(candidate_files, key=lambda x: x[1]):
        lang = classify_language(fp)
        if lang is None:
            continue
        try:
            size = fp.stat().st_size
        except OSError as exc:
            result.skipped_count += 1
            result.diagnostics.append(Diagnostic(level="warning", file=rel, message=f"stat failed: {exc}"))
            continue
        if size > max_file_bytes:
            result.skipped_count += 1
            result.diagnostics.append(
                Diagnostic(
                    level="info",
                    file=rel,
                    message=f"Skipped file exceeding max_file_bytes ({size} > {max_file_bytes})",
                )
            )
            continue
        try:
            raw = fp.read_bytes()
        except OSError as exc:
            result.skipped_count += 1
            result.diagnostics.append(Diagnostic(level="warning", file=rel, message=f"read failed: {exc}"))
            continue
        if _is_binary(raw):
            result.skipped_count += 1
            result.diagnostics.append(Diagnostic(level="info", file=rel, message="Skipped binary file"))
            continue

        content = raw.decode("utf-8", errors="replace")
        digest = hashlib.sha256(raw).hexdigest()
        env = infer_environment(rel, default_env, auto_env)
        annotations = parse_annotations(content) if lang in ("python", "go", "c", "cpp") else []
        unit_id = hashlib.sha256(f"{rel}:{digest}".encode("utf-8")).hexdigest()[:16]
        result.units.append(
            ScanUnit(
                unit_id=unit_id,
                rel_path=rel,
                language=lang,
                environment=env,
                content_sha256=digest,
                size_bytes=len(raw),
                content=content,
                annotations=annotations,
            )
        )

    result.build_configs = load_build_configs(root, result.units)
    # Attach compiler/flag hints directly onto matching C/C++ ScanUnits
    for cfg in result.build_configs:
        for unit in result.units:
            if unit.language not in ("c", "cpp"):
                continue
            if not cfg.units or unit.rel_path in cfg.units or Path(unit.rel_path).name in cfg.units:
                if cfg.compiler and not unit.compiler:
                    unit.compiler = cfg.compiler
                if cfg.compiler_version and not unit.compiler_version:
                    unit.compiler_version = cfg.compiler_version
                if cfg.flags and not unit.build_flags:
                    unit.build_flags = list(cfg.flags)

    return result
