"""Repository discovery, annotation parsing, and lockfile/build resolvers."""

from qshield_pqc._internal.collect.discovery import (
    DiscoveryResult,
    discover_units,
    load_build_configs,
    parse_annotations,
)
from qshield_pqc._internal.collect.lockfiles import resolve_dependencies_and_flags

__all__ = [
    "DiscoveryResult",
    "discover_units",
    "load_build_configs",
    "parse_annotations",
    "resolve_dependencies_and_flags",
]
