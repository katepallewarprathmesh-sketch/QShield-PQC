"""Internal constants and bundled package data locators."""

from __future__ import annotations

from pathlib import Path

__version__ = "0.1.0"
DETECTOR_VERSION = "0.1.0"
DISCLAIMER = (
    "Automated static & compiler-artifact detection only — "
    "not formal verification or FIPS 140-3 module validation."
)

EXIT_OK = 0
EXIT_GATE_FAIL = 1
EXIT_PROFILE_MISMATCH = 2
EXIT_CONFIG_ERROR = 3
EXIT_RUNTIME_ERROR = 4

_DATA_ROOT = Path(__file__).resolve().parent.parent / "data"


def schemas_dir() -> Path:
    return _DATA_ROOT / "schemas"


def policies_dir() -> Path:
    return _DATA_ROOT / "policies"


def advisories_path() -> Path:
    return _DATA_ROOT / "advisories" / "advisories.yaml"


def corpus_manifest_path() -> Path:
    return Path.cwd() / "corpus" / "manifest.yaml"
