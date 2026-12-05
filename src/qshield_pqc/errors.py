"""Public exception hierarchy for QShield-PQC."""

from __future__ import annotations


class QShieldError(Exception):
    """Base exception for all QShield-PQC errors."""


class ConfigurationError(QShieldError):
    """Raised when CLI options, paths, dates, or policy files are invalid."""


class ValidationError(QShieldError):
    """Raised when an emitted or input artifact fails schema validation."""


class ProvenanceError(QShieldError):
    """Raised when cryptographic signing or verification fails unexpectedly."""


class ProfileMismatchError(ProvenanceError):
    """Raised when a key or envelope violates the requested signing profile."""


__all__ = [
    "ConfigurationError",
    "ProfileMismatchError",
    "ProvenanceError",
    "QShieldError",
    "ValidationError",
]
