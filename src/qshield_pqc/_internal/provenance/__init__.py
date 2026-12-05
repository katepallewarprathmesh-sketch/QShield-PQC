"""Post-quantum DSSE provenance signing, SLH-DSA root anchoring, and snapshot chain."""

from qshield_pqc._internal.provenance.dsse import (
    CBOM_PAYLOAD_TYPE,
    KEY_ATTESTATION_PAYLOAD_TYPE,
    PROFILE_ALGORITHMS,
    VerificationResult,
    dsse_pae,
    generate_key_bundle,
    sign_cbom,
    verify_envelope,
)

__all__ = [
    "CBOM_PAYLOAD_TYPE",
    "KEY_ATTESTATION_PAYLOAD_TYPE",
    "PROFILE_ALGORITHMS",
    "VerificationResult",
    "dsse_pae",
    "generate_key_bundle",
    "sign_cbom",
    "verify_envelope",
]
