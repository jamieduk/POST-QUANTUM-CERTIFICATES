"""Post-quantum certificate generation and verification.

The package wraps the NIST-standardized ML-DSA (FIPS 204) signature scheme
exposed by ``cryptography>=48`` and, when available in the installed build,
SLH-DSA (FIPS 205).  It produces a portable JSON certificate bundle that can be
used for prototyping PQC PKI flows before migrating to strict ASN.1/X.509
tooling.
"""

from __future__ import annotations

from .certs import (
    VerificationResult,
    create_certificate,
    create_self_signed,
    verify_chain,
)
from .keys import (
    available_algorithms,
    generate_keypair,
    inspect_key,
)

__all__ = [
    "VerificationResult",
    "available_algorithms",
    "create_certificate",
    "create_self_signed",
    "generate_keypair",
    "inspect_key",
    "verify_chain",
]

__version__ = "0.1.0"
