"""Custom exception hierarchy for :mod:`pqc_certs`.

Using dedicated exception types (instead of bare ``Exception``) lets callers
distinguish recoverable user errors from programming errors.
"""

from __future__ import annotations


class PqcError(Exception):
    """Base class for all project-specific errors."""


class UnsupportedAlgorithmError(PqcError):
    """Raised when a requested PQC algorithm is unavailable in this build."""


class PqcKeyError(PqcError):
    """Raised for key generation, loading, or serialization problems."""


class CertificateError(PqcError):
    """Raised for certificate creation or parsing problems."""


class VerificationError(CertificateError):
    """Raised when a certificate or chain fails verification."""


class BackupError(PqcError):
    """Raised for backup or restore failures."""
