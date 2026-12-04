"""Post-quantum key generation, serialization, and inspection helpers.

Supported schemes:

* **ML-DSA** (FIPS 204) -- ML-DSA-44, ML-DSA-65, ML-DSA-87.
* **SLH-DSA** (FIPS 205) -- discovered dynamically when the installed
  ``cryptography`` build exposes ``...asymmetric.slhdsa``.

Private keys are stored as PKCS#8 (PEM or DER, optionally encrypted).
Public keys are stored as SubjectPublicKeyInfo (PEM/DER) and raw bytes are
available for the compact JSON certificate format.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from .errors import PqcKeyError, UnsupportedAlgorithmError

_MLDSA_NAMES = {
    "ML-DSA-44": "MLDSA44PrivateKey",
    "ML-DSA-65": "MLDSA65PrivateKey",
    "ML-DSA-87": "MLDSA87PrivateKey",
}


def _slhdsa_label(class_base: str) -> str:
    """Turn an SLH-DSA class base name into a human-readable algorithm label."""
    suffix = class_base[len("SlhDsa") :] if class_base.startswith("SlhDsa") else class_base
    return "SLH-DSA-" + suffix


def _build_registry() -> dict[str, type]:
    registry: dict[str, type] = {}
    for label, attr in _MLDSA_NAMES.items():
        registry[label] = getattr(mldsa, attr)

    try:
        slhdsa = importlib.import_module(
            "cryptography.hazmat.primitives.asymmetric.slhdsa"
        )
    except ImportError:
        slhdsa = None

    if slhdsa is not None:
        for attr in dir(slhdsa):
            if not attr.endswith("PrivateKey"):
                continue
            cls = getattr(slhdsa, attr)
            if isinstance(cls, type):
                registry[_slhdsa_label(attr[: -len("PrivateKey")])] = cls
    return registry


PRIVATE_KEY_REGISTRY: dict[str, type] = _build_registry()

# Reverse lookups used to identify loaded key objects.
_PRIVATE_BY_CLASS = {cls: label for label, cls in PRIVATE_KEY_REGISTRY.items()}


def _public_class_for(private_cls: type) -> type:
    name = private_cls.__name__.replace("PrivateKey", "PublicKey")
    module = importlib.import_module(private_cls.__module__)
    return getattr(module, name)


_PUBLIC_BY_CLASS = {
    _public_class_for(cls): label for label, cls in PRIVATE_KEY_REGISTRY.items()
}


def available_algorithms() -> list[str]:
    """Return the algorithm labels supported by the installed library."""
    return sorted(PRIVATE_KEY_REGISTRY)


def is_supported(algorithm: str) -> bool:
    """Return ``True`` if *algorithm* can be generated with this build."""
    return algorithm in PRIVATE_KEY_REGISTRY


def generate_keypair(algorithm: str) -> tuple[Any, Any]:
    """Generate a private/public keypair for *algorithm*.

    Returns a ``(private_key, public_key)`` tuple.
    """
    private_cls = PRIVATE_KEY_REGISTRY.get(algorithm)
    if private_cls is None:
        raise UnsupportedAlgorithmError(
            f"Algorithm {algorithm!r} is not supported. "
            f"Available: {', '.join(available_algorithms()) or 'none'}"
        )
    private_key = private_cls.generate()
    return private_key, private_key.public_key()


def algorithm_for_private_key(private_key: Any) -> str:
    """Return the algorithm label for a private key object."""
    for cls, label in _PRIVATE_BY_CLASS.items():
        if isinstance(private_key, cls):
            return label
    raise PqcKeyError(f"Unrecognized private key type: {type(private_key).__name__}")


def algorithm_for_public_key(public_key: Any) -> str:
    """Return the algorithm label for a public key object."""
    for cls, label in _PUBLIC_BY_CLASS.items():
        if isinstance(public_key, cls):
            return label
    raise PqcKeyError(f"Unrecognized public key type: {type(public_key).__name__}")


def save_private_key(
    private_key: Any,
    path: str | Path,
    password: bytes | None = None,
) -> Path:
    """Serialize *private_key* to a PKCS#8 PEM file.

    When *password* is supplied the key is encrypted with the best available
    algorithm.  Passphrases are never written to disk or logged.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    encryption: serialization.KeySerializationEncryption
    if password:
        encryption = serialization.BestAvailableEncryption(password)
    else:
        encryption = serialization.NoEncryption()
    try:
        data = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            encryption,
        )
    except (TypeError, ValueError) as exc:
        raise PqcKeyError(f"Could not serialize private key: {exc}") from exc
    path.write_bytes(data)
    return path


def load_private_key(path: str | Path, password: bytes | None = None) -> Any:
    """Load a private key from a PEM or DER file."""
    path = Path(path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise PqcKeyError(f"Could not read private key {path}: {exc}") from exc

    loaders = (
        serialization.load_pem_private_key,
        serialization.load_der_private_key,
    )
    last_error: Exception | None = None
    for loader in loaders:
        try:
            key = loader(data, password=password)
        except Exception as exc:  # cryptography raises several types here
            last_error = exc
            continue
        if algorithm_for_private_key_safe(key) is None:
            raise PqcKeyError(
                f"File {path} does not contain a supported post-quantum key"
            )
        return key
    raise PqcKeyError(f"Could not load private key {path}: {last_error}")


def algorithm_for_private_key_safe(private_key: Any) -> str | None:
    """Like :func:`algorithm_for_private_key` but returns ``None`` if unknown."""
    try:
        return algorithm_for_private_key(private_key)
    except PqcKeyError:
        return None


def save_public_key(public_key: Any, path: str | Path) -> Path:
    """Serialize *public_key* to a SubjectPublicKeyInfo PEM file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        data = public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except (TypeError, ValueError) as exc:
        raise PqcKeyError(f"Could not serialize public key: {exc}") from exc
    path.write_bytes(data)
    return path


def load_public_key(path: str | Path) -> Any:
    """Load a public key from a PEM or DER file."""
    path = Path(path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise PqcKeyError(f"Could not read public key {path}: {exc}") from exc
    last_error: Exception | None = None
    for loader in (
        serialization.load_pem_public_key,
        serialization.load_der_public_key,
    ):
        try:
            key = loader(data)
        except Exception as exc:
            last_error = exc
            continue
        if algorithm_for_public_key_safe(key) is None:
            raise PqcKeyError(
                f"File {path} does not contain a supported post-quantum key"
            )
        return key
    raise PqcKeyError(f"Could not load public key {path}: {last_error}")


def algorithm_for_public_key_safe(public_key: Any) -> str | None:
    """Like :func:`algorithm_for_public_key` but returns ``None`` if unknown."""
    try:
        return algorithm_for_public_key(public_key)
    except PqcKeyError:
        return None


def public_key_raw(public_key: Any) -> bytes:
    """Return the raw encoded public key bytes."""
    return public_key.public_bytes_raw()


def private_key_seed(private_key: Any) -> bytes:
    """Return the raw private-key seed bytes.

    For ML-DSA/SLH-DSA this is the short random seed (e.g. 32 bytes for
    ML-DSA) that expands into the full private key, not the full expanded key.
    """
    return private_key.private_bytes_raw()


def load_public_key_raw(data: bytes, algorithm: str) -> Any:
    """Reconstruct a public key from raw bytes for *algorithm*."""
    private_cls = PRIVATE_KEY_REGISTRY.get(algorithm)
    if private_cls is None:
        raise UnsupportedAlgorithmError(f"Algorithm {algorithm!r} is not supported")
    public_cls = _public_class_for(private_cls)
    try:
        return public_cls.from_public_bytes(data)
    except (TypeError, ValueError) as exc:
        raise PqcKeyError(f"Could not load raw public key: {exc}") from exc


def sign(private_key: Any, data: bytes) -> bytes:
    """Sign *data* with *private_key*."""
    return private_key.sign(data)


def verify(public_key: Any, signature: bytes, data: bytes) -> bool:
    """Verify *signature* over *data*; returns ``True``/``False`` (never raises)."""
    try:
        public_key.verify(signature, data)
        return True
    except InvalidSignature:
        return False


@dataclass(frozen=True)
class KeyInfo:
    """Observable size information for a keypair."""

    algorithm: str
    public_key_bytes: int
    private_seed_bytes: int
    sample_signature_bytes: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "public_key_bytes": self.public_key_bytes,
            "private_seed_bytes": self.private_seed_bytes,
            "sample_signature_bytes": self.sample_signature_bytes,
        }


def inspect_key(private_key: Any) -> KeyInfo:
    """Return size information for *private_key* and its matching public key.

    A probe signature is produced to report the signature size.  ML-DSA is
    randomized, but the signature length is fixed for a given parameter set.
    """
    algorithm = algorithm_for_private_key(private_key)
    public_key = private_key.public_key()
    sample_signature = private_key.sign(b"pqc-certs-key-size-probe")
    return KeyInfo(
        algorithm=algorithm,
        public_key_bytes=len(public_key.public_bytes_raw()),
        private_seed_bytes=len(private_key.private_bytes_raw()),
        sample_signature_bytes=len(sample_signature),
    )
