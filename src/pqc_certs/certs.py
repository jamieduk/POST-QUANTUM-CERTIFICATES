"""Post-quantum certificate bundles, chains, and a small CA store.

Certificates are portable JSON objects rather than ASN.1/X.509 structures::

    {
      "format": "pqc-certificate",
      "format_version": 1,
      "tbs": { ...to-be-signed fields... },
      "signature": { "algorithm": "...", "value_b64": "...", "bytes_len": N }
    }

The issuer signs the canonical JSON encoding of ``tbs`` (sorted keys, compact
separators).  This mirrors the X.509 idea of a signed TBSCertificate while
remaining easy to inspect and verify.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .errors import CertificateError, VerificationError
from .keys import (
    algorithm_for_private_key,
    algorithm_for_public_key,
    generate_keypair,
    load_private_key,
    load_public_key_raw,
    public_key_raw,
    save_private_key,
    save_public_key,
    verify as verify_signature_bool,
)

FORMAT_NAME = "pqc-certificate"
FORMAT_VERSION = 1

_DN_FIELDS = ("CN", "O", "OU", "C", "ST", "L", "emailAddress")

_CA_KEY_USAGE = ["keyCertSign", "cRLSign", "digitalSignature"]
_LEAF_KEY_USAGE = ["digitalSignature"]


def utcnow() -> _dt.datetime:
    """Return the current time as a timezone-aware UTC datetime."""
    return _dt.datetime.now(_dt.timezone.utc)


def _iso(value: _dt.datetime) -> str:
    return value.astimezone(_dt.timezone.utc).replace(microsecond=0).isoformat()


def _as_utc(value: _dt.datetime) -> _dt.datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=_dt.timezone.utc)
    return value.astimezone(_dt.timezone.utc)


def _parse_time(value: str) -> _dt.datetime:
    return _as_utc(_dt.datetime.fromisoformat(value))


def normalize_dn(dn: dict[str, str]) -> dict[str, str]:
    """Validate and normalize a distinguished name mapping."""
    if not isinstance(dn, dict) or not dn:
        raise CertificateError("Distinguished name must be a non-empty mapping")
    normalized: dict[str, str] = {}
    for key, value in dn.items():
        if key not in _DN_FIELDS:
            raise CertificateError(
                f"Unsupported DN field {key!r}; allowed: {', '.join(_DN_FIELDS)}"
            )
        if not isinstance(value, str) or not value.strip():
            raise CertificateError(f"DN field {key!r} must be a non-empty string")
        normalized[key] = value.strip()
    if "CN" not in normalized:
        raise CertificateError("Distinguished name requires a 'CN' field")
    return normalized


def dn_to_string(dn: dict[str, str]) -> str:
    """Render a DN as ``CN=..., O=...`` for display."""
    order = [k for k in _DN_FIELDS if k in dn]
    return ", ".join(f"{k}={dn[k]}" for k in order)


def generate_serial() -> str:
    """Generate a random 128-bit certificate serial number (hex)."""
    return secrets.token_hex(16).upper()


def canonical_bytes(tbs: dict[str, Any]) -> bytes:
    """Deterministic JSON encoding used as the signed payload."""
    return json.dumps(tbs, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass(frozen=True)
class VerificationResult:
    """Outcome of a certificate or chain verification."""

    valid: bool
    errors: list[str] = field(default_factory=list)

    def raise_for_errors(self) -> None:
        if not self.valid:
            raise VerificationError("; ".join(self.errors) or "verification failed")


def _public_key_from_tbs(tbs: dict[str, Any]) -> Any:
    algorithm = tbs.get("public_key_algorithm")
    encoded = tbs.get("public_key_b64")
    if not algorithm or not encoded:
        raise CertificateError("Certificate is missing public key fields")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError) as exc:
        raise CertificateError("Certificate public key is not valid base64") from exc
    return load_public_key_raw(raw, algorithm)


def certificate_public_key(cert: dict[str, Any]) -> Any:
    """Return the subject public key embedded in a certificate bundle."""
    return _public_key_from_tbs(_tbs(cert))


def _tbs(cert: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(cert, dict) or "tbs" not in cert or "signature" not in cert:
        raise CertificateError("Not a PQC certificate bundle")
    if cert.get("format") not in (None, FORMAT_NAME):
        raise CertificateError(f"Unexpected certificate format {cert.get('format')!r}")
    tbs = cert["tbs"]
    if not isinstance(tbs, dict):
        raise CertificateError("Certificate 'tbs' must be an object")
    return tbs


def create_certificate(
    subject_dn: dict[str, str],
    subject_public_key: Any,
    issuer_private_key: Any,
    issuer_dn: dict[str, str],
    *,
    validity_days: int = 365,
    is_ca: bool = False,
    path_length: int | None = None,
    key_usage: Iterable[str] | None = None,
    serial: str | None = None,
    extensions: dict[str, Any] | None = None,
    not_before: _dt.datetime | None = None,
    not_after: _dt.datetime | None = None,
) -> dict[str, Any]:
    """Create a signed PQC certificate bundle.

    The *issuer_private_key* signs the certificate.  For a self-signed
    certificate pass the subject's own private key as the issuer key and the
    subject DN as the issuer DN.
    """
    if validity_days <= 0 and not_after is None:
        raise CertificateError("validity_days must be positive")

    subject_dn = normalize_dn(subject_dn)
    issuer_dn = normalize_dn(issuer_dn)

    start = not_before or utcnow()
    end = not_after or (start + _dt.timedelta(days=validity_days))
    if end <= start:
        raise CertificateError("Certificate expiry must be after its start time")

    subject_algorithm = algorithm_for_public_key(subject_public_key)
    issuer_algorithm = algorithm_for_private_key(issuer_private_key)

    raw_public = public_key_raw(subject_public_key)
    usage = sorted(set(key_usage if key_usage is not None else (
        _CA_KEY_USAGE if is_ca else _LEAF_KEY_USAGE
    )))
    if is_ca and path_length is not None and path_length < 0:
        raise CertificateError("path_length cannot be negative")

    tbs: dict[str, Any] = {
        "version": FORMAT_VERSION,
        "serial": (serial or generate_serial()).upper(),
        "subject": subject_dn,
        "issuer": issuer_dn,
        "not_before": _iso(start),
        "not_after": _iso(end),
        "public_key_algorithm": subject_algorithm,
        "public_key_b64": base64.b64encode(raw_public).decode("ascii"),
        "public_key_sha256": hashlib.sha256(raw_public).hexdigest(),
        "is_ca": bool(is_ca),
        "path_length": path_length,
        "key_usage": usage,
        "extensions": extensions or {},
    }

    signature = issuer_private_key.sign(canonical_bytes(tbs))
    return {
        "format": FORMAT_NAME,
        "format_version": FORMAT_VERSION,
        "tbs": tbs,
        "signature": {
            "algorithm": issuer_algorithm,
            "value_b64": base64.b64encode(signature).decode("ascii"),
            "bytes_len": len(signature),
        },
    }


def create_self_signed(
    subject_dn: dict[str, str],
    private_key: Any,
    *,
    validity_days: int = 3650,
    is_ca: bool = True,
    path_length: int | None = 1,
    key_usage: Iterable[str] | None = None,
    extensions: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a self-signed certificate (typically a root CA)."""
    dn = normalize_dn(subject_dn)
    return create_certificate(
        subject_dn=dn,
        subject_public_key=private_key.public_key(),
        issuer_private_key=private_key,
        issuer_dn=dn,
        validity_days=validity_days,
        is_ca=is_ca,
        path_length=path_length,
        key_usage=key_usage,
        extensions=extensions,
    )


def verify_certificate_signature(
    cert: dict[str, Any], issuer_public_key: Any
) -> VerificationResult:
    """Verify a certificate's signature with the issuer's public key."""
    errors: list[str] = []
    tbs = _tbs(cert)
    signature_block = cert["signature"]
    try:
        signature = base64.b64decode(signature_block["value_b64"], validate=True)
    except (KeyError, ValueError, TypeError):
        return VerificationResult(False, ["Signature value is missing or invalid base64"])

    expected_algorithm = algorithm_for_public_key(issuer_public_key)
    signed_algorithm = signature_block.get("algorithm")
    if signed_algorithm and signed_algorithm != expected_algorithm:
        errors.append(
            f"Signature algorithm {signed_algorithm!r} does not match issuer key "
            f"algorithm {expected_algorithm!r}"
        )
    if not verify_signature_bool(issuer_public_key, signature, canonical_bytes(tbs)):
        errors.append("Signature verification failed")
    return VerificationResult(not errors, errors)


def is_expired(cert: dict[str, Any], at_time: _dt.datetime | None = None) -> bool:
    """Return ``True`` if *cert* is outside its validity window at *at_time*."""
    tbs = _tbs(cert)
    moment = _as_utc(at_time) if at_time else utcnow()
    return not (_parse_time(tbs["not_before"]) <= moment <= _parse_time(tbs["not_after"]))


def _check_path_lengths(chain: list[dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    for index in range(1, len(chain)):
        issuer_tbs = _tbs(chain[index])
        limit = issuer_tbs.get("path_length")
        if limit is None:
            continue
        subordinate_cas = sum(1 for lower in chain[:index] if _tbs(lower).get("is_ca"))
        if subordinate_cas > limit:
            errors.append(
                f"Issuer {dn_to_string(issuer_tbs['subject'])} path_length {limit} "
                f"exceeded by {subordinate_cas} subordinate CA certificate(s)"
            )
    return errors


def verify_chain(
    chain: list[dict[str, Any]],
    *,
    at_time: _dt.datetime | None = None,
    revoked_serials: Iterable[str] | None = None,
) -> VerificationResult:
    """Verify an ordered chain ``[leaf, ..., root]``.

    Checks signatures, issuer/subject linking, CA flags, path-length
    constraints, validity windows, self-signed roots, and revocation.
    """
    errors: list[str] = []
    if not chain:
        return VerificationResult(False, ["Empty certificate chain"])

    moment = _as_utc(at_time) if at_time else utcnow()
    revoked = {serial.upper() for serial in (revoked_serials or [])}

    for cert in chain:
        try:
            _tbs(cert)
        except CertificateError as exc:
            return VerificationResult(False, [str(exc)])

    for index, cert in enumerate(chain):
        tbs = _tbs(cert)
        label = dn_to_string(tbs.get("subject", {"CN": "?"}))

        if tbs.get("serial", "").upper() in revoked:
            errors.append(f"Certificate {label} (serial {tbs.get('serial')}) is revoked")

        try:
            if not (
                _parse_time(tbs["not_before"]) <= moment <= _parse_time(tbs["not_after"])
            ):
                errors.append(
                    f"Certificate {label} is not valid at {_iso(moment)} "
                    f"(window {tbs['not_before']} .. {tbs['not_after']})"
                )
        except (KeyError, ValueError) as exc:
            errors.append(f"Certificate {label} has malformed validity dates: {exc}")

        is_last = index == len(chain) - 1
        if not is_last:
            issuer_cert = chain[index + 1]
            issuer_tbs = _tbs(issuer_cert)
            if not issuer_tbs.get("is_ca"):
                errors.append(
                    f"Issuer {dn_to_string(issuer_tbs['subject'])} is not a CA certificate"
                )
            if tbs.get("issuer") != issuer_tbs.get("subject"):
                errors.append(
                    f"Issuer name mismatch for {label}: "
                    f"{dn_to_string(tbs.get('issuer', {}))} != "
                    f"{dn_to_string(issuer_tbs.get('subject', {}))}"
                )
            try:
                issuer_public = certificate_public_key(issuer_cert)
            except CertificateError as exc:
                errors.append(f"Could not read issuer public key: {exc}")
            else:
                result = verify_certificate_signature(cert, issuer_public)
                errors.extend(f"{label}: {message}" for message in result.errors)
        else:
            if tbs.get("subject") != tbs.get("issuer"):
                errors.append(f"Root certificate {label} is not self-signed")
            try:
                own_public = certificate_public_key(cert)
            except CertificateError as exc:
                errors.append(f"Could not read root public key: {exc}")
            else:
                result = verify_certificate_signature(cert, own_public)
                errors.extend(f"{label}: {message}" for message in result.errors)

    errors.extend(_check_path_lengths(chain))
    return VerificationResult(not errors, errors)


def save_certificate(cert: dict[str, Any], path: str | Path) -> Path:
    """Write a certificate bundle to a JSON file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(cert, indent=2), encoding="utf-8")
    return path


def load_certificate(path: str | Path) -> dict[str, Any]:
    """Read and validate a certificate bundle from a JSON file."""
    path = Path(path)
    try:
        cert = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CertificateError(f"Could not read certificate {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise CertificateError(f"Certificate {path} is not valid JSON: {exc}") from exc
    _tbs(cert)
    return cert


def _slug(text: str) -> str:
    safe = "".join(ch if ch.isalnum() or ch in "-._" else "-" for ch in text)
    return safe.strip("-._") or "cert"


class PkiStore:
    """A small on-disk PKI with root, intermediate, and leaf certificates.

    Layout::

        <root>/
            root/root.cert.json
            root/root.key.pem
            root/root.pub.pem
            intermediate/intermediate.cert.json
            intermediate/intermediate.key.pem
            leaf/<name>.cert.json
            leaf/<name>.key.pem
            revoked.json
    """

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.revoked_path = self.root / "revoked.json"

    # -- path helpers -------------------------------------------------
    def _kind_dir(self, kind: str) -> Path:
        return self.root / kind

    def _cert_path(self, kind: str, name: str) -> Path:
        return self._kind_dir(kind) / f"{_slug(name)}.cert.json"

    def _key_path(self, kind: str, name: str) -> Path:
        return self._kind_dir(kind) / f"{_slug(name)}.key.pem"

    def root_cert_path(self) -> Path:
        return self._cert_path("root", "root")

    def root_key_path(self) -> Path:
        return self._key_path("root", "root")

    def root_pub_path(self) -> Path:
        return self._kind_dir("root") / "root.pub.pem"

    def intermediate_cert_path(self) -> Path:
        return self._cert_path("intermediate", "intermediate")

    def intermediate_key_path(self) -> Path:
        return self._key_path("intermediate", "intermediate")

    # -- CA creation --------------------------------------------------
    def init_root_ca(
        self,
        common_name: str,
        *,
        algorithm: str = "ML-DSA-65",
        organization: str = "",
        validity_days: int = 3650,
        path_length: int | None = 1,
        password: bytes | None = None,
    ) -> dict[str, Any]:
        """Create (or replace) the self-signed root CA."""
        if self.root_cert_path().exists():
            raise CertificateError(
                f"A root CA already exists at {self.root_cert_path()}; "
                "remove it or choose a different store"
            )
        dn = {"CN": common_name}
        if organization:
            dn["O"] = organization
        private_key, _public_key = generate_keypair(algorithm)
        cert = create_self_signed(
            dn,
            private_key,
            validity_days=validity_days,
            is_ca=True,
            path_length=path_length,
        )
        save_certificate(cert, self.root_cert_path())
        save_private_key(private_key, self.root_key_path(), password)
        save_public_key(private_key.public_key(), self.root_pub_path())
        return cert

    def init_intermediate(
        self,
        common_name: str,
        *,
        algorithm: str = "ML-DSA-65",
        organization: str = "",
        validity_days: int = 1825,
        path_length: int | None = 0,
        root_password: bytes | None = None,
        password: bytes | None = None,
    ) -> dict[str, Any]:
        """Create an intermediate CA signed by the existing root CA."""
        root_cert = load_certificate(self.root_cert_path())
        root_key = load_private_key(self.root_key_path(), root_password)

        dn = {"CN": common_name}
        if organization:
            dn["O"] = organization
        private_key, _public_key = generate_keypair(algorithm)
        cert = create_certificate(
            subject_dn=dn,
            subject_public_key=private_key.public_key(),
            issuer_private_key=root_key,
            issuer_dn=root_cert["tbs"]["subject"],
            validity_days=validity_days,
            is_ca=True,
            path_length=path_length,
        )
        save_certificate(cert, self.intermediate_cert_path())
        save_private_key(private_key, self.intermediate_key_path(), password)
        return cert

    def issue_certificate(
        self,
        common_name: str,
        *,
        algorithm: str = "ML-DSA-65",
        organization: str = "",
        validity_days: int = 365,
        issuer: str = "intermediate",
        issuer_password: bytes | None = None,
        password: bytes | None = None,
        key_usage: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        """Issue a leaf certificate signed by the intermediate or root CA."""
        issuer = issuer.lower()
        if issuer == "intermediate":
            issuer_cert_path = self.intermediate_cert_path()
            issuer_key_path = self.intermediate_key_path()
        elif issuer == "root":
            issuer_cert_path = self.root_cert_path()
            issuer_key_path = self.root_key_path()
        else:
            raise CertificateError("issuer must be 'intermediate' or 'root'")

        if not issuer_cert_path.exists():
            raise CertificateError(
                f"Issuer {issuer!r} not found at {issuer_cert_path}"
            )
        issuer_cert = load_certificate(issuer_cert_path)
        issuer_key = load_private_key(issuer_key_path, issuer_password)

        dn = {"CN": common_name}
        if organization:
            dn["O"] = organization
        private_key, _public_key = generate_keypair(algorithm)
        cert = create_certificate(
            subject_dn=dn,
            subject_public_key=private_key.public_key(),
            issuer_private_key=issuer_key,
            issuer_dn=issuer_cert["tbs"]["subject"],
            validity_days=validity_days,
            is_ca=False,
            key_usage=key_usage,
        )
        cert_path = self._cert_path("leaf", common_name)
        key_path = self._key_path("leaf", common_name)
        save_certificate(cert, cert_path)
        save_private_key(private_key, key_path, password)
        return cert

    # -- lookup / verification ---------------------------------------
    def iter_certificates(self) -> Iterable[tuple[Path, dict[str, Any]]]:
        """Yield ``(path, cert)`` for every certificate in the store."""
        for cert_path in sorted(self.root.glob("*/*.cert.json")):
            try:
                yield cert_path, load_certificate(cert_path)
            except CertificateError:
                continue

    def find_certificate_by_subject(
        self, subject: dict[str, str]
    ) -> dict[str, Any] | None:
        for _path, cert in self.iter_certificates():
            if cert["tbs"]["subject"] == subject:
                return cert
        return None

    def build_chain(self, cert: dict[str, Any]) -> list[dict[str, Any]]:
        """Build ``[leaf, ..., root]`` by following issuer links in the store."""
        chain = [cert]
        seen = {cert["tbs"].get("serial")}
        current = cert
        for _ in range(16):
            tbs = current["tbs"]
            if tbs.get("subject") == tbs.get("issuer"):
                break
            parent = self.find_certificate_by_subject(tbs.get("issuer", {}))
            if parent is None:
                break
            parent_serial = parent["tbs"].get("serial")
            if parent_serial in seen:
                break
            seen.add(parent_serial)
            chain.append(parent)
            current = parent
        return chain

    def verify_certificate(
        self,
        cert: dict[str, Any],
        *,
        at_time: _dt.datetime | None = None,
    ) -> VerificationResult:
        """Verify *cert* against the chain discoverable inside this store."""
        return verify_chain(
            self.build_chain(cert),
            at_time=at_time,
            revoked_serials=self.revoked_serials(),
        )

    # -- revocation ---------------------------------------------------
    def load_revoked(self) -> dict[str, Any]:
        if not self.revoked_path.exists():
            return {}
        try:
            return json.loads(self.revoked_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CertificateError(f"Could not read revocation list: {exc}") from exc

    def revoked_serials(self) -> list[str]:
        return list(self.load_revoked())

    def revoke(self, serial: str, reason: str = "unspecified") -> dict[str, Any]:
        """Add *serial* to the revocation list."""
        serial = serial.upper()
        entries = self.load_revoked()
        if serial in entries:
            raise CertificateError(f"Serial {serial} is already revoked")
        entries[serial] = {"reason": reason, "revoked_at": _iso(utcnow())}
        self.revoked_path.parent.mkdir(parents=True, exist_ok=True)
        self.revoked_path.write_text(json.dumps(entries, indent=2), encoding="utf-8")
        return entries[serial]

    def list_certificates(self) -> list[dict[str, Any]]:
        """Return a summary row for every certificate in the store."""
        rows: list[dict[str, Any]] = []
        revoked = set(self.revoked_serials())
        for path, cert in self.iter_certificates():
            tbs = cert["tbs"]
            rows.append(
                {
                    "file": str(path),
                    "serial": tbs.get("serial"),
                    "subject": dn_to_string(tbs.get("subject", {})),
                    "issuer": dn_to_string(tbs.get("issuer", {})),
                    "algorithm": tbs.get("public_key_algorithm"),
                    "is_ca": tbs.get("is_ca"),
                    "not_after": tbs.get("not_after"),
                    "revoked": tbs.get("serial") in revoked,
                    "expired": is_expired(cert),
                }
            )
        return rows
