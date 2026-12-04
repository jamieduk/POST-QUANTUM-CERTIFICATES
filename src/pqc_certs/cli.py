"""Command-line interface for the PQC certificate toolkit."""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from . import backup as backup_mod
from .certs import (
    PkiStore,
    dn_to_string,
    is_expired,
    load_certificate,
)
from .errors import PqcError
from .keys import (
    algorithm_for_private_key,
    algorithm_for_public_key,
    available_algorithms,
    inspect_key,
    load_private_key,
    load_public_key,
    public_key_raw,
)


def _password_from_args(args: argparse.Namespace) -> bytes | None:
    if not getattr(args, "encrypt", False):
        return None
    first = getpass.getpass("New private-key passphrase: ")
    second = getpass.getpass("Confirm passphrase: ")
    if first != second:
        raise PqcError("Passphrases do not match")
    if not first:
        raise PqcError("Passphrase cannot be empty")
    return first.encode("utf-8")


def _load_password_hint(args: argparse.Namespace, prompt: str) -> bytes | None:
    if getattr(args, "encrypted", False):
        return getpass.getpass(prompt).encode("utf-8")
    return None


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2))


def _cmd_init_ca(args: argparse.Namespace) -> int:
    store = PkiStore(args.store)
    password = _password_from_args(args)
    cert = store.init_root_ca(
        args.cn,
        algorithm=args.algorithm,
        organization=args.org,
        validity_days=args.validity_days,
        path_length=args.path_length,
        password=password,
    )
    tbs = cert["tbs"]
    print("Root CA created")
    print(f"  Subject:   {dn_to_string(tbs['subject'])}")
    print(f"  Algorithm: {tbs['public_key_algorithm']}")
    print(f"  Serial:    {tbs['serial']}")
    print(f"  Valid to:  {tbs['not_after']}")
    print(f"  Cert:      {store.root_cert_path()}")
    print(f"  Key:       {store.root_key_path()}")
    return 0


def _cmd_init_intermediate(args: argparse.Namespace) -> int:
    store = PkiStore(args.store)
    password = _password_from_args(args)
    root_password = _load_password_hint(args, "Root CA key passphrase: ")
    cert = store.init_intermediate(
        args.cn,
        algorithm=args.algorithm,
        organization=args.org,
        validity_days=args.validity_days,
        path_length=args.path_length,
        root_password=root_password,
        password=password,
    )
    tbs = cert["tbs"]
    print("Intermediate CA created")
    print(f"  Subject:   {dn_to_string(tbs['subject'])}")
    print(f"  Algorithm: {tbs['public_key_algorithm']}")
    print(f"  Serial:    {tbs['serial']}")
    print(f"  Cert:      {store.intermediate_cert_path()}")
    return 0


def _cmd_issue_cert(args: argparse.Namespace) -> int:
    store = PkiStore(args.store)
    password = _password_from_args(args)
    issuer_password = _load_password_hint(args, "Issuer key passphrase: ")
    cert = store.issue_certificate(
        args.cn,
        algorithm=args.algorithm,
        organization=args.org,
        validity_days=args.validity_days,
        issuer=args.issuer,
        issuer_password=issuer_password,
        password=password,
    )
    tbs = cert["tbs"]
    print("Leaf certificate issued")
    print(f"  Subject:   {dn_to_string(tbs['subject'])}")
    print(f"  Issuer:    {dn_to_string(tbs['issuer'])}")
    print(f"  Algorithm: {tbs['public_key_algorithm']}")
    print(f"  Serial:    {tbs['serial']}")
    print(f"  Valid to:  {tbs['not_after']}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    store = PkiStore(args.store)
    cert = load_certificate(args.cert)
    result = store.verify_certificate(cert)
    chain = store.build_chain(cert)
    print(f"Chain length: {len(chain)}")
    for index, link in enumerate(chain):
        tbs = link["tbs"]
        role = "root" if index == len(chain) - 1 else (
            "intermediate" if tbs.get("is_ca") else "leaf"
        )
        print(f"  [{index}] {role}: {dn_to_string(tbs['subject'])}")
    if result.valid:
        print("RESULT: VALID")
        return 0
    print("RESULT: INVALID")
    for error in result.errors:
        print(f"  - {error}")
    return 1


def _cmd_inspect(args: argparse.Namespace) -> int:
    if args.cert:
        cert = load_certificate(args.cert)
        tbs = cert["tbs"]
        info = {
            "file": str(args.cert),
            "subject": dn_to_string(tbs["subject"]),
            "issuer": dn_to_string(tbs["issuer"]),
            "serial": tbs["serial"],
            "algorithm": tbs["public_key_algorithm"],
            "is_ca": tbs.get("is_ca"),
            "key_usage": tbs.get("key_usage"),
            "not_before": tbs["not_before"],
            "not_after": tbs["not_after"],
            "expired": is_expired(cert),
            "public_key_bytes": len(base64.b64decode(tbs["public_key_b64"])),
            "signature_algorithm": cert["signature"].get("algorithm"),
            "signature_bytes": cert["signature"].get("bytes_len"),
        }
        _print_json(info)
        return 0

    if args.key:
        key_path = Path(args.key)
        try:
            private_key = load_private_key(key_path)
        except PqcError:
            public_key = load_public_key(key_path)
            info = {
                "file": str(key_path),
                "type": "public",
                "algorithm": algorithm_for_public_key(public_key),
                "public_key_bytes": len(public_key_raw(public_key)),
            }
        else:
            info = {
                "file": str(key_path),
                "type": "private",
                **inspect_key(private_key).as_dict(),
                "algorithm": algorithm_for_private_key(private_key),
            }
        _print_json(info)
        return 0

    raise PqcError("Provide either --cert or --key")


def _cmd_revoke(args: argparse.Namespace) -> int:
    store = PkiStore(args.store)
    entry = store.revoke(args.serial, args.reason)
    print(f"Revoked serial {args.serial.upper()}: {entry['reason']} at {entry['revoked_at']}")
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    store = PkiStore(args.store)
    rows = store.list_certificates()
    if not rows:
        print("No certificates found")
        return 0
    for row in rows:
        flags = []
        if row["is_ca"]:
            flags.append("CA")
        if row["revoked"]:
            flags.append("REVOKED")
        if row["expired"]:
            flags.append("EXPIRED")
        suffix = f" [{', '.join(flags)}]" if flags else ""
        print(f"{row['serial']}  {row['algorithm']}  {row['subject']}{suffix}")
        print(f"    file: {row['file']}")
    return 0


def _cmd_algorithms(_args: argparse.Namespace) -> int:
    print("Available algorithms:")
    for algorithm in available_algorithms():
        print(f"  - {algorithm}")
    return 0


def _cmd_backup(args: argparse.Namespace) -> int:
    sources = list(args.source or [])
    if args.auto_detect:
        detected = backup_mod.detect_certificate_locations()
        for location in detected:
            print(
                f"  [{'x' if location.exists else ' '}] {location.path}  "
                f"({location.label})"
            )
        sources.extend(
            str(location.path) for location in detected if location.exists
        )
    if not sources:
        raise PqcError("No backup sources selected")
    archive = backup_mod.create_backup(sources, args.dest, name=args.name)
    print(f"Backup created: {archive}")
    manifest = backup_mod.list_backup(archive)
    print(f"  files: {len(manifest.get('files', []))}")
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    restored = backup_mod.restore_backup(
        args.archive,
        target_dir=args.target,
        in_place=args.in_place,
        overwrite=args.overwrite,
    )
    print(f"Restored {len(restored)} file(s)")
    for path in restored:
        print(f"  {path}")
    return 0


def _cmd_menu(_args: argparse.Namespace) -> int:
    from .menu import run_menu

    run_menu()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqc-certs",
        description="Generate and verify post-quantum (ML-DSA/SLH-DSA) certificates.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    common_key = argparse.ArgumentParser(add_help=False)
    common_key.add_argument(
        "--encrypt",
        action="store_true",
        help="Prompt for a passphrase to encrypt the generated private key",
    )
    common_key.add_argument(
        "--encrypted",
        action="store_true",
        help="Prompt for the passphrase of an existing encrypted issuer/root key",
    )

    alg_help = f"Signature algorithm ({', '.join(available_algorithms())})"

    p = sub.add_parser("init-ca", help="Create a self-signed root CA", parents=[common_key])
    p.add_argument("--store", default="pki", help="PKI store directory")
    p.add_argument("--cn", required=True, help="Root CA common name")
    p.add_argument("--org", default="", help="Organization (O)")
    p.add_argument("--algorithm", default="ML-DSA-65", help=alg_help)
    p.add_argument("--validity-days", type=int, default=3650)
    p.add_argument("--path-length", type=int, default=1)
    p.set_defaults(func=_cmd_init_ca)

    p = sub.add_parser(
        "init-intermediate", help="Create an intermediate CA", parents=[common_key]
    )
    p.add_argument("--store", default="pki")
    p.add_argument("--cn", required=True)
    p.add_argument("--org", default="")
    p.add_argument("--algorithm", default="ML-DSA-65", help=alg_help)
    p.add_argument("--validity-days", type=int, default=1825)
    p.add_argument("--path-length", type=int, default=0)
    p.set_defaults(func=_cmd_init_intermediate)

    p = sub.add_parser(
        "issue-cert", help="Issue a leaf certificate", parents=[common_key]
    )
    p.add_argument("--store", default="pki")
    p.add_argument("--cn", required=True)
    p.add_argument("--org", default="")
    p.add_argument("--algorithm", default="ML-DSA-65", help=alg_help)
    p.add_argument("--validity-days", type=int, default=365)
    p.add_argument("--issuer", choices=["intermediate", "root"], default="intermediate")
    p.set_defaults(func=_cmd_issue_cert)

    p = sub.add_parser("verify", help="Verify a certificate and its chain")
    p.add_argument("--store", default="pki")
    p.add_argument("--cert", required=True, help="Certificate JSON file")
    p.set_defaults(func=_cmd_verify)

    p = sub.add_parser("inspect", help="Inspect a certificate or key")
    p.add_argument("--cert", help="Certificate JSON file")
    p.add_argument("--key", help="Private or public key file")
    p.set_defaults(func=_cmd_inspect)

    p = sub.add_parser("revoke", help="Revoke a certificate serial")
    p.add_argument("--store", default="pki")
    p.add_argument("--serial", required=True)
    p.add_argument("--reason", default="unspecified")
    p.set_defaults(func=_cmd_revoke)

    p = sub.add_parser("list", help="List certificates in the store")
    p.add_argument("--store", default="pki")
    p.set_defaults(func=_cmd_list)

    p = sub.add_parser("algorithms", help="List available algorithms")
    p.set_defaults(func=_cmd_algorithms)

    p = sub.add_parser("backup", help="Back up existing certificate files")
    p.add_argument("--source", action="append", help="File or directory to back up")
    p.add_argument("--auto-detect", action="store_true", help="Include detected locations")
    p.add_argument("--dest", default="Backup", help="Directory for the archive")
    p.add_argument("--name", help="Archive filename")
    p.set_defaults(func=_cmd_backup)

    p = sub.add_parser("restore", help="Restore a certificate backup")
    p.add_argument("--archive", required=True)
    p.add_argument("--target", help="Restore beneath this directory")
    p.add_argument("--in-place", action="store_true", help="Restore to original paths")
    p.add_argument("--overwrite", action="store_true")
    p.set_defaults(func=_cmd_restore)

    p = sub.add_parser("menu", help="Launch the interactive menu")
    p.set_defaults(func=_cmd_menu)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except PqcError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nAborted", file=sys.stderr)
        return 130


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
