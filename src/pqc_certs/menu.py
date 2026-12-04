"""Interactive menu for the post-quantum certificate toolkit."""

from __future__ import annotations

import getpass
import sys
from pathlib import Path
from typing import Callable

from . import backup as backup_mod
from .certs import PkiStore, dn_to_string, load_certificate
from .errors import PqcError
from .keys import (
    algorithm_for_public_key,
    available_algorithms,
    inspect_key,
    load_private_key,
    load_public_key,
    public_key_raw,
)

DEFAULT_STORE = "pki"
DEFAULT_BACKUP_DIR = "Backup"

MENU = """
================================================================
  Post-Quantum Certificate Manager (ML-DSA / SLH-DSA)
  Store: {store}
================================================================
  1) Show environment and supported algorithms
  2) Backup current / legacy certificates
  3) Restore a backed-up certificate
  4) Initialize Root CA
  5) Initialize Intermediate CA
  6) Generate new post-quantum certificate (leaf)
  7) Verify a certificate and its chain
  8) Inspect a certificate or key
  9) List certificates in the store
 10) Revoke a certificate
 11) Change active PKI store
  0) Exit
================================================================
"""


# -- input helpers ----------------------------------------------------
def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    value = input(f"{prompt}{suffix}: ").strip()
    return value or default


def ask_int(prompt: str, default: int) -> int:
    raw = ask(prompt, str(default))
    try:
        return int(raw)
    except ValueError:
        print("  Invalid number, using default.")
        return default


def ask_yes_no(prompt: str, default: bool = False) -> bool:
    default_text = "Y/n" if default else "y/N"
    raw = input(f"{prompt} [{default_text}]: ").strip().lower()
    if not raw:
        return default
    return raw in {"y", "yes"}


def choose_algorithm(default: str = "ML-DSA-65") -> str:
    algorithms = available_algorithms()
    print("  Available algorithms:")
    for index, algorithm in enumerate(algorithms, start=1):
        marker = " (default)" if algorithm == default else ""
        print(f"    {index}) {algorithm}{marker}")
    raw = ask("  Choose algorithm", default)
    if raw.isdigit() and 1 <= int(raw) <= len(algorithms):
        return algorithms[int(raw) - 1]
    if raw in algorithms:
        return raw
    print(f"  Unknown algorithm {raw!r}, using {default}.")
    return default


def maybe_password(action: str) -> bytes | None:
    if not ask_yes_no(f"Encrypt the new private key passphrase ({action})?", False):
        return None
    first = getpass.getpass("  Passphrase: ")
    second = getpass.getpass("  Confirm passphrase: ")
    if first != second:
        print("  Passphrases do not match; aborting.")
        return None
    if not first:
        print("  Empty passphrase; aborting.")
        return None
    return first.encode("utf-8")


def maybe_existing_password(prompt: str) -> bytes | None:
    if ask_yes_no(prompt, False):
        return getpass.getpass("  Passphrase: ").encode("utf-8")
    return None


# -- menu actions -----------------------------------------------------
def show_environment(store: PkiStore) -> None:
    print("\nSupported algorithms:")
    for algorithm in available_algorithms():
        print(f"  - {algorithm}")
    print(f"\nActive store: {store.root.resolve()}")


def backup_certificates() -> None:
    print("\nDetecting certificate locations...")
    detected = backup_mod.detect_certificate_locations()
    existing = [item for item in detected if item.exists]
    for index, item in enumerate(detected, start=1):
        status = "found  " if item.exists else "missing"
        print(f"  {index:>2}) [{status}] {item.path}  ({item.label})")

    print("\nEnter numbers separated by commas, 'all' for every detected")
    print("location, or type an absolute path. Leave blank to cancel.")
    raw = ask("  Selection", "all" if existing else "")
    if not raw:
        print("  Cancelled.")
        return

    sources: list[str] = []
    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        if token.lower() == "all":
            sources.extend(str(item.path) for item in existing)
        elif token.isdigit() and 1 <= int(token) <= len(detected):
            candidate = detected[int(token) - 1]
            if candidate.exists:
                sources.append(str(candidate.path))
            else:
                print(f"  Skipping missing location {candidate.path}")
        else:
            sources.append(token)

    if not sources:
        print("  No existing sources selected.")
        return

    dest = ask("  Backup destination directory", DEFAULT_BACKUP_DIR)
    archive = backup_mod.create_backup(sources, dest)
    manifest = backup_mod.list_backup(archive)
    print(f"\nBackup created: {archive}")
    print(f"  Files: {len(manifest.get('files', []))}")


def restore_certificate() -> None:
    backup_dir = Path(DEFAULT_BACKUP_DIR)
    archives = sorted(backup_dir.glob("*.zip")) if backup_dir.exists() else []
    if archives:
        print("\nBackups found:")
        for index, archive in enumerate(archives, start=1):
            print(f"  {index}) {archive}")
    archive_raw = ask("  Backup archive path or number", "1" if archives else "")
    if not archive_raw:
        print("  Cancelled.")
        return
    if archive_raw.isdigit() and archives and 1 <= int(archive_raw) <= len(archives):
        archive_path = archives[int(archive_raw) - 1]
    else:
        archive_path = Path(archive_raw)

    manifest = backup_mod.list_backup(archive_path)
    print(f"  Contains {len(manifest.get('files', []))} file(s)")
    for entry in manifest.get("files", [])[:20]:
        print(f"    - {entry.get('original')}")

    in_place = ask_yes_no("  Restore to original paths (may need root)?", False)
    target = None
    if not in_place:
        target = ask("  Restore beneath directory", "restored")
    overwrite = ask_yes_no("  Overwrite existing files?", False)
    restored = backup_mod.restore_backup(
        archive_path, target_dir=target, in_place=in_place, overwrite=overwrite
    )
    print(f"\nRestored {len(restored)} file(s)")


def init_root_ca(store: PkiStore) -> None:
    print("\nInitialize Root CA")
    cn = ask("  Common name (CN)", "PQC Root CA")
    org = ask("  Organization (O)", "")
    algorithm = choose_algorithm()
    days = ask_int("  Validity in days", 3650)
    password = maybe_password("root CA")
    cert = store.init_root_ca(
        cn,
        algorithm=algorithm,
        organization=org,
        validity_days=days,
        password=password,
    )
    print(f"\nRoot CA created: {dn_to_string(cert['tbs']['subject'])}")
    print(f"  Cert: {store.root_cert_path()}")
    print(f"  Key:  {store.root_key_path()}")


def init_intermediate(store: PkiStore) -> None:
    print("\nInitialize Intermediate CA")
    if not store.root_cert_path().exists():
        print("  No root CA found. Create a root CA first.")
        return
    cn = ask("  Common name (CN)", "PQC Intermediate CA")
    org = ask("  Organization (O)", "")
    algorithm = choose_algorithm()
    days = ask_int("  Validity in days", 1825)
    root_password = maybe_existing_password("Is the root key passphrase protected?")
    password = maybe_password("intermediate CA")
    cert = store.init_intermediate(
        cn,
        algorithm=algorithm,
        organization=org,
        validity_days=days,
        root_password=root_password,
        password=password,
    )
    print(f"\nIntermediate CA created: {dn_to_string(cert['tbs']['subject'])}")


def issue_certificate(store: PkiStore) -> None:
    print("\nGenerate New Post-Quantum Certificate")
    cn = ask("  Common name (CN)", "service.internal")
    org = ask("  Organization (O)", "")
    algorithm = choose_algorithm()
    days = ask_int("  Validity in days", 365)
    issuer = ask("  Issuer (intermediate/root)", "intermediate").lower()
    if issuer not in {"intermediate", "root"}:
        issuer = "intermediate"
    issuer_password = None
    if issuer == "intermediate" and store.intermediate_key_path().exists():
        issuer_password = maybe_existing_password(
            "Is the issuer key passphrase protected?"
        )
    elif issuer == "root":
        issuer_password = maybe_existing_password(
            "Is the root key passphrase protected?"
        )
    password = maybe_password("leaf")
    cert = store.issue_certificate(
        cn,
        algorithm=algorithm,
        organization=org,
        validity_days=days,
        issuer=issuer,
        issuer_password=issuer_password,
        password=password,
    )
    print(f"\nCertificate issued: {dn_to_string(cert['tbs']['subject'])}")
    print(f"  Serial: {cert['tbs']['serial']}")
    print(f"  Valid to: {cert['tbs']['not_after']}")


def verify_certificate(store: PkiStore) -> None:
    print("\nVerify Certificate")
    raw = ask("  Certificate JSON path (blank to pick from store)")
    if raw:
        cert = load_certificate(raw)
    else:
        rows = store.list_certificates()
        if not rows:
            print("  No certificates in the store.")
            return
        for index, row in enumerate(rows, start=1):
            print(f"  {index}) {row['subject']}  ({row['serial']})")
        choice = ask_int("  Choose certificate", 1)
        if not 1 <= choice <= len(rows):
            print("  Invalid choice.")
            return
        cert = load_certificate(rows[choice - 1]["file"])

    chain = store.build_chain(cert)
    result = store.verify_certificate(cert)
    print(f"\n  Chain length: {len(chain)}")
    for index, link in enumerate(chain):
        tbs = link["tbs"]
        role = "root" if index == len(chain) - 1 else (
            "intermediate" if tbs.get("is_ca") else "leaf"
        )
        print(f"    [{index}] {role}: {dn_to_string(tbs['subject'])}")
    if result.valid:
        print("  RESULT: VALID")
    else:
        print("  RESULT: INVALID")
        for error in result.errors:
            print(f"    - {error}")


def inspect_certificate_or_key() -> None:
    print("\nInspect Certificate or Key")
    raw = ask("  Path to certificate JSON or key file")
    if not raw:
        print("  Cancelled.")
        return
    path = Path(raw)
    if path.suffix.lower() == ".json" or path.name.endswith(".cert.json"):
        cert = load_certificate(path)
        tbs = cert["tbs"]
        print(f"  Subject:   {dn_to_string(tbs['subject'])}")
        print(f"  Issuer:    {dn_to_string(tbs['issuer'])}")
        print(f"  Serial:    {tbs['serial']}")
        print(f"  Algorithm: {tbs['public_key_algorithm']}")
        print(f"  CA:        {tbs.get('is_ca')}")
        print(f"  Valid:     {tbs['not_before']} .. {tbs['not_after']}")
        print(f"  Sig bytes: {cert['signature'].get('bytes_len')}")
        return

    try:
        private_key = load_private_key(path)
    except PqcError:
        public_key = load_public_key(path)
        print(f"  Type:      public key")
        print(f"  Algorithm: {algorithm_for_public_key(public_key)}")
        print(f"  Public:    {len(public_key_raw(public_key))} bytes")
    else:
        info = inspect_key(private_key)
        print(f"  Type:      private key")
        print(f"  Algorithm: {info.algorithm}")
        print(f"  Public:    {info.public_key_bytes} bytes")
        print(f"  Seed:      {info.private_seed_bytes} bytes")
        print(f"  Signature: {info.sample_signature_bytes} bytes")


def list_certificates(store: PkiStore) -> None:
    print("\nCertificates in store")
    rows = store.list_certificates()
    if not rows:
        print("  (none)")
        return
    for row in rows:
        flags = []
        if row["is_ca"]:
            flags.append("CA")
        if row["revoked"]:
            flags.append("REVOKED")
        if row["expired"]:
            flags.append("EXPIRED")
        suffix = f" [{', '.join(flags)}]" if flags else ""
        print(f"  {row['serial']}  {row['algorithm']}  {row['subject']}{suffix}")


def revoke_certificate(store: PkiStore) -> None:
    print("\nRevoke Certificate")
    rows = store.list_certificates()
    if not rows:
        print("  No certificates in the store.")
        return
    for index, row in enumerate(rows, start=1):
        print(f"  {index}) {row['subject']}  ({row['serial']})")
    choice = ask_int("  Choose certificate", 1)
    if not 1 <= choice <= len(rows):
        print("  Invalid choice.")
        return
    reason = ask("  Reason", "unspecified")
    entry = store.revoke(rows[choice - 1]["serial"], reason)
    print(f"  Revoked {rows[choice - 1]['serial']}: {entry['reason']}")


def change_store(store: PkiStore) -> PkiStore:
    raw = ask("  New PKI store directory", str(store.root))
    return PkiStore(raw)


def run_menu() -> None:
    """Run the interactive menu loop until the user exits."""
    store = PkiStore(DEFAULT_STORE)
    actions: dict[str, Callable[[], None]] = {
        "1": lambda: show_environment(store),
        "2": backup_certificates,
        "3": restore_certificate,
        "4": lambda: init_root_ca(store),
        "5": lambda: init_intermediate(store),
        "6": lambda: issue_certificate(store),
        "7": lambda: verify_certificate(store),
        "8": inspect_certificate_or_key,
        "9": lambda: list_certificates(store),
        "10": lambda: revoke_certificate(store),
    }

    while True:
        print(MENU.format(store=store.root.resolve()))
        choice = input("Select an option: ").strip()
        if choice == "0":
            print("Goodbye.")
            return
        if choice == "11":
            store = change_store(store)
            continue
        action = actions.get(choice)
        if action is None:
            print("  Unknown option.")
            continue
        try:
            action()
        except PqcError as exc:
            print(f"  error: {exc}")
        except KeyboardInterrupt:
            print("\n  Cancelled.")
        print()


def main() -> None:  # pragma: no cover - interactive
    try:
        run_menu()
    except EOFError:
        print("\nInput closed.")
        sys.exit(0)


if __name__ == "__main__":  # pragma: no cover
    main()
