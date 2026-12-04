"""Backup and restore helpers for existing (legacy) certificates.

The goal is to snapshot the certificates already installed on a host before
introducing post-quantum certificates, and to be able to restore them later.
Archives are ZIP files containing the copied files plus a ``manifest.json``
that records the original absolute paths and metadata.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Iterable

from .errors import BackupError

MANIFEST_NAME = "manifest.json"


@dataclass(frozen=True)
class DetectedLocation:
    """A candidate certificate location discovered on the host."""

    path: Path
    label: str
    exists: bool

    def as_dict(self) -> dict[str, str | bool]:
        return {"path": str(self.path), "label": self.label, "exists": self.exists}


def _home() -> Path:
    return Path.home()


def detect_certificate_locations() -> list[DetectedLocation]:
    """Return common legacy certificate locations on this host.

    Both existing and missing candidates are returned so the caller can show
    the user what was detected and let them choose.
    """
    candidates = [
        (Path("/etc/ssl/certs"), "System CA bundle (Debian/Ubuntu)"),
        (Path("/usr/local/share/ca-certificates"), "Local trusted CA store"),
        (Path("/etc/pki/tls/certs"), "System CA bundle (RHEL/Fedora)"),
        (Path("/etc/pki/ca-trust/source/anchors"), "RHEL/Fedora trust anchors"),
        (Path("/etc/ssl/private"), "Private keys (root required)"),
        (Path("/etc/letsencrypt/live"), "Let's Encrypt live certificates"),
        (_home() / ".pki" / "nssdb", "Per-user NSS certificate database"),
        (_home() / ".local" / "share" / "ca-certificates", "Per-user CA store"),
        (_home() / ".config" / "ssl", "Per-user SSL configuration"),
    ]
    return [
        DetectedLocation(path=path, label=label, exists=path.exists())
        for path, label in candidates
    ]


def _iter_files(source: Path) -> Iterable[Path]:
    if source.is_file():
        yield source
        return
    if not source.is_dir():
        return
    for child in sorted(source.rglob("*")):
        if child.is_file() and not child.is_symlink():
            yield child


def _arcname(path: Path, base: Path) -> str:
    try:
        return path.relative_to(base).as_posix()
    except ValueError:
        return path.name


def create_backup(
    sources: Iterable[str | Path],
    dest_dir: str | Path,
    *,
    name: str | None = None,
) -> Path:
    """Create a ZIP backup of *sources* under *dest_dir*.

    Directories are copied recursively; symlinks are skipped to avoid loops.
    Returns the path to the created archive.
    """
    source_paths = [Path(source).expanduser() for source in sources]
    if not source_paths:
        raise BackupError("No sources supplied for backup")

    missing = [str(path) for path in source_paths if not path.exists()]
    if missing:
        raise BackupError(f"Backup source(s) not found: {', '.join(missing)}")

    dest = Path(dest_dir).expanduser()
    dest.mkdir(parents=True, exist_ok=True)
    timestamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    archive_name = name or f"cert-backup-{timestamp}.zip"
    archive_path = dest / archive_name
    if archive_path.exists():
        archive_path = dest / f"cert-backup-{timestamp}-{os.getpid()}.zip"

    base = Path(
        os.path.commonpath([str(path.resolve().parent) for path in source_paths])
    )
    manifest: dict[str, object] = {
        "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "sources": [str(path.resolve()) for path in source_paths],
        "base": str(base),
        "files": [],
    }

    try:
        with zipfile.ZipFile(
            archive_path, mode="w", compression=zipfile.ZIP_DEFLATED
        ) as archive:
            for source in source_paths:
                resolved_source = source.resolve()
                for file_path in _iter_files(source):
                    resolved = file_path.resolve()
                    arcname = _arcname(resolved, base)
                    archive.write(resolved, arcname)
                    manifest["files"].append(
                        {
                            "arcname": arcname,
                            "original": str(resolved),
                            "size": file_path.stat().st_size,
                        }
                    )
            archive.writestr(MANIFEST_NAME, json.dumps(manifest, indent=2))
    except OSError as exc:
        raise BackupError(f"Could not create backup archive: {exc}") from exc

    if not manifest["files"]:
        archive_path.unlink(missing_ok=True)
        raise BackupError("No regular files were found in the selected sources")
    return archive_path


def list_backup(archive_path: str | Path) -> dict[str, object]:
    """Return the manifest stored inside a backup archive."""
    archive_path = Path(archive_path)
    try:
        with zipfile.ZipFile(archive_path) as archive:
            raw = archive.read(MANIFEST_NAME)
    except (OSError, KeyError, zipfile.BadZipFile) as exc:
        raise BackupError(f"Could not read backup {archive_path}: {exc}") from exc
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupError(f"Backup manifest is invalid: {exc}") from exc


def _safe_member(name: str) -> PurePosixPath:
    member = PurePosixPath(name)
    if member.is_absolute() or ".." in member.parts:
        raise BackupError(f"Refusing unsafe archive member: {name!r}")
    return member


def restore_backup(
    archive_path: str | Path,
    *,
    target_dir: str | Path | None = None,
    in_place: bool = False,
    overwrite: bool = False,
) -> list[Path]:
    """Restore files from a backup archive.

    * ``in_place=True`` writes files back to their original absolute paths
      (may require elevated privileges).
    * Otherwise files are recreated beneath *target_dir* (default: current
      directory), preserving their original directory structure.
    """
    archive_path = Path(archive_path)
    manifest = list_backup(archive_path)
    original_by_arc = {
        str(entry["arcname"]): str(entry["original"])
        for entry in manifest.get("files", [])
        if isinstance(entry, dict) and "arcname" in entry and "original" in entry
    }

    if in_place:
        dest_root = Path("/")
    else:
        dest_root = Path(target_dir or Path.cwd()).expanduser()

    restored: list[Path] = []
    try:
        with zipfile.ZipFile(archive_path) as archive:
            for info in archive.infolist():
                if info.is_dir() or info.filename == MANIFEST_NAME:
                    continue
                member = _safe_member(info.filename)
                if in_place:
                    original = original_by_arc.get(info.filename)
                    if original is None:
                        raise BackupError(
                            f"Archive member {info.filename!r} has no original path"
                        )
                    destination = Path(original)
                else:
                    destination = dest_root.joinpath(*member.parts)

                if destination.exists() and not overwrite:
                    raise BackupError(
                        f"Destination exists (use overwrite): {destination}"
                    )
                destination.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(info) as source, destination.open("wb") as target:
                    target.write(source.read())
                restored.append(destination)
    except (OSError, zipfile.BadZipFile) as exc:
        raise BackupError(f"Could not restore backup: {exc}") from exc
    return restored
