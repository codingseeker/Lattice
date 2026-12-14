"""Deterministic, strictly bounded local workspace backup and verification."""

from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any

from lattice.findings import _canonical_input
from lattice.input import MAX_INT_DIGITS, validate_value
from lattice.lifecycle import MAX_ENTITY_BYTES, MAX_RUN_BYTES, read_registry
from lattice.workspace import WORKSPACE_FORMAT, WorkspaceError, read_metadata

BACKUP_SCHEMA_VERSION = "1.0"
MANIFEST_FILENAME = "backup-manifest.json"
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_BACKUP_FILES = 50_000
MAX_BACKUP_BYTES = 512 * 1024 * 1024
MAX_JSON_DEPTH = 128

_PRIVATE_STATE_FILES = ("workspace.json", "registry.json", "investigations.json")
_PRIVATE_STATE_DIRS = ("datasets", "investigations", "runs")


class WorkspaceBackupError(ValueError):
    """Raised when workspace backup or verification fails a safety or integrity check."""


class _DuplicateKeyError(ValueError):
    """A backup JSON document repeats a key."""


class _InvalidConstantError(ValueError):
    """A backup JSON document contains NaN or Infinity."""


class _IntegerLimitError(ValueError):
    """A backup JSON integer exceeds Lattice's digit limit."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateKeyError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise _InvalidConstantError(f"JSON constant {value!r} is not permitted")


def _bounded_int(literal: str) -> int:
    if len(literal.lstrip("-")) > MAX_INT_DIGITS:
        raise _IntegerLimitError("integer literal exceeds maximum digit limit")
    return int(literal)


def _read_private_regular_bytes(path: Path, *, max_bytes: int) -> bytes:
    try:
        info = path.lstat()
    except OSError as exc:
        raise WorkspaceBackupError(f"missing or unreadable file: {path.name}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise WorkspaceBackupError(f"unsafe non-regular file or symbolic link: {path}")
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise WorkspaceBackupError(f"file permissions must be 0600: {path}")
    if info.st_size > max_bytes:
        raise WorkspaceBackupError(f"file exceeds {max_bytes}-byte limit: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            data = stream.read(max_bytes + 1)
    except OSError as exc:
        raise WorkspaceBackupError(f"unable to read file safely: {path}") from exc
    if len(data) > max_bytes:
        raise WorkspaceBackupError(f"file exceeds {max_bytes}-byte limit: {path}")
    return data


def _parse_strict_json(raw: bytes, label: str) -> Any:
    try:
        decoded = raw.decode("utf-8")
        value = json.loads(
            decoded,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_int=_bounded_int,
        )
    except (
        UnicodeDecodeError,
        _DuplicateKeyError,
        _InvalidConstantError,
        _IntegerLimitError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise WorkspaceBackupError(f"{label} contains malformed or unsafe JSON") from exc
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise WorkspaceBackupError(f"{label} exceeds maximum JSON nesting depth")
        if isinstance(item, float) and not math.isfinite(item):
            raise WorkspaceBackupError(f"{label} contains a non-finite number")
        if isinstance(item, dict):
            stack.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            stack.extend((child, depth + 1) for child in item)
    return value


def _require_private_dir(path: Path) -> None:
    try:
        info = path.lstat()
    except OSError as exc:
        raise WorkspaceBackupError(f"missing or unreadable directory: {path}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise WorkspaceBackupError(f"unsafe non-directory or symbolic link: {path}")
    if stat.S_IMODE(info.st_mode) != 0o700:
        raise WorkspaceBackupError(f"directory permissions must be 0700: {path}")


def _validate_relative_backup_path(rel_path: object) -> str:
    if not isinstance(rel_path, str) or not rel_path or "\\" in rel_path:
        raise WorkspaceBackupError("backup manifest entry path must be a non-empty relative path")
    if rel_path.startswith("/") or (len(rel_path) > 1 and rel_path[1] == ":"):
        raise WorkspaceBackupError("backup manifest entry path must not be absolute")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in rel_path):
        raise WorkspaceBackupError("backup manifest entry path contains control characters")
    parts = rel_path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise WorkspaceBackupError("backup manifest entry path contains traversal segments")
    if rel_path in _PRIVATE_STATE_FILES:
        if len(parts) != 1:
            raise WorkspaceBackupError("invalid top-level backup entry path")
        return rel_path
    if parts[0] not in _PRIVATE_STATE_DIRS or len(parts) < 2:
        raise WorkspaceBackupError(
            f"backup entry path is outside private workspace state: {rel_path}"
        )
    return rel_path


def _collect_workspace_entries(root: Path) -> tuple[list[tuple[str, bytes]], list[str]]:
    _require_private_dir(root)
    read_metadata(root)
    files: list[tuple[str, bytes]] = []
    dirs: list[str] = []
    total_bytes = 0

    for filename in _PRIVATE_STATE_FILES:
        candidate = root / filename
        try:
            candidate.lstat()
        except FileNotFoundError:
            if filename == "workspace.json":
                raise WorkspaceBackupError(
                    "workspace metadata is missing or invalid; run lattice init"
                ) from None
            continue
        limit = MAX_RUN_BYTES if filename == "registry.json" else MAX_ENTITY_BYTES
        content = _read_private_regular_bytes(candidate, max_bytes=limit)
        total_bytes += len(content)
        if total_bytes > MAX_BACKUP_BYTES:
            raise WorkspaceBackupError("workspace state exceeds maximum backup size")
        files.append((filename, content))

    for dirname in _PRIVATE_STATE_DIRS:
        base = root / dirname
        try:
            base.lstat()
        except FileNotFoundError:
            continue
        _require_private_dir(base)
        dirs.append(dirname)
        for current_root, subdirs, filenames in os.walk(base, topdown=True, followlinks=False):
            current = Path(current_root)
            rel_current = current.relative_to(root).as_posix()
            subdirs.sort()
            for subdir in subdirs:
                sub_path = current / subdir
                _require_private_dir(sub_path)
                rel_dir = f"{rel_current}/{subdir}"
                _validate_relative_backup_path(f"{rel_dir}/placeholder")
                dirs.append(rel_dir)
            for filename in sorted(filenames):
                file_path = current / filename
                rel_file = f"{rel_current}/{filename}"
                _validate_relative_backup_path(rel_file)
                if len(files) >= MAX_BACKUP_FILES:
                    raise WorkspaceBackupError("workspace exceeds maximum backup file count")
                limit = MAX_RUN_BYTES if dirname in {"datasets", "runs"} else MAX_ENTITY_BYTES
                content = _read_private_regular_bytes(file_path, max_bytes=limit)
                total_bytes += len(content)
                if total_bytes > MAX_BACKUP_BYTES:
                    raise WorkspaceBackupError("workspace state exceeds maximum backup size")
                files.append((rel_file, content))

    files.sort(key=lambda item: item[0])
    dirs.sort()
    return files, dirs


def _write_backup_file(path: Path, data: bytes) -> None:
    if path.is_symlink():
        raise WorkspaceBackupError(f"refusing to write through symbolic link: {path}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _check_destination_path(workspace_root: Path, destination: Path) -> None:
    if destination.is_symlink() or destination.exists():
        raise WorkspaceBackupError(f"backup destination already exists or is unsafe: {destination}")
    parent = destination.parent
    if parent.is_symlink():
        raise WorkspaceBackupError(f"backup parent directory must not be a symbolic link: {parent}")
    resolved_root = workspace_root.resolve()
    resolved_parent = parent.resolve() if parent.exists() else parent
    resolved_dest = resolved_parent / destination.name
    if resolved_dest == resolved_root or resolved_root in resolved_dest.parents:
        raise WorkspaceBackupError("backup destination must be outside the live workspace")
    if resolved_dest in resolved_root.parents:
        raise WorkspaceBackupError("backup destination cannot be an ancestor of the live workspace")


def backup_workspace(workspace_root: Path, destination: str | Path) -> dict[str, Any]:
    """Create a private, read-only snapshot backup with a deterministic SHA-256 manifest."""
    dest = Path(destination)
    _check_destination_path(workspace_root, dest)
    files, dirs = _collect_workspace_entries(workspace_root)
    manifest_entries = [
        {
            "path": rel_path,
            "bytes": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
        }
        for rel_path, content in files
    ]
    total_bytes = sum(len(content) for _, content in files)
    manifest = {
        "backup_schema_version": BACKUP_SCHEMA_VERSION,
        "format": WORKSPACE_FORMAT,
        "entry_count": len(manifest_entries),
        "total_bytes": total_bytes,
        "entries": manifest_entries,
    }
    manifest_bytes = (
        json.dumps(manifest, ensure_ascii=True, sort_keys=True, indent=2, allow_nan=False) + "\n"
    ).encode("utf-8")
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise WorkspaceBackupError("backup manifest exceeds maximum size limit")

    old_mask = os.umask(0o077)
    staging: Path | None = None
    try:
        dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if dest.parent.is_symlink() or not dest.parent.is_dir():
            raise WorkspaceBackupError(f"unsafe backup parent directory: {dest.parent}")
        staging = Path(tempfile.mkdtemp(prefix=".lattice-backup-", dir=dest.parent))
        os.chmod(staging, 0o700)
        for rel_dir in dirs:
            target_dir = staging / rel_dir
            target_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
            os.chmod(target_dir, 0o700)
        for rel_path, content in files:
            _write_backup_file(staging / rel_path, content)
        _write_backup_file(staging / MANIFEST_FILENAME, manifest_bytes)
        if dest.is_symlink() or dest.exists():
            raise WorkspaceBackupError(f"backup destination already exists: {dest}")
        os.replace(staging, dest)
        staging = None
    except WorkspaceBackupError:
        raise
    except OSError as exc:
        raise WorkspaceBackupError(f"unable to write workspace backup: {exc}") from exc
    finally:
        os.umask(old_mask)
        if staging is not None and staging.exists():
            shutil.rmtree(staging, ignore_errors=True)

    return {
        "backup_schema_version": BACKUP_SCHEMA_VERSION,
        "path": str(dest),
        "entry_count": len(manifest_entries),
        "total_bytes": total_bytes,
        "manifest_path": str(dest / MANIFEST_FILENAME),
    }


def verify_workspace_backup(backup_path: str | Path) -> dict[str, Any]:
    """Verify a workspace backup strictly read-only (permissions, symlinks, SHA-256, metadata)."""
    root = Path(backup_path)
    _require_private_dir(root)
    manifest_path = root / MANIFEST_FILENAME
    manifest_raw = _read_private_regular_bytes(manifest_path, max_bytes=MAX_MANIFEST_BYTES)
    manifest = _parse_strict_json(manifest_raw, MANIFEST_FILENAME)
    if not isinstance(manifest, dict):
        raise WorkspaceBackupError("backup manifest root must be an object")
    if manifest.get("backup_schema_version") != BACKUP_SCHEMA_VERSION:
        raise WorkspaceBackupError("unsupported backup_schema_version")
    if manifest.get("format") != WORKSPACE_FORMAT:
        raise WorkspaceBackupError("unsupported workspace backup format")
    entry_count = manifest.get("entry_count")
    total_bytes = manifest.get("total_bytes")
    raw_entries = manifest.get("entries")
    if (
        not isinstance(entry_count, int)
        or isinstance(entry_count, bool)
        or not isinstance(total_bytes, int)
        or isinstance(total_bytes, bool)
        or not isinstance(raw_entries, list)
    ):
        raise WorkspaceBackupError("backup manifest summary fields are invalid")
    if entry_count != len(raw_entries) or entry_count > MAX_BACKUP_FILES:
        raise WorkspaceBackupError("backup manifest entry_count does not match entries")

    expected: dict[str, tuple[int, str]] = {}
    previous_path = ""
    computed_total = 0
    for item in raw_entries:
        if not isinstance(item, dict) or set(item) != {"path", "bytes", "sha256"}:
            raise WorkspaceBackupError("backup manifest entry structure is invalid")
        rel_path = _validate_relative_backup_path(item.get("path"))
        if rel_path <= previous_path:
            raise WorkspaceBackupError("backup manifest entries are not strictly sorted and unique")
        previous_path = rel_path
        byte_count = item.get("bytes")
        digest = item.get("sha256")
        if (
            not isinstance(byte_count, int)
            or isinstance(byte_count, bool)
            or byte_count < 0
            or byte_count > MAX_RUN_BYTES
        ):
            raise WorkspaceBackupError(f"backup manifest entry byte size is invalid: {rel_path}")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(ch not in "0123456789abcdef" for ch in digest)
        ):
            raise WorkspaceBackupError(f"backup manifest entry sha256 is invalid: {rel_path}")
        computed_total += byte_count
        if computed_total > MAX_BACKUP_BYTES:
            raise WorkspaceBackupError("backup exceeds maximum total size limit")
        expected[rel_path] = (byte_count, digest)

    if computed_total != total_bytes:
        raise WorkspaceBackupError("backup manifest total_bytes does not match entries")
    if "workspace.json" not in expected:
        raise WorkspaceBackupError("backup manifest is missing required workspace.json")

    actual_files: set[str] = set()
    for current_root, subdirs, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(current_root)
        rel_current = "" if current == root else current.relative_to(root).as_posix()
        subdirs.sort()
        for subdir in subdirs:
            _require_private_dir(current / subdir)
            rel_dir = subdir if not rel_current else f"{rel_current}/{subdir}"
            _validate_relative_backup_path(f"{rel_dir}/placeholder")
        for filename in sorted(filenames):
            if current == root and filename == MANIFEST_FILENAME:
                continue
            rel_file = filename if not rel_current else f"{rel_current}/{filename}"
            _validate_relative_backup_path(rel_file)
            if rel_file not in expected:
                raise WorkspaceBackupError(f"unexpected file present in backup: {rel_file}")
            expected_bytes, expected_sha = expected[rel_file]
            content = _read_private_regular_bytes(current / filename, max_bytes=MAX_RUN_BYTES)
            if len(content) != expected_bytes:
                raise WorkspaceBackupError(f"byte count mismatch in backed-up file: {rel_file}")
            if hashlib.sha256(content).hexdigest() != expected_sha:
                raise WorkspaceBackupError(f"SHA-256 mismatch in backed-up file: {rel_file}")
            if rel_file.endswith(".json"):
                _parse_strict_json(content, rel_file)
            actual_files.add(rel_file)

    missing = sorted(set(expected) - actual_files)
    if missing:
        raise WorkspaceBackupError(f"missing backed-up file(s): {', '.join(missing[:5])}")

    try:
        read_metadata(root)
    except WorkspaceError as exc:
        raise WorkspaceBackupError(f"backed-up workspace metadata is invalid: {exc}") from exc

    registry_file = root / "registry.json"
    if registry_file.exists():
        try:
            registry = read_registry(root)
        except Exception as exc:
            raise WorkspaceBackupError(f"backed-up registry metadata is invalid: {exc}") from exc
        for snapshot_id, snapshot in sorted(registry.get("snapshots", {}).items()):
            directory = snapshot.get("directory")
            expected_fp = snapshot.get("input_fingerprint")
            dataset_path = root / "datasets" / str(directory) / "dataset.json"
            dataset_raw = _read_private_regular_bytes(dataset_path, max_bytes=MAX_RUN_BYTES)
            parsed = validate_value(
                _parse_strict_json(dataset_raw, f"datasets/{directory}/dataset.json")
            )
            if not parsed.valid or parsed.data is None:
                raise WorkspaceBackupError(f"backed-up dataset {directory!r} failed validation")
            canonical = json.dumps(
                _canonical_input(parsed.data),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            if hashlib.sha256(canonical).hexdigest() != expected_fp:
                raise WorkspaceBackupError(f"backed-up snapshot {snapshot_id} fingerprint mismatch")

    return {
        "backup_schema_version": BACKUP_SCHEMA_VERSION,
        "valid": True,
        "path": str(root),
        "entry_count": entry_count,
        "total_bytes": total_bytes,
        "workspace_verified": True,
    }
