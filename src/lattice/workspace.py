"""Private, local-only Lattice workspace storage."""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any

WORKSPACE_FORMAT = 1
MAX_WORKSPACE_METADATA_BYTES = 1024 * 1024
MAX_WORKSPACE_DATASETS = 10_000
_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


class WorkspaceError(ValueError):
    """An unsafe or invalid workspace operation."""


def data_home() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "lattice"


def xdg_paths() -> dict[str, Path]:
    """Return private Lattice directories under each standard XDG base."""
    bases = {
        "config": Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")),
        "data": Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")),
        "cache": Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")),
        "state": Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")),
    }
    if any(not base.is_absolute() for base in bases.values()):
        raise WorkspaceError("XDG base directories must be absolute paths")
    for base in bases.values():
        current = Path(base.anchor)
        for part in base.parts[1:]:
            current /= part
            if current.is_symlink():
                raise WorkspaceError("XDG base directory paths must not contain symbolic links")
    return {key: base / "lattice" for key, base in bases.items()}


def workspace_path(name: str | None = None) -> Path:
    selected = name or os.environ.get("LATTICE_WORKSPACE", "default")
    if not _NAME.fullmatch(selected) or selected in {".", ".."}:
        raise WorkspaceError("workspace name must use letters, digits, dot, underscore, or hyphen")
    paths = xdg_paths()
    root = paths["data"]
    if any(path.is_symlink() or path.parent.is_symlink() for path in paths.values()):
        raise WorkspaceError("workspace data directory must not be a symbolic link")
    workspace = root / "workspaces" / selected
    for candidate in (root, root / "workspaces", workspace):
        if candidate.is_symlink():
            raise WorkspaceError("workspace paths must not contain symbolic links")
    return workspace


def _private_mkdir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir():
        raise WorkspaceError(f"unsafe workspace directory: {path}")
    if path.stat().st_mode & 0o077:
        raise WorkspaceError(f"workspace directory permissions are too broad: {path}")


def initialize(name: str | None = None) -> Path:
    path = workspace_path(name)
    old_mask = os.umask(0o077)
    try:
        for app_directory in xdg_paths().values():
            _private_mkdir(app_directory)
        for directory in (
            path.parent.parent,
            path.parent,
            path,
            path / "datasets",
            path / "investigations",
            path / "runs",
            path / "reports",
        ):
            _private_mkdir(directory)
        metadata = path / "workspace.json"
        if not metadata.exists():
            atomic_write(metadata, {"format": WORKSPACE_FORMAT, "name": path.name, "datasets": []})
    finally:
        os.umask(old_mask)
    return path


def atomic_write(path: Path, value: Any) -> None:
    """Atomically write JSON with private permissions and no symlink replacement."""
    if path.is_symlink():
        raise WorkspaceError(f"refusing to write through symbolic link: {path}")
    _private_mkdir(path.parent)
    old_mask = os.umask(0o077)
    try:
        fd, temporary_name = tempfile.mkstemp(prefix=".lattice-", dir=path.parent)
    finally:
        os.umask(old_mask)
    temporary = Path(temporary_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=True, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def read_metadata(path: Path) -> dict[str, Any]:
    metadata_path = path / "workspace.json"
    try:
        metadata_info = metadata_path.lstat()
    except OSError as exc:
        raise WorkspaceError("workspace metadata is missing or invalid; run lattice init") from exc
    if not stat.S_ISREG(metadata_info.st_mode):
        raise WorkspaceError("workspace metadata must be a regular file, not a symbolic link")
    if stat.S_IMODE(metadata_info.st_mode) != 0o600:
        raise WorkspaceError("workspace metadata permissions must be 0600")
    if metadata_info.st_size > MAX_WORKSPACE_METADATA_BYTES:
        raise WorkspaceError("workspace metadata exceeds its size limit")
    try:
        data = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise WorkspaceError("workspace metadata is missing or invalid; run lattice init") from exc
    if not isinstance(data, dict) or data.get("format") != WORKSPACE_FORMAT:
        raise WorkspaceError("unsupported workspace metadata format")
    datasets = data.get("datasets")
    if (
        not isinstance(datasets, list)
        or len(datasets) > MAX_WORKSPACE_DATASETS
        or any(
            not isinstance(item, str) or not _NAME.fullmatch(item) or item in {".", ".."}
            for item in datasets
        )
    ):
        raise WorkspaceError("workspace dataset index is invalid")
    return data


def workspace_status(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise WorkspaceError("workspace path must not be a symbolic link")
    if not path.exists():
        return {"initialized": False, "path": str(path), "datasets": []}
    if path.is_symlink() or not path.is_dir():
        raise WorkspaceError("workspace path must be a real directory")
    metadata = read_metadata(path)
    names = metadata.get("datasets", [])
    datasets = [name for name in names if isinstance(name, str)]
    return {"initialized": True, "path": str(path), "datasets": datasets}


def dataset_file(name: str) -> Path:
    """Return a validated dataset file inside the selected workspace."""
    if not _NAME.fullmatch(name) or name in {".", ".."}:
        raise WorkspaceError("invalid workspace dataset name")
    root = workspace_path()
    metadata = read_metadata(root)
    if name not in metadata["datasets"]:
        raise WorkspaceError("dataset is not registered in the workspace")
    directory = root / "datasets" / name
    candidate = directory / "dataset.json"
    if (
        directory.is_symlink()
        or not directory.is_dir()
        or candidate.is_symlink()
        or not candidate.is_file()
    ):
        raise WorkspaceError("workspace dataset files must be regular files in real directories")
    if stat.S_IMODE(candidate.stat().st_mode) & 0o077:
        raise WorkspaceError("workspace dataset permissions are broader than 0600")
    return candidate


def check_workspace(path: Path) -> list[str]:
    issues: list[str] = []
    if path.is_symlink():
        return ["Workspace path must not be a symbolic link."]
    if not path.exists():
        return ["Workspace is not initialized; run lattice init."]
    for candidate in (path, path / "datasets", path / "reports"):
        try:
            info = candidate.lstat()
        except OSError:
            issues.append(f"Missing workspace directory: {candidate}")
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            issues.append(f"Unsafe workspace directory: {candidate}")
        elif stat.S_IMODE(info.st_mode) & 0o077:
            issues.append(f"Permissions should be 0700: {candidate}")
    try:
        metadata = read_metadata(path)
    except WorkspaceError as exc:
        issues.append(str(exc))
        metadata = {}
    metadata_file = path / "workspace.json"
    if metadata_file.exists() and stat.S_IMODE(metadata_file.stat().st_mode) != 0o600:
        issues.append(f"Permissions should be 0600: {metadata_file}")
    annotation_file = path / "investigations.json"
    try:
        annotation_info = annotation_file.lstat()
    except FileNotFoundError:
        annotation_info = None
    if annotation_info is not None:
        if not stat.S_ISREG(annotation_info.st_mode):
            issues.append(f"Unsafe analyst annotation state file: {annotation_file}")
        elif stat.S_IMODE(annotation_info.st_mode) != 0o600:
            issues.append(f"Permissions should be 0600: {annotation_file}")
    for name in metadata.get("datasets", []):
        directory = path / "datasets" / name
        if directory.is_symlink() or not directory.is_dir():
            issues.append(f"Unsafe dataset directory: {directory}")
            continue
        if stat.S_IMODE(directory.stat().st_mode) != 0o700:
            issues.append(f"Permissions should be 0700: {directory}")
        for filename in ("dataset.json", "collection.json"):
            file_path = directory / filename
            try:
                file_info = file_path.lstat()
            except OSError:
                issues.append(f"Missing dataset file: {file_path}")
                continue
            if not stat.S_ISREG(file_info.st_mode):
                issues.append(f"Unsafe dataset file: {file_path}")
            elif stat.S_IMODE(file_info.st_mode) != 0o600:
                issues.append(f"Permissions should be 0600: {file_path}")
    for app_directory in xdg_paths().values():
        try:
            info = app_directory.lstat()
        except OSError:
            issues.append(f"Missing XDG application directory: {app_directory}")
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            issues.append(f"Unsafe XDG application directory: {app_directory}")
        elif stat.S_IMODE(info.st_mode) & 0o077:
            issues.append(f"Permissions should be 0700: {app_directory}")
    # Imported here to keep workspace.py independent of the lifecycle layer at import time.
    from lattice import lifecycle

    try:
        lifecycle.read_registry(path)
    except (WorkspaceError, lifecycle.LifecycleError) as exc:
        issues.append(f"Lifecycle registry problem: {exc}")
    else:
        issues.extend(
            lifecycle.check_lifecycle(path, workspace_datasets=set(metadata.get("datasets", [])))
        )
    return issues
