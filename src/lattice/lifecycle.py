"""Persistent, local-only dataset, snapshot, investigation, and run registry.

This module is the JSON persistence layer for the investigation lifecycle. It
deliberately stays file based: the workspace remains a private directory tree of
small, versioned JSON documents written through :func:`lattice.workspace.atomic_write`.
It provides no database, network, or multi-writer transaction guarantee.

Storage layout below the workspace root::

    registry.json                  dataset and snapshot index (format 1)
    investigations/<INV-ID>.json   persistent investigation records
    runs/<RUN-ID>.json             recorded analysis-run provenance
    datasets/<directory>/          existing normalized dataset + collection files
    investigations.json            existing analyst annotation state (unchanged)

``registry.json`` is additive and is derived from the existing workspace dataset
index when it is first needed, so workspaces created before this milestone keep
working without a migration step.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from lattice.input import validate_value
from lattice.models import DirectoryDataset
from lattice.workspace import WorkspaceError, atomic_write

LIFECYCLE_FORMAT = 1
MAX_ENTITY_BYTES = 4 * 1024 * 1024
# A recorded run embeds the rendered report document, whose own cap is 32 MiB.
# Leave bounded room for the surrounding provenance metadata.
MAX_RUN_BYTES = 40 * 1024 * 1024
MAX_DATASETS = 10_000
MAX_SNAPSHOTS = 100_000
MAX_INVESTIGATIONS = 10_000
MAX_RUNS = 100_000
MAX_COMPARISONS = 1_000
MAX_TITLE_LENGTH = 256
MAX_ANALYST_LENGTH = 128
MAX_NOTE_LENGTH = 4096
MAX_HISTORY = 1_000
MAX_NOTES = 500
ENTITY_ID_PATTERN = re.compile(r"^(?:DS|SNP|INV|RUN)-[A-Za-z0-9]{8,32}$")
DATASET_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

INVESTIGATION_STATUSES = {"open", "active", "closed"}
INVESTIGATION_TRANSITIONS = {
    "open": {"active", "closed"},
    "active": {"open", "closed"},
    "closed": {"open"},
}


class LifecycleError(ValueError):
    """Invalid, unsafe, or inconsistent lifecycle state."""


@dataclass(frozen=True, slots=True)
class DatasetReference:
    """A resolved dataset/snapshot pair used by analysis and investigations."""

    dataset_id: str
    dataset_name: str
    snapshot_id: str
    directory: str
    input_fingerprint: str
    object_count: int
    relationship_count: int


def _now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _new_id(prefix: str, existing: set[str]) -> str:
    for _ in range(16):
        candidate = f"{prefix}-{secrets.token_hex(8).upper()}"
        if candidate not in existing:
            return candidate
    raise LifecycleError("could not allocate a unique identifier")


def _clean_text(value: object, label: str, maximum: int, *, required: bool = True) -> str:
    if not isinstance(value, str):
        raise LifecycleError(f"{label} must be text")
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        raise LifecycleError(f"{label} must not contain control characters")
    if any(0xD800 <= ord(character) <= 0xDFFF for character in value):
        raise LifecycleError(f"{label} must contain valid Unicode scalar values")
    if required and not value.strip():
        raise LifecycleError(f"{label} must not be empty")
    if len(value) > maximum:
        raise LifecycleError(f"{label} must be at most {maximum} characters")
    return value


def _clean_optional(value: object, label: str, maximum: int) -> str | None:
    if value is None:
        return None
    return _clean_text(value, label, maximum)


def _require_workspace(root: Path) -> None:
    if not (root / "workspace.json").is_file():
        raise LifecycleError("workspace is not initialized; run lattice init")


def registry_path(root: Path) -> Path:
    return root / "registry.json"


def investigations_directory(root: Path) -> Path:
    return root / "investigations"


def runs_directory(root: Path) -> Path:
    return root / "runs"


def dataset_directory(root: Path, directory: str) -> Path:
    if not DATASET_NAME_PATTERN.fullmatch(directory) or directory in {".", ".."}:
        raise LifecycleError("invalid dataset directory name")
    return root / "datasets" / directory


def _load_object(path: Path, label: str, *, maximum: int = MAX_ENTITY_BYTES) -> dict[str, Any]:
    """Read one bounded, owner-only JSON object without following symlinks."""
    if path.is_symlink():
        raise LifecycleError(f"{label} must not be a symbolic link")
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise LifecycleError(f"{label} is missing") from exc
    if not stat.S_ISREG(info.st_mode):
        raise LifecycleError(f"{label} must be a regular file")
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise LifecycleError(f"{label} permissions must be 0600")
    if info.st_size > maximum:
        raise LifecycleError(f"{label} exceeds its size limit")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LifecycleError(f"{label} is invalid JSON") from exc
    if not isinstance(value, dict):
        raise LifecycleError(f"{label} must contain a JSON object")
    return cast(dict[str, Any], value)


def _write_object(path: Path, value: dict[str, Any]) -> None:
    try:
        atomic_write(path, value)
    except WorkspaceError as exc:
        raise LifecycleError(str(exc)) from exc


def _dataset_fingerprint(dataset: DirectoryDataset) -> str:
    canonical = {
        "schema_version": dataset.schema_version,
        "metadata": dataset.metadata,
        "objects": [
            item.model_dump(mode="json", exclude_none=True)
            for item in sorted(dataset.objects, key=lambda item: item.id)
        ],
        "relationships": [
            item.model_dump(mode="json", exclude_none=True)
            for item in sorted(dataset.relationships, key=lambda item: item.id)
        ],
    }
    encoded = json.dumps(
        canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _empty_registry() -> dict[str, Any]:
    return {"format": LIFECYCLE_FORMAT, "datasets": {}, "snapshots": {}}


def _acquisition_time(collection: dict[str, Any]) -> str | None:
    single = collection.get("lattice_snapshot_time")
    if isinstance(single, str) and single and "," not in single:
        return _clean_optional(single, "acquisition time", 128)
    collected = collection.get("collected")
    if isinstance(collected, str) and collected and "," not in collected:
        return _clean_optional(collected, "acquisition time", 128)
    return None


def _snapshot_limitations(collection: dict[str, Any]) -> list[str]:
    limitations: list[str] = []
    identity_note = collection.get("snapshot_identity_note")
    if isinstance(identity_note, str) and identity_note.strip():
        limitations.append(_clean_text(identity_note, "identity note", MAX_NOTE_LENGTH))
    invalid = collection.get("invalid_records")
    if isinstance(invalid, int) and not isinstance(invalid, bool) and invalid > 0:
        limitations.append(f"{invalid} invalid source record(s) were skipped during import")
    unsupported = collection.get("unsupported_fields")
    if isinstance(unsupported, int) and not isinstance(unsupported, bool) and unsupported > 0:
        limitations.append(
            f"{unsupported} unsupported source field(s) were discarded during normalization"
        )
    skipped = collection.get("source_entries_skipped")
    if isinstance(skipped, int) and not isinstance(skipped, bool) and skipped > 0:
        limitations.append(f"{skipped} unsupported archive entry or entries were skipped")
    return limitations


def _validate_registry(value: dict[str, Any]) -> dict[str, Any]:
    if value.get("format") != LIFECYCLE_FORMAT:
        raise LifecycleError("unsupported lifecycle registry format")
    datasets = value.get("datasets")
    snapshots = value.get("snapshots")
    if not isinstance(datasets, dict) or not isinstance(snapshots, dict):
        raise LifecycleError("lifecycle registry indexes are invalid")
    if len(datasets) > MAX_DATASETS or len(snapshots) > MAX_SNAPSHOTS:
        raise LifecycleError("lifecycle registry exceeds its entry limit")
    names: set[str] = set()
    directories: set[str] = set()
    for dataset_id, record in datasets.items():
        if not isinstance(dataset_id, str) or not ENTITY_ID_PATTERN.fullmatch(dataset_id):
            raise LifecycleError("lifecycle registry has an invalid dataset identifier")
        if dataset_id[:2] != "DS":
            raise LifecycleError("lifecycle registry dataset identifiers must use the DS prefix")
        if not isinstance(record, dict):
            raise LifecycleError("lifecycle registry dataset record is invalid")
        if record.get("dataset_id") != dataset_id:
            raise LifecycleError("lifecycle registry dataset identifier does not match its key")
        name = _clean_text(record.get("name"), "dataset name", 128)
        if not DATASET_NAME_PATTERN.fullmatch(name) or name in {".", ".."}:
            raise LifecycleError("lifecycle registry has an invalid dataset name")
        if name in names:
            raise LifecycleError(f"duplicate dataset name in lifecycle registry: {name}")
        names.add(name)
        snapshot_ids = record.get("snapshots")
        if not isinstance(snapshot_ids, list) or any(
            not isinstance(item, str) or not ENTITY_ID_PATTERN.fullmatch(item)
            for item in snapshot_ids
        ):
            raise LifecycleError("lifecycle registry dataset snapshot index is invalid")
        if len(snapshot_ids) != len(set(snapshot_ids)):
            raise LifecycleError("lifecycle registry contains a duplicate snapshot reference")
        for snapshot_id in snapshot_ids:
            if snapshot_id not in snapshots:
                raise LifecycleError("lifecycle registry dataset references an unknown snapshot")
    for snapshot_id, record in snapshots.items():
        if not isinstance(snapshot_id, str) or not ENTITY_ID_PATTERN.fullmatch(snapshot_id):
            raise LifecycleError("lifecycle registry has an invalid snapshot identifier")
        if snapshot_id[:3] != "SNP":
            raise LifecycleError("lifecycle registry snapshot identifiers must use the SNP prefix")
        if not isinstance(record, dict):
            raise LifecycleError("lifecycle registry snapshot record is invalid")
        if record.get("snapshot_id") != snapshot_id:
            raise LifecycleError("lifecycle registry snapshot identifier does not match its key")
        dataset_id = record.get("dataset_id")
        if not isinstance(dataset_id, str) or dataset_id not in datasets:
            raise LifecycleError("lifecycle registry snapshot references an unknown dataset")
        if snapshot_id not in datasets[dataset_id]["snapshots"]:
            raise LifecycleError("lifecycle registry dataset omits one of its snapshots")
        directory = record.get("directory")
        if not isinstance(directory, str) or not DATASET_NAME_PATTERN.fullmatch(directory):
            raise LifecycleError("lifecycle registry has an invalid snapshot directory")
        if directory in directories:
            raise LifecycleError("lifecycle registry maps two snapshots to one directory")
        directories.add(directory)
        for field in ("object_count", "relationship_count"):
            count = record.get(field)
            if not isinstance(count, int) or isinstance(count, bool) or count < 0:
                raise LifecycleError(f"lifecycle registry snapshot {field} is invalid")
        fingerprint = record.get("input_fingerprint")
        if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise LifecycleError("lifecycle registry snapshot fingerprint is invalid")
        complete = record.get("complete")
        if complete is not None and not isinstance(complete, bool):
            raise LifecycleError("lifecycle registry snapshot completeness is invalid")
        for field in ("created_at", "acquired_at"):
            timestamp = record.get(field)
            if timestamp is not None and not isinstance(timestamp, str):
                raise LifecycleError(f"lifecycle registry snapshot {field} is invalid")
        if not isinstance(record.get("source"), dict):
            raise LifecycleError("lifecycle registry snapshot source metadata is invalid")
        limitations = record.get("limitations")
        if not isinstance(limitations, list) or any(
            not isinstance(item, str) for item in limitations
        ):
            raise LifecycleError("lifecycle registry snapshot limitations are invalid")
    return value


def _derive_registry(root: Path, workspace_datasets: list[str]) -> dict[str, Any]:
    """Build registry metadata from dataset directories created before this layer."""
    registry = _empty_registry()
    for directory in sorted(workspace_datasets):
        if not DATASET_NAME_PATTERN.fullmatch(directory) or directory in {".", ".."}:
            continue
        base = root / "datasets" / directory
        collection: dict[str, Any] = {}
        dataset: DirectoryDataset | None = None
        try:
            candidate = base / "collection.json"
            if candidate.is_file() and not candidate.is_symlink():
                loaded = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    collection = cast(dict[str, Any], loaded)
            candidate = base / "dataset.json"
            if candidate.is_file() and not candidate.is_symlink():
                checked = validate_value(json.loads(candidate.read_text(encoding="utf-8")))
                if checked.valid:
                    dataset = checked.data
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            collection = {}
        dataset_id = _new_id("DS", set(registry["datasets"]))
        snapshot_id = _new_id("SNP", set(registry["snapshots"]))
        created_at = _now()
        registry["datasets"][dataset_id] = {
            "dataset_id": dataset_id,
            "name": directory,
            "created_at": created_at,
            "snapshots": [snapshot_id],
        }
        registry["snapshots"][snapshot_id] = {
            "snapshot_id": snapshot_id,
            "dataset_id": dataset_id,
            "created_at": created_at,
            "acquired_at": _acquisition_time(collection),
            "directory": directory,
            "input_fingerprint": (
                _dataset_fingerprint(dataset)
                if dataset is not None
                else hashlib.sha256(b"").hexdigest()
            ),
            "object_count": len(dataset.objects) if dataset is not None else 0,
            "relationship_count": len(dataset.relationships) if dataset is not None else 0,
            "complete": (
                collection.get("lattice_snapshot_complete")
                if isinstance(collection.get("lattice_snapshot_complete"), bool)
                else None
            ),
            "source": collection,
            "limitations": _snapshot_limitations(collection),
        }
    return registry


def read_registry(root: Path, *, create_missing: bool = True) -> dict[str, Any]:
    """Read the lifecycle registry, deriving and storing it for older workspaces."""
    path = registry_path(root)
    if not path.exists():
        if not create_missing:
            raise LifecycleError("workspace lifecycle registry is missing; run lattice doctor")
        try:
            workspace_metadata = json.loads((root / "workspace.json").read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise LifecycleError(
                "workspace metadata is missing or invalid; run lattice init"
            ) from exc
        datasets = (
            workspace_metadata.get("datasets") if isinstance(workspace_metadata, dict) else None
        )
        if not isinstance(datasets, list):
            raise LifecycleError("workspace metadata dataset index is invalid")
        registry = _derive_registry(root, [item for item in datasets if isinstance(item, str)])
        _write_object(path, registry)
        return registry
    return _validate_registry(_load_object(path, "lifecycle registry"))


def write_registry(root: Path, registry: dict[str, Any]) -> None:
    _validate_registry(registry)
    _write_object(registry_path(root), registry)


def register_snapshot(
    root: Path,
    *,
    dataset_name: str,
    directory: str,
    collection: dict[str, Any],
    dataset: DirectoryDataset,
) -> tuple[str, str]:
    """Register one stored dataset directory as a snapshot of a logical dataset.

    The first import of a logical dataset creates its stable dataset identity.
    Later imports with the same logical name add snapshots instead of replacing
    or reusing the earlier evidence. Neither the dataset nor snapshot identity is
    derived from mutable labels after creation.
    """
    name = _clean_text(dataset_name, "dataset name", 128)
    if not DATASET_NAME_PATTERN.fullmatch(name) or name in {".", ".."}:
        raise LifecycleError("dataset name must use letters, digits, dot, underscore, or hyphen")
    if not DATASET_NAME_PATTERN.fullmatch(directory) or directory in {".", ".."}:
        raise LifecycleError("invalid snapshot directory name")
    registry = read_registry(root)
    if any(item["directory"] == directory for item in registry["snapshots"].values()):
        raise LifecycleError("snapshot directory is already registered")
    dataset_record = next(
        (item for item in registry["datasets"].values() if item["name"] == name), None
    )
    if dataset_record is None:
        dataset_id = _new_id("DS", set(registry["datasets"]))
        dataset_record = {
            "dataset_id": dataset_id,
            "name": name,
            "created_at": _now(),
            "snapshots": [],
        }
        registry["datasets"][dataset_id] = dataset_record
    dataset_id = cast(str, dataset_record["dataset_id"])
    snapshot_id = _new_id("SNP", set(registry["snapshots"]))
    record = {
        "snapshot_id": snapshot_id,
        "dataset_id": dataset_id,
        "created_at": _now(),
        "acquired_at": _acquisition_time(collection),
        "directory": directory,
        "input_fingerprint": _dataset_fingerprint(dataset),
        "object_count": len(dataset.objects),
        "relationship_count": len(dataset.relationships),
        "complete": (
            collection.get("lattice_snapshot_complete")
            if isinstance(collection.get("lattice_snapshot_complete"), bool)
            else None
        ),
        "source": collection,
        "limitations": _snapshot_limitations(collection),
    }
    snapshots = cast(list[str], dataset_record["snapshots"])
    dataset_record["snapshots"] = [*snapshots, snapshot_id]
    registry["snapshots"][snapshot_id] = record
    write_registry(root, registry)
    return dataset_id, snapshot_id


def discard_snapshot(root: Path, directory: str) -> None:
    """Remove one snapshot registration during a failed import rollback.

    This never removes evidence files; the import command removes the dataset
    directory only after this index entry is gone. It is intended solely for
    rollback of a registration created by the same operation.
    """
    registry = read_registry(root)
    snapshot = next(
        (item for item in registry["snapshots"].values() if item["directory"] == directory),
        None,
    )
    if snapshot is None:
        return
    snapshot_id = cast(str, snapshot["snapshot_id"])
    dataset_id = cast(str, snapshot["dataset_id"])
    registry["snapshots"].pop(snapshot_id, None)
    dataset = registry["datasets"].get(dataset_id)
    if isinstance(dataset, dict):
        dataset["snapshots"] = [
            item for item in cast(list[str], dataset["snapshots"]) if item != snapshot_id
        ]
        if not dataset["snapshots"]:
            registry["datasets"].pop(dataset_id, None)
    write_registry(root, registry)


def list_datasets(root: Path) -> list[dict[str, Any]]:
    registry = read_registry(root)
    items: list[dict[str, Any]] = []
    for record in registry["datasets"].values():
        snapshot_ids = cast(list[str], record["snapshots"])
        items.append(
            {
                "dataset_id": record["dataset_id"],
                "name": record["name"],
                "created_at": record["created_at"],
                "snapshot_count": len(snapshot_ids),
                "latest_snapshot_id": snapshot_ids[-1] if snapshot_ids else None,
            }
        )
    return sorted(items, key=lambda item: str(item["name"]))


def _find_dataset(registry: dict[str, Any], identifier: str) -> dict[str, Any] | None:
    record = registry["datasets"].get(identifier)
    if isinstance(record, dict):
        return record
    return next(
        (item for item in registry["datasets"].values() if item["name"] == identifier), None
    )


def get_dataset(root: Path, identifier: str) -> dict[str, Any]:
    registry = read_registry(root)
    record = _find_dataset(registry, identifier)
    if record is None:
        raise LifecycleError("no such dataset; run lattice dataset list")
    snapshot_ids = cast(list[str], record["snapshots"])
    snapshots = [registry["snapshots"][item] for item in snapshot_ids]
    return {
        "dataset_id": record["dataset_id"],
        "name": record["name"],
        "created_at": record["created_at"],
        "snapshots": [
            {
                "snapshot_id": item["snapshot_id"],
                "directory": item["directory"],
                "created_at": item["created_at"],
                "acquired_at": item["acquired_at"],
                "object_count": item["object_count"],
                "relationship_count": item["relationship_count"],
                "input_fingerprint": item["input_fingerprint"],
                "complete": item["complete"],
                "limitations": item["limitations"],
            }
            for item in snapshots
        ],
    }


def list_snapshots(root: Path, *, dataset: str | None = None) -> list[dict[str, Any]]:
    registry = read_registry(root)
    selected: set[str] | None = None
    if dataset is not None:
        record = _find_dataset(registry, dataset)
        if record is None:
            raise LifecycleError("no such dataset; run lattice dataset list")
        selected = {cast(str, record["dataset_id"])}
    items = [
        {
            "snapshot_id": item["snapshot_id"],
            "dataset_id": item["dataset_id"],
            "dataset_name": registry["datasets"][item["dataset_id"]]["name"],
            "directory": item["directory"],
            "created_at": item["created_at"],
            "acquired_at": item["acquired_at"],
            "object_count": item["object_count"],
            "relationship_count": item["relationship_count"],
            "input_fingerprint": item["input_fingerprint"],
            "complete": item["complete"],
        }
        for item in registry["snapshots"].values()
        if selected is None or item["dataset_id"] in selected
    ]
    return sorted(items, key=lambda item: (str(item["created_at"]), str(item["snapshot_id"])))


def get_snapshot(root: Path, identifier: str) -> dict[str, Any]:
    registry = read_registry(root)
    record = registry["snapshots"].get(identifier)
    if record is None:
        record = next(
            (item for item in registry["snapshots"].values() if item["directory"] == identifier),
            None,
        )
    if record is None:
        raise LifecycleError("no such snapshot; run lattice snapshot list")
    dataset = registry["datasets"][record["dataset_id"]]
    return {
        **record,
        "dataset_name": dataset["name"],
    }


def resolve_dataset(root: Path, identifier: str) -> DatasetReference:
    """Resolve a logical dataset name, dataset ID, snapshot ID, or directory.

    Dataset names and identifiers take precedence over snapshot directory names.
    A dataset's latest snapshot is intentionally selected when the caller names
    the dataset, even when an older snapshot uses the same directory name. Use an
    exact snapshot identifier to select an older snapshot.
    """
    registry = read_registry(root)
    record = _find_dataset(registry, identifier)
    snapshot: dict[str, Any]
    if record is not None:
        snapshot_ids = cast(list[str], record["snapshots"])
        if not snapshot_ids:
            raise LifecycleError("dataset has no registered snapshots")
        snapshot = cast(dict[str, Any], registry["snapshots"][snapshot_ids[-1]])
    else:
        found = registry["snapshots"].get(identifier)
        if found is None:
            found = next(
                (
                    item
                    for item in registry["snapshots"].values()
                    if item["directory"] == identifier
                ),
                None,
            )
        if found is None:
            raise LifecycleError("no such dataset; run lattice dataset list")
        snapshot = found
    dataset = registry["datasets"][cast(str, snapshot["dataset_id"])]
    return DatasetReference(
        dataset_id=cast(str, dataset["dataset_id"]),
        dataset_name=cast(str, dataset["name"]),
        snapshot_id=cast(str, snapshot["snapshot_id"]),
        directory=cast(str, snapshot["directory"]),
        input_fingerprint=cast(str, snapshot["input_fingerprint"]),
        object_count=cast(int, snapshot["object_count"]),
        relationship_count=cast(int, snapshot["relationship_count"]),
    )


def dataset_reference(root: Path, identifier: str) -> DatasetReference | None:
    """Return a dataset reference, or ``None`` for an unregistered file input."""
    try:
        return resolve_dataset(root, identifier)
    except (LifecycleError, WorkspaceError):
        return None


def _validate_investigation(value: dict[str, Any]) -> dict[str, Any]:
    if value.get("format") != LIFECYCLE_FORMAT:
        raise LifecycleError("unsupported investigation record format")
    investigation_id = value.get("investigation_id")
    if (
        not isinstance(investigation_id, str)
        or not ENTITY_ID_PATTERN.fullmatch(investigation_id)
        or not investigation_id.startswith("INV-")
    ):
        raise LifecycleError("investigation identifier is invalid")
    _clean_text(value.get("title"), "investigation title", MAX_TITLE_LENGTH)
    status = value.get("status")
    if status not in INVESTIGATION_STATUSES:
        raise LifecycleError("investigation status is invalid")
    for field in ("created_at", "updated_at"):
        if not isinstance(value.get(field), str):
            raise LifecycleError(f"investigation {field} is invalid")
    if _clean_optional(value.get("created_by"), "analyst identity", MAX_ANALYST_LENGTH) is None:
        value["created_by"] = None
    for field, maximum in (
        ("datasets", MAX_INVESTIGATIONS),
        ("snapshots", MAX_RUNS),
        ("run_ids", MAX_RUNS),
        ("notes", MAX_NOTES),
        ("history", MAX_HISTORY),
    ):
        items = value.get(field)
        if not isinstance(items, list) or len(items) > maximum:
            raise LifecycleError(f"investigation {field} is invalid")
    comparisons = value.setdefault("comparisons", [])
    if not isinstance(comparisons, list) or len(comparisons) > MAX_COMPARISONS:
        raise LifecycleError("investigation comparisons are invalid")
    for item in value["datasets"]:
        if not isinstance(item, dict) or not isinstance(item.get("dataset_id"), str):
            raise LifecycleError("investigation dataset reference is invalid")
        _clean_text(item.get("name"), "dataset name", 128)
    for item in value["snapshots"]:
        if not isinstance(item, dict) or not isinstance(item.get("snapshot_id"), str):
            raise LifecycleError("investigation snapshot reference is invalid")
        if not isinstance(item.get("dataset_id"), str):
            raise LifecycleError("investigation snapshot dataset reference is invalid")
    if any(not isinstance(item, str) for item in value["run_ids"]):
        raise LifecycleError("investigation run references are invalid")
    for item in comparisons:
        if not isinstance(item, dict):
            raise LifecycleError("investigation comparison reference is invalid")
        for field in (
            "run_id",
            "before_snapshot_id",
            "after_snapshot_id",
            "before_fingerprint",
            "after_fingerprint",
            "comparison_schema_version",
            "created_at",
        ):
            if not isinstance(item.get(field), str) or not item[field]:
                raise LifecycleError(f"investigation comparison {field} is invalid")
        if not all(
            re.fullmatch(r"[0-9a-f]{64}", cast(str, item[field]))
            for field in ("before_fingerprint", "after_fingerprint")
        ):
            raise LifecycleError("investigation comparison fingerprint is invalid")
        if not isinstance(item.get("analysis_configuration"), dict):
            raise LifecycleError("investigation comparison configuration is invalid")
        _clean_optional(item.get("recorded_by"), "analyst identity", MAX_ANALYST_LENGTH)
    for item in value["notes"]:
        if not isinstance(item, dict) or not isinstance(item.get("at"), str):
            raise LifecycleError("investigation note is invalid")
        _clean_text(item.get("text"), "investigation note", MAX_NOTE_LENGTH)
        _clean_optional(item.get("by"), "analyst identity", MAX_ANALYST_LENGTH)
    for item in value["history"]:
        if not isinstance(item, dict):
            raise LifecycleError("investigation history entry is invalid")
        if item.get("from") not in INVESTIGATION_STATUSES or item.get("to") not in (
            INVESTIGATION_STATUSES
        ):
            raise LifecycleError("investigation history status is invalid")
        if not isinstance(item.get("at"), str):
            raise LifecycleError("investigation history timestamp is invalid")
        _clean_optional(item.get("by"), "analyst identity", MAX_ANALYST_LENGTH)
    return value


def _investigation_path(root: Path, investigation_id: str) -> Path:
    if not ENTITY_ID_PATTERN.fullmatch(investigation_id) or not investigation_id.startswith("INV-"):
        raise LifecycleError("invalid investigation identifier")
    return investigations_directory(root) / f"{investigation_id}.json"


def read_investigation(root: Path, investigation_id: str) -> dict[str, Any]:
    return _validate_investigation(
        _load_object(_investigation_path(root, investigation_id), "investigation record")
    )


def _write_investigation(root: Path, value: dict[str, Any]) -> None:
    _validate_investigation(value)
    _write_object(_investigation_path(root, cast(str, value["investigation_id"])), value)


def list_investigations(root: Path, *, status: str | None = None) -> list[dict[str, Any]]:
    if status is not None and status not in INVESTIGATION_STATUSES:
        raise LifecycleError("status must be open, active, or closed")
    directory = investigations_directory(root)
    if not directory.exists():
        return []
    if directory.is_symlink() or not directory.is_dir():
        raise LifecycleError("investigation directory is unsafe")
    if stat.S_IMODE(directory.stat().st_mode) != 0o700:
        raise LifecycleError("investigation directory permissions must be 0700")
    items: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.json")):
        record = _validate_investigation(_load_object(path, "investigation record"))
        if record["investigation_id"] != path.stem:
            raise LifecycleError("investigation identifier does not match its filename")
        if status is None or record["status"] == status:
            items.append(
                {
                    "investigation_id": record["investigation_id"],
                    "title": record["title"],
                    "status": record["status"],
                    "created_at": record["created_at"],
                    "updated_at": record["updated_at"],
                    "dataset_count": len(record["datasets"]),
                    "run_count": len(record["run_ids"]),
                    "comparison_count": len(record.get("comparisons", [])),
                }
            )
    if len(items) > MAX_INVESTIGATIONS:
        raise LifecycleError("workspace exceeds the investigation count limit")
    return sorted(items, key=lambda item: (str(item["created_at"]), str(item["investigation_id"])))


def create_investigation(
    root: Path,
    *,
    title: str,
    dataset: str | None = None,
    snapshot: str | None = None,
    created_by: str | None = None,
) -> dict[str, Any]:
    """Create a persistent investigation, optionally attaching existing evidence."""
    _require_workspace(root)
    clean_title = _clean_text(title, "investigation title", MAX_TITLE_LENGTH)
    analyst = _clean_optional(created_by, "analyst identity", MAX_ANALYST_LENGTH)
    existing = {item["investigation_id"] for item in list_investigations(root)}
    investigation_id = _new_id("INV", existing)
    timestamp = _now()
    record: dict[str, Any] = {
        "format": LIFECYCLE_FORMAT,
        "investigation_id": investigation_id,
        "title": clean_title,
        "status": "open",
        "created_at": timestamp,
        "updated_at": timestamp,
        "created_by": analyst,
        "datasets": [],
        "snapshots": [],
        "run_ids": [],
        "comparisons": [],
        "notes": [],
        "history": [
            {
                "at": timestamp,
                "from": "open",
                "to": "open",
                "by": analyst,
                "event": "created",
            }
        ],
    }
    _write_investigation(root, record)
    try:
        if dataset is not None or snapshot is not None:
            # The initial association is part of the creation event; only later
            # explicit attachments add a separate evidence_attached history entry.
            record = attach_to_investigation(
                root,
                investigation_id,
                dataset=dataset,
                snapshot=snapshot,
                by=analyst,
                record_event=False,
            )
    except BaseException:
        _investigation_path(root, investigation_id).unlink(missing_ok=True)
        raise
    return record


def attach_to_investigation(
    root: Path,
    investigation_id: str,
    *,
    dataset: str | None = None,
    snapshot: str | None = None,
    by: str | None = None,
    record_event: bool = True,
) -> dict[str, Any]:
    """Associate a dataset and/or one of its snapshots without altering evidence.

    ``record_event`` is false only while creating an investigation, where the
    initial association is already represented by the creation history entry.
    """
    _require_workspace(root)
    if dataset is None and snapshot is None:
        raise LifecycleError("attach requires --dataset and/or --snapshot")
    analyst = _clean_optional(by, "analyst identity", MAX_ANALYST_LENGTH)
    record = read_investigation(root, investigation_id)
    reference: DatasetReference | None = None
    if snapshot is not None:
        snap = get_snapshot(root, snapshot)
        reference = resolve_dataset(root, cast(str, snap["snapshot_id"]))
        if dataset is not None:
            selected = resolve_dataset(root, dataset)
            if selected.dataset_id != reference.dataset_id:
                raise LifecycleError("snapshot does not belong to the selected dataset")
    elif dataset is not None:
        reference = resolve_dataset(root, dataset)
    if reference is None:
        raise LifecycleError("no dataset or snapshot could be resolved")
    datasets = cast(list[dict[str, Any]], record["datasets"])
    snapshots = cast(list[dict[str, Any]], record["snapshots"])
    changed = False
    if not any(item["dataset_id"] == reference.dataset_id for item in datasets):
        datasets.append({"dataset_id": reference.dataset_id, "name": reference.dataset_name})
        changed = True
    if not any(item["snapshot_id"] == reference.snapshot_id for item in snapshots):
        snapshots.append(
            {
                "snapshot_id": reference.snapshot_id,
                "dataset_id": reference.dataset_id,
                "directory": reference.directory,
            }
        )
        changed = True
    timestamp = _now()
    if changed:
        if record_event:
            history = cast(list[dict[str, Any]], record["history"])
            history.append(
                {
                    "at": timestamp,
                    "from": record["status"],
                    "to": record["status"],
                    "by": analyst,
                    "event": "evidence_attached",
                    "snapshot_id": reference.snapshot_id,
                }
            )
            record["history"] = history[-MAX_HISTORY:]
        record["updated_at"] = timestamp
    _write_investigation(root, record)
    return record


def set_investigation_status(
    root: Path,
    investigation_id: str,
    *,
    status: str,
    note: str | None = None,
    by: str | None = None,
) -> dict[str, Any]:
    """Apply one explicit lifecycle transition and append history."""
    if status not in INVESTIGATION_STATUSES:
        raise LifecycleError("status must be open, active, or closed")
    analyst = _clean_optional(by, "analyst identity", MAX_ANALYST_LENGTH)
    clean_note = _clean_optional(note, "status note", MAX_NOTE_LENGTH)
    record = read_investigation(root, investigation_id)
    current = cast(str, record["status"])
    if status != current and status not in INVESTIGATION_TRANSITIONS[current]:
        raise LifecycleError(f"status transition {current} -> {status} is not permitted")
    timestamp = _now()
    if status != current:
        history = cast(list[dict[str, Any]], record["history"])
        history.append(
            {
                "at": timestamp,
                "from": current,
                "to": status,
                "by": analyst,
                "note": clean_note,
            }
        )
        record["history"] = history[-MAX_HISTORY:]
        record["status"] = status
    if clean_note is not None:
        notes = cast(list[dict[str, Any]], record["notes"])
        notes.append({"at": timestamp, "by": analyst, "text": clean_note})
        record["notes"] = notes[-MAX_NOTES:]
    record["updated_at"] = timestamp
    _write_investigation(root, record)
    return record


def add_run_to_investigation(root: Path, investigation_id: str, run_id: str) -> dict[str, Any]:
    record = read_investigation(root, investigation_id)
    read_run(root, run_id)
    run_ids = cast(list[str], record["run_ids"])
    if run_id not in run_ids:
        run_ids.append(run_id)
    record["run_ids"] = run_ids
    record["updated_at"] = _now()
    _write_investigation(root, record)
    return record


def link_comparison_to_investigation(
    root: Path,
    investigation_id: str,
    *,
    reference: dict[str, Any],
    by: str | None = None,
) -> dict[str, Any]:
    """Attach one recorded comparison reference and history event to an investigation.

    The reference is a bounded provenance summary, not a copy of the comparison
    document. The comparison document itself remains in its immutable analysis
    run (``reference["run_id"]``).
    """
    _require_workspace(root)
    analyst = _clean_optional(by, "analyst identity", MAX_ANALYST_LENGTH)
    record = read_investigation(root, investigation_id)
    run_id = cast(str, reference["run_id"])
    read_run(root, run_id)
    comparisons = cast(list[dict[str, Any]], record["comparisons"])
    if any(item.get("run_id") == run_id for item in comparisons):
        return record
    entry = dict(reference)
    if analyst is not None:
        entry["recorded_by"] = analyst
    comparisons.append(entry)
    record["comparisons"] = comparisons[-MAX_COMPARISONS:]
    timestamp = str(entry["created_at"])
    history = cast(list[dict[str, Any]], record["history"])
    history.append(
        {
            "at": timestamp,
            "from": record["status"],
            "to": record["status"],
            "by": analyst,
            "event": "comparison_recorded",
            "run_id": run_id,
            "before_snapshot_id": entry["before_snapshot_id"],
            "after_snapshot_id": entry["after_snapshot_id"],
        }
    )
    record["history"] = history[-MAX_HISTORY:]
    record["updated_at"] = timestamp
    _write_investigation(root, record)
    return record


def _validate_run(value: dict[str, Any]) -> dict[str, Any]:
    if value.get("format") != LIFECYCLE_FORMAT:
        raise LifecycleError("unsupported analysis-run format")
    run_id = value.get("run_id")
    if (
        not isinstance(run_id, str)
        or not ENTITY_ID_PATTERN.fullmatch(run_id)
        or not run_id.startswith("RUN-")
    ):
        raise LifecycleError("analysis-run identifier is invalid")
    for field in ("created_at", "kind", "tool_version", "input_fingerprint"):
        if not isinstance(value.get(field), str):
            raise LifecycleError(f"analysis-run {field} is invalid")
    if value["kind"] not in {"report", "investigation", "comparison"}:
        raise LifecycleError("analysis-run kind is invalid")
    if not re.fullmatch(r"[0-9a-f]{64}", cast(str, value["input_fingerprint"])):
        raise LifecycleError("analysis-run input fingerprint is invalid")
    dataset = value.get("dataset")
    if dataset is not None and not isinstance(dataset, dict):
        raise LifecycleError("analysis-run dataset reference is invalid")
    datasets = value.get("datasets", [])
    if not isinstance(datasets, list) or len(datasets) > MAX_RUNS:
        raise LifecycleError("analysis-run dataset references are invalid")
    for item in datasets:
        if not isinstance(item, dict) or not all(
            isinstance(item.get(field), str)
            for field in ("dataset_id", "name", "snapshot_id", "directory")
        ):
            raise LifecycleError("analysis-run dataset reference is invalid")
    if value["kind"] == "comparison" and len(datasets) != 2:
        raise LifecycleError("comparison run requires exactly two dataset references")
    for field in ("rule_versions", "analysis_configuration", "result_summary", "reproducibility"):
        if not isinstance(value.get(field), dict):
            raise LifecycleError(f"analysis-run {field} is invalid")
    if not isinstance(value.get("document"), dict):
        raise LifecycleError("analysis-run result document is invalid")
    return value


def _run_path(root: Path, run_id: str) -> Path:
    if not ENTITY_ID_PATTERN.fullmatch(run_id) or not run_id.startswith("RUN-"):
        raise LifecycleError("invalid analysis-run identifier")
    return runs_directory(root) / f"{run_id}.json"


def read_run(root: Path, run_id: str) -> dict[str, Any]:
    return _validate_run(
        _load_object(_run_path(root, run_id), "analysis-run record", maximum=MAX_RUN_BYTES)
    )


def record_analysis_run(
    root: Path,
    *,
    kind: str,
    document: dict[str, Any],
    report_schema_version: str,
    input_fingerprint: str,
    dataset: DatasetReference | None,
    analysis_configuration: dict[str, Any],
    result_summary: dict[str, Any],
    rule_versions: dict[str, str],
    datasets: list[DatasetReference] | None = None,
    reproducible: bool | None = None,
    tool_version: str | None = None,
) -> dict[str, Any]:
    """Persist an immutable analysis-run record with its evidence references."""
    if kind not in {"report", "investigation", "comparison"}:
        raise LifecycleError("analysis-run kind must be report, investigation, or comparison")
    _require_workspace(root)
    directory = runs_directory(root)
    existing: set[str] = set()
    if directory.exists():
        if directory.is_symlink() or not directory.is_dir():
            raise LifecycleError("analysis-run directory is unsafe")
        existing = {path.stem for path in directory.glob("*.json")}
    if len(existing) >= MAX_RUNS:
        raise LifecycleError("workspace exceeds the analysis-run count limit")
    run_id = _new_id("RUN", existing)
    reference = None
    if dataset is not None:
        reference = {
            "dataset_id": dataset.dataset_id,
            "name": dataset.dataset_name,
            "snapshot_id": dataset.snapshot_id,
            "directory": dataset.directory,
        }
    related: list[dict[str, Any]] = []
    for item in datasets or []:
        candidate = {
            "dataset_id": item.dataset_id,
            "name": item.dataset_name,
            "snapshot_id": item.snapshot_id,
            "directory": item.directory,
        }
        if candidate not in related:
            related.append(candidate)
    related.sort(key=lambda item: (item["snapshot_id"], item["dataset_id"]))
    if reproducible is None:
        reproducible = dataset is not None and dataset.input_fingerprint == input_fingerprint
    inputs_registered = dataset is not None or bool(related)
    record: dict[str, Any] = {
        "format": LIFECYCLE_FORMAT,
        "run_id": run_id,
        "kind": kind,
        "created_at": _now(),
        "tool_version": tool_version or document.get("tool_version", "unknown"),
        "report_schema_version": report_schema_version,
        "input_fingerprint_algorithm": "sha256",
        "input_fingerprint": input_fingerprint,
        "dataset": reference,
        "datasets": related,
        "rule_versions": dict(sorted(rule_versions.items())),
        "analysis_configuration": analysis_configuration,
        "result_summary": result_summary,
        "reproducibility": {
            "inputs_registered": inputs_registered,
            "input_fingerprint_matches_snapshot": reproducible,
            "status": (
                "registered_inputs_and_versions_recorded"
                if reproducible
                else "not_claimed_inputs_or_versions_unavailable"
            ),
            "note": (
                "The recorded snapshot fingerprint matches this run's input. "
                "Re-running requires the same Lattice, rule, and schema versions."
                if reproducible
                else (
                    "This run used an unregistered input or a fingerprint that does not match "
                    "the stored snapshot; reproducibility is not claimed."
                )
            ),
        },
        "document": document,
    }
    _validate_run(record)
    try:
        encoded_size = len(
            (json.dumps(record, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("utf-8")
        )
    except (TypeError, ValueError) as exc:
        raise LifecycleError("analysis-run record is not serializable") from exc
    if encoded_size > MAX_RUN_BYTES:
        raise LifecycleError("analysis-run record exceeds its size limit")
    try:
        _write_object(_run_path(root, run_id), record)
    except BaseException:
        _run_path(root, run_id).unlink(missing_ok=True)
        raise
    return record


def list_runs(root: Path, *, dataset: str | None = None) -> list[dict[str, Any]]:
    directory = runs_directory(root)
    if not directory.exists():
        return []
    if directory.is_symlink() or not directory.is_dir():
        raise LifecycleError("analysis-run directory is unsafe")
    if stat.S_IMODE(directory.stat().st_mode) != 0o700:
        raise LifecycleError("analysis-run directory permissions must be 0700")
    selected: str | None = None
    if dataset is not None:
        selected = resolve_dataset(root, dataset).dataset_id
    items: list[dict[str, Any]] = []
    for path in sorted(directory.glob("*.json")):
        record = _validate_run(_load_object(path, "analysis-run record", maximum=MAX_RUN_BYTES))
        if record["run_id"] != path.stem:
            raise LifecycleError("analysis-run identifier does not match its filename")
        reference = record.get("dataset")
        dataset_id = reference.get("dataset_id") if isinstance(reference, dict) else None
        related = record.get("datasets", [])
        related_dataset_ids = {
            item.get("dataset_id")
            for item in related
            if isinstance(item, dict) and isinstance(item.get("dataset_id"), str)
        }
        if selected is not None and dataset_id != selected and selected not in related_dataset_ids:
            continue
        snapshot_ids = [
            cast(str, item["snapshot_id"])
            for item in related
            if isinstance(item, dict) and isinstance(item.get("snapshot_id"), str)
        ]
        items.append(
            {
                "run_id": record["run_id"],
                "kind": record["kind"],
                "created_at": record["created_at"],
                "tool_version": record["tool_version"],
                "report_schema_version": record["report_schema_version"],
                "dataset_id": dataset_id,
                "dataset_name": (reference.get("name") if isinstance(reference, dict) else None),
                "snapshot_id": (
                    reference.get("snapshot_id") if isinstance(reference, dict) else None
                ),
                "snapshot_ids": snapshot_ids,
                "input_fingerprint": record["input_fingerprint"],
                "reproducibility": record["reproducibility"].get("status"),
            }
        )
    if len(items) > MAX_RUNS:
        raise LifecycleError("workspace exceeds the analysis-run count limit")
    return sorted(items, key=lambda item: (str(item["created_at"]), str(item["run_id"])))


def check_lifecycle(root: Path, *, workspace_datasets: set[str] | None = None) -> list[str]:
    """Return actionable integrity issues for the lifecycle registry and records."""
    issues: list[str] = []
    try:
        registry = read_registry(root, create_missing=False)
    except LifecycleError as exc:
        return [str(exc)]
    referenced_directories: set[str] = set()
    for snapshot in registry["snapshots"].values():
        directory_name = cast(str, snapshot["directory"])
        referenced_directories.add(directory_name)
        directory = root / "datasets" / directory_name
        if directory.is_symlink() or not directory.is_dir():
            issues.append(f"Registered snapshot directory is missing or unsafe: {directory}")
            continue
        for filename in ("dataset.json", "collection.json"):
            candidate = directory / filename
            if candidate.is_symlink() or not candidate.is_file():
                issues.append(f"Snapshot data file is missing or unsafe: {candidate}")
                continue
            if stat.S_IMODE(candidate.stat().st_mode) != 0o600:
                issues.append(f"Snapshot data file permissions should be 0600: {candidate}")
        dataset_path = directory / "dataset.json"
        if dataset_path.is_file() and not dataset_path.is_symlink():
            try:
                checked = validate_value(json.loads(dataset_path.read_text(encoding="utf-8")))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                issues.append(f"Snapshot dataset JSON cannot be read: {dataset_path}")
            else:
                if not checked.valid or checked.data is None:
                    issues.append(f"Snapshot dataset JSON is invalid: {dataset_path}")
                else:
                    actual = _dataset_fingerprint(checked.data)
                    if actual != snapshot["input_fingerprint"]:
                        issues.append(
                            f"Snapshot fingerprint does not match stored dataset: {dataset_path}"
                        )
    if workspace_datasets is not None:
        for directory_name in sorted(referenced_directories - workspace_datasets):
            issues.append(
                "Registered snapshot directory is missing from the workspace index: "
                f"{directory_name}"
            )
    datasets_root = root / "datasets"
    if datasets_root.is_dir() and not datasets_root.is_symlink():
        for directory in sorted(datasets_root.iterdir()):
            if directory.name not in referenced_directories:
                issues.append(f"Dataset directory is not registered: {directory}")
    for directory, label in (
        (investigations_directory(root), "investigation"),
        (runs_directory(root), "analysis-run"),
    ):
        if not directory.exists():
            continue
        if directory.is_symlink() or not directory.is_dir():
            issues.append(f"{label.capitalize()} directory is unsafe: {directory}")
            continue
        if stat.S_IMODE(directory.stat().st_mode) != 0o700:
            issues.append(f"{label.capitalize()} directory permissions should be 0700: {directory}")
        for path in sorted(directory.glob("*.json")):
            try:
                record = _load_object(
                    path,
                    f"{label} record",
                    maximum=MAX_RUN_BYTES if label == "analysis-run" else MAX_ENTITY_BYTES,
                )
                if label == "investigation":
                    _validate_investigation(record)
                else:
                    _validate_run(record)
            except LifecycleError as exc:
                issues.append(f"{path}: {exc}")
                continue
            id_field = "investigation_id" if label == "investigation" else "run_id"
            if record.get(id_field) != path.stem:
                issues.append(f"{path}: identifier does not match its filename")
            if label == "investigation":
                for reference in record.get("datasets", []):
                    dataset_id = reference.get("dataset_id")
                    if dataset_id not in registry["datasets"]:
                        issues.append(f"{path}: unknown dataset reference {dataset_id}")
                for reference in record.get("snapshots", []):
                    snapshot_id = reference.get("snapshot_id")
                    if snapshot_id not in registry["snapshots"]:
                        issues.append(f"{path}: unknown snapshot reference {snapshot_id}")
                for run_id in record.get("run_ids", []):
                    if not _run_path(root, run_id).is_file():
                        issues.append(f"{path}: unknown analysis-run reference {run_id}")
                for comparison in record.get("comparisons", []):
                    run_id = comparison.get("run_id")
                    if not isinstance(run_id, str) or not _run_path(root, run_id).is_file():
                        issues.append(f"{path}: unknown comparison run reference {run_id}")
                    for key in ("before_snapshot_id", "after_snapshot_id"):
                        if comparison.get(key) not in registry["snapshots"]:
                            issues.append(f"{path}: unknown comparison {key} {comparison.get(key)}")
            else:
                reference = record.get("dataset")
                if isinstance(reference, dict):
                    for key, index in (("dataset_id", "datasets"), ("snapshot_id", "snapshots")):
                        if reference.get(key) not in registry[index]:
                            issues.append(f"{path}: unknown {key} reference {reference.get(key)}")
                for item in record.get("datasets", []):
                    if isinstance(item, dict):
                        for key, index in (
                            ("dataset_id", "datasets"),
                            ("snapshot_id", "snapshots"),
                        ):
                            if item.get(key) not in registry[index]:
                                issues.append(f"{path}: unknown {key} reference {item.get(key)}")
    return issues
