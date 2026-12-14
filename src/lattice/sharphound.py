"""Bounded, offline import of common SharpHound JSON collection files."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import zipfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, TypeGuard

from pydantic import ValidationError

from lattice.input import MAX_INPUT_BYTES, MAX_INT_DIGITS, validate_value
from lattice.models import DirectoryDataset

MAX_COLLECTION_FILE = 64 * 1024 * 1024
MAX_COLLECTION_TOTAL = 256 * 1024 * 1024
MAX_ARCHIVE_FILE = 256 * 1024 * 1024
MAX_ARCHIVE_ENTRIES = 2048
MAX_ARCHIVE_RATIO = 200
MAX_JSON_DEPTH = 128
MAX_RECORDS_PER_CATEGORY = 100_000
_KIND = {
    "users": "user",
    "groups": "group",
    "computers": "computer",
    "domains": "domain",
    "ous": "ou",
    "gpos": "gpo",
}
_ACL_PRINCIPAL_KINDS = frozenset({"user", "group", "computer", "domain"})
_CONTAINS_CHILD_KINDS = frozenset({"ou", "user", "group", "computer"})
_TRUST_DIRECTIONS = {
    "inbound": "inbound",
    "outbound": "outbound",
    "bidirectional": "bidirectional",
    "disabled": "disabled",
}
_TRUST_TYPES = {
    "parentchild": "parent_child",
    "parent_child": "parent_child",
    "crosslink": "cross_link",
    "cross_link": "cross_link",
    "forest": "forest",
    "external": "external",
    "treeroot": "tree_root",
    "tree_root": "tree_root",
    "mit": "mit",
    "unknown": "unknown",
}
_ACL_RIGHTS = {
    "genericall": "generic_all",
    "genericwrite": "generic_write",
    "writedacl": "write_dacl",
    "writeowner": "write_owner",
    "forcechangepassword": "force_change_password",
    "allextendedrights": "all_extended_rights",
    "getchanges": "dcsync_get_changes",
    "getchangesall": "dcsync_get_changes_all",
}
_COMPUTER_RELATIONSHIPS = {
    "LocalAdmins": "admin_to",
    "RemoteDesktopUsers": "can_rdp",
    "DcomUsers": "can_dcom",
    "PSRemoteUsers": "can_ps_remote",
    "Sessions": "has_session",
    "PrivilegedSessions": "has_session",
    "RegistrySessions": "has_session",
}
_DELEGATION_RELATIONSHIPS = {
    "AllowedToDelegate": "allowed_to_delegate",
    "AllowedToAct": "allowed_to_act",
}
_MODELED_RECORD_FIELDS = {
    "ObjectIdentifier",
    "ObjectId",
    "ObjectType",
    "Name",
    "PrimaryGroupSID",
    "Properties",
    "Members",
    "Links",
    "ChildObjects",
    "Trusts",
    "Aces",
    *_COMPUTER_RELATIONSHIPS,
    *_DELEGATION_RELATIONSHIPS,
}


def _is_valid_identifier(value: object) -> TypeGuard[str]:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 256
        and value == value.strip()
        and not any(
            ord(character) < 0x20 or ord(character) == 0x7F or 0xD800 <= ord(character) <= 0xDFFF
            for character in value
        )
    )


def _is_valid_display_text(value: object) -> TypeGuard[str]:
    return (
        isinstance(value, str)
        and len(value) <= 1024
        and not any(0xD800 <= ord(character) <= 0xDFFF for character in value)
    )


class SharpHoundError(ValueError):
    """The collection is unsupported, unsafe, or malformed."""


class _DuplicateJSONKeyError(ValueError):
    """A collection JSON object repeats a key."""


class _InvalidJSONConstantError(ValueError):
    """A collection JSON document uses NaN or Infinity."""


class _IntegerLiteralError(ValueError):
    """A collection JSON integer literal exceeds the documented bound."""


@dataclass(frozen=True, slots=True)
class _SourceEntries:
    entries: dict[str, bytes]
    source_sha256: str
    source_bytes: int
    entries_skipped: int


@dataclass(frozen=True, slots=True)
class ImportedCollection:
    dataset: DirectoryDataset
    metadata: dict[str, Any]


def _safe_json_file(path: Path, *, maximum: int | None = None) -> bytes:
    limit = MAX_COLLECTION_FILE if maximum is None else maximum
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise SharpHoundError("input must be a regular collection file under the size limit")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            content = stream.read(limit + 1)
    except OSError as exc:
        raise SharpHoundError("unable to safely read collection file") from exc
    if len(content) > limit:
        # The file can grow between stat() and read(); never accept more than
        # the configured bound because the size check was made before opening.
        raise SharpHoundError("collection file exceeds size limit")
    return content


def _category_for_name(name: str) -> str | None:
    basename = name.rsplit("/", 1)[-1].lower()
    return next(
        (
            kind
            for kind in _KIND
            if basename.endswith(f"_{kind}.json") or basename == f"{kind}.json"
        ),
        None,
    )


def _read_directory_entries(source: Path) -> _SourceEntries:
    entries: dict[str, bytes] = {}
    total = 0
    skipped = 0
    seen = 0
    try:
        children = sorted(source.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        raise SharpHoundError("unable to read collection directory") from exc
    for entry in children:
        seen += 1
        if seen > MAX_ARCHIVE_ENTRIES:
            raise SharpHoundError("directory collection has too many entries")
        if entry.is_symlink() or entry.is_dir() or entry.suffix.lower() != ".json":
            skipped += 1
            continue
        category = _category_for_name(entry.name)
        if category is None:
            skipped += 1
            continue
        key = f"{category}.json"
        if key in entries:
            raise SharpHoundError(
                "directory contains multiple files for the same supported category"
            )
        content = _safe_json_file(entry)
        total += len(content)
        if total > MAX_COLLECTION_TOTAL:
            raise SharpHoundError("directory collection exceeds total uncompressed size limit")
        entries[key] = content
    if not entries:
        raise SharpHoundError("directory contains no supported SharpHound JSON collection files")
    digest = hashlib.sha256()
    for key, content in sorted(entries.items()):
        digest.update(f"{key}\0{len(content)}\0".encode())
        digest.update(hashlib.sha256(content).digest())
    return _SourceEntries(
        entries=entries,
        source_sha256=digest.hexdigest(),
        source_bytes=total,
        entries_skipped=skipped,
    )


def _read_entries(source: Path) -> _SourceEntries:
    if source.is_symlink():
        raise SharpHoundError("collection input must not be a symbolic link")
    if source.is_dir():
        return _read_directory_entries(source)
    if source.suffix.lower() != ".zip":
        content = _safe_json_file(source)
        if len(content) > MAX_COLLECTION_FILE:
            raise SharpHoundError("collection file exceeds size limit")
        category = _category_for_name(source.name.lower())
        if category is None:
            raise SharpHoundError(
                "unsupported collection filename; expected a SharpHound category JSON file"
            )
        return _SourceEntries(
            entries={f"{category}.json": content},
            source_sha256=hashlib.sha256(content).hexdigest(),
            source_bytes=len(content),
            entries_skipped=0,
        )
    archive_bytes = _safe_json_file(source, maximum=MAX_ARCHIVE_FILE)
    try:
        archive = zipfile.ZipFile(io.BytesIO(archive_bytes))
    except (zipfile.BadZipFile, OSError) as exc:
        raise SharpHoundError("invalid ZIP collection") from exc
    entries: dict[str, bytes] = {}
    infos = archive.infolist()
    if len(infos) > MAX_ARCHIVE_ENTRIES:
        raise SharpHoundError("ZIP collection has too many entries")
    total = 0
    skipped = 0
    for info in infos:
        name = info.filename
        if (
            "\\" in name
            or name.startswith("/")
            or (len(name) > 1 and name[1] == ":")
            or any(part in {"..", "."} for part in name.split("/"))
        ):
            raise SharpHoundError("ZIP collection contains an unsafe path")
        mode = info.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise SharpHoundError("ZIP collection contains a symbolic link")
        category = _category_for_name(name)
        if category is None:
            if not info.is_dir():
                skipped += 1
            continue
        if info.is_dir() or info.file_size > MAX_COLLECTION_FILE:
            raise SharpHoundError("ZIP collection entry exceeds size limit")
        if info.compress_size == 0 and info.file_size > 0:
            raise SharpHoundError("ZIP collection has an unsafe compression ratio")
        if info.compress_size and info.file_size > info.compress_size * MAX_ARCHIVE_RATIO:
            raise SharpHoundError("ZIP collection has an unsafe compression ratio")
        total += info.file_size
        if total > MAX_COLLECTION_TOTAL:
            raise SharpHoundError("ZIP collection exceeds total uncompressed size limit")
        try:
            content = archive.read(info)
        except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
            raise SharpHoundError("unable to safely read ZIP collection") from exc
        key = f"{category}.json"
        if key in entries:
            raise SharpHoundError("ZIP contains multiple files for the same supported category")
        entries[key] = content
    if not entries:
        raise SharpHoundError("ZIP contains no supported SharpHound JSON collection files")
    return _SourceEntries(
        entries=entries,
        source_sha256=hashlib.sha256(archive_bytes).hexdigest(),
        source_bytes=len(archive_bytes),
        entries_skipped=skipped,
    )


def _bounded_int(literal: str) -> int:
    if len(literal.lstrip("-")) > MAX_INT_DIGITS:
        raise _IntegerLiteralError("collection JSON integer literal exceeds the digit limit")
    return int(literal)


def _reject_constant(value: str) -> None:
    raise _InvalidJSONConstantError(f"collection JSON constant {value!r} is not permitted")


def _parse_json(content: bytes) -> dict[str, Any]:
    if len(content) > MAX_COLLECTION_FILE:
        raise SharpHoundError("collection file exceeds size limit")
    try:
        text = content.decode("utf-8-sig")
        value = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_int=_bounded_int,
        )
    except _DuplicateJSONKeyError as exc:
        raise SharpHoundError("collection JSON contains a duplicate object key") from exc
    except _InvalidJSONConstantError as exc:
        raise SharpHoundError("collection JSON contains a non-standard numeric constant") from exc
    except _IntegerLiteralError as exc:
        raise SharpHoundError("collection JSON contains an over-long integer literal") from exc
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise SharpHoundError("collection JSON is malformed") from exc
    if not isinstance(value, dict) or not isinstance(value.get("data"), list):
        raise SharpHoundError(
            "unsupported collection JSON; expected SharpHound data and meta fields"
        )
    meta = value.get("meta")
    if (
        not isinstance(meta, dict)
        or not isinstance(meta.get("version"), int)
        or isinstance(meta.get("version"), bool)
    ):
        raise SharpHoundError("unsupported collection JSON; missing numeric metadata version")
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise SharpHoundError("collection JSON exceeds maximum nesting depth")
        if isinstance(item, dict):
            stack.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            stack.extend((child, depth + 1) for child in item)
    return value


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJSONKeyError("duplicate JSON object key")
        result[key] = value
    return result


def _single_snapshot_time(timestamps: set[str]) -> str | None:
    """Return the collection time only when every category reports the same instant."""
    if len(timestamps) != 1:
        return None
    value = next(iter(timestamps))
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return value


def _collect_gpo_links(
    record: dict[str, Any],
    *,
    object_id: str,
    kind: str,
    category: str,
    objects: dict[str, dict[str, Any]],
    scope_relationships: dict[tuple[str, str, str], dict[str, Any]],
    conflicting_gpo_links: set[tuple[str, str]],
) -> int:
    if "Links" not in record:
        return 0
    raw_links = record["Links"]
    if raw_links is None:
        return 0
    if not isinstance(raw_links, list):
        return 1
    if kind not in {"ou", "domain"}:
        return len(raw_links) or 1
    invalid = 0
    for link_index, link in enumerate(raw_links):
        if not isinstance(link, dict):
            invalid += 1
            continue
        gpo_id = link.get("GUID", link.get("ObjectIdentifier", link.get("ObjectId")))
        enforced = link.get("IsEnforced")
        if enforced is not None and not isinstance(enforced, bool):
            invalid += 1
            continue
        if not _is_valid_identifier(gpo_id) or gpo_id == object_id:
            invalid += 1
            continue
        existing_gpo = objects.get(gpo_id)
        if existing_gpo is not None and existing_gpo["type"] != "gpo":
            invalid += 1
            continue
        objects.setdefault(gpo_id, {"id": gpo_id, "type": "gpo"})
        key = (gpo_id, object_id, "gpo_link")
        pair = (gpo_id, object_id)
        existing_rel = scope_relationships.get(key)
        if existing_rel is not None:
            if existing_rel.get("enforced") != enforced:
                conflicting_gpo_links.add(pair)
                scope_relationships.pop(key, None)
                invalid += 1
            continue
        if pair in conflicting_gpo_links:
            invalid += 1
            continue
        evidence_hash = hashlib.sha256(f"gpo_link\0{gpo_id}\0{object_id}".encode()).hexdigest()[:16]
        scope_relationships[key] = {
            "id": f"sh-gpo-link-{evidence_hash}",
            "source_id": gpo_id,
            "target_id": object_id,
            "type": "gpo_link",
            **({"enforced": enforced} if enforced is not None else {}),
            "provenance": {
                "source_record_id": f"sh-links-{evidence_hash}",
                "source": f"SharpHound {category} Links[{link_index}]",
            },
        }
    return invalid


def _collect_child_objects(
    record: dict[str, Any],
    *,
    object_id: str,
    kind: str,
    category: str,
    objects: dict[str, dict[str, Any]],
    scope_relationships: dict[tuple[str, str, str], dict[str, Any]],
) -> tuple[int, int]:
    if "ChildObjects" not in record:
        return 0, 0
    raw_children = record["ChildObjects"]
    if raw_children is None:
        return 0, 0
    if not isinstance(raw_children, list):
        return 1, 0
    if kind not in {"ou", "domain"}:
        return (len(raw_children) or 1), 0
    invalid = 0
    unsupported = 0
    for child_index, child in enumerate(raw_children):
        if not isinstance(child, dict):
            invalid += 1
            continue
        child_id = child.get("ObjectIdentifier", child.get("ObjectId", child.get("MemberId")))
        raw_child_type = child.get("ObjectType", child.get("MemberType"))
        if (
            not _is_valid_identifier(child_id)
            or child_id == object_id
            or not isinstance(raw_child_type, str)
            or not raw_child_type
            or raw_child_type != raw_child_type.strip()
        ):
            invalid += 1
            continue
        child_kind = raw_child_type.lower()
        if child_kind == "container":
            unsupported += 1
            continue
        if child_kind not in _CONTAINS_CHILD_KINDS:
            invalid += 1
            continue
        existing_child = objects.get(child_id)
        if existing_child is not None and existing_child["type"] != child_kind:
            invalid += 1
            continue
        objects.setdefault(child_id, {"id": child_id, "type": child_kind})
        key = (object_id, child_id, "contains")
        evidence_hash = hashlib.sha256(f"contains\0{object_id}\0{child_id}".encode()).hexdigest()[
            :16
        ]
        scope_relationships.setdefault(
            key,
            {
                "id": f"sh-contains-{evidence_hash}",
                "source_id": object_id,
                "target_id": child_id,
                "type": "contains",
                "provenance": {
                    "source_record_id": f"sh-childobjects-{evidence_hash}",
                    "source": f"SharpHound {category} ChildObjects[{child_index}]",
                },
            },
        )
    return invalid, unsupported


def _collect_domain_trusts(
    record: dict[str, Any],
    *,
    object_id: str,
    kind: str,
    category: str,
    objects: dict[str, dict[str, Any]],
    scope_relationships: dict[tuple[str, str, str], dict[str, Any]],
    conflicting_trusts: set[tuple[str, str]],
) -> int:
    if "Trusts" not in record:
        return 0
    raw_trusts = record["Trusts"]
    if raw_trusts is None:
        return 0
    if not isinstance(raw_trusts, list):
        return 1
    if kind != "domain":
        return len(raw_trusts) or 1
    invalid = 0
    for trust_index, trust in enumerate(raw_trusts):
        if not isinstance(trust, dict):
            invalid += 1
            continue
        target_domain_id = trust.get(
            "TargetDomainSid", trust.get("ObjectIdentifier", trust.get("ObjectId"))
        )
        if not _is_valid_identifier(target_domain_id) or target_domain_id == object_id:
            invalid += 1
            continue
        raw_name = trust.get("TargetDomainName")
        target_name: str | None = None
        if raw_name is not None:
            if not _is_valid_display_text(raw_name) or not raw_name.strip():
                invalid += 1
                continue
            target_name = raw_name
        raw_dir = trust.get("TrustDirection")
        trust_direction: str | None = None
        if raw_dir is not None:
            if not isinstance(raw_dir, str) or raw_dir.lower() not in _TRUST_DIRECTIONS:
                invalid += 1
                continue
            trust_direction = _TRUST_DIRECTIONS[raw_dir.lower()]
        raw_type = trust.get("TrustType")
        trust_type: str | None = None
        if raw_type is not None:
            if not isinstance(raw_type, str) or raw_type.lower() not in _TRUST_TYPES:
                invalid += 1
                continue
            trust_type = _TRUST_TYPES[raw_type.lower()]
        raw_filtering = trust.get("SidFilteringEnabled")
        sid_filtering_enabled: bool | None = None
        if raw_filtering is not None:
            if not isinstance(raw_filtering, bool):
                invalid += 1
                continue
            sid_filtering_enabled = raw_filtering
        existing_domain = objects.get(target_domain_id)
        if existing_domain is not None and existing_domain["type"] != "domain":
            invalid += 1
            continue
        if existing_domain is None:
            objects[target_domain_id] = {
                "id": target_domain_id,
                "type": "domain",
                **({"name": target_name} if target_name else {}),
            }
        elif target_name is not None:
            existing_domain.setdefault("name", target_name)
        key = (object_id, target_domain_id, "domain_trust")
        pair = (object_id, target_domain_id)
        candidate: dict[str, Any] = {
            **({"trust_direction": trust_direction} if trust_direction is not None else {}),
            **({"trust_type": trust_type} if trust_type is not None else {}),
            **(
                {"sid_filtering_enabled": sid_filtering_enabled}
                if sid_filtering_enabled is not None
                else {}
            ),
        }
        existing_rel = scope_relationships.get(key)
        if existing_rel is not None:
            existing_attrs = {
                k: existing_rel[k]
                for k in ("trust_direction", "trust_type", "sid_filtering_enabled")
                if k in existing_rel
            }
            if existing_attrs != candidate:
                conflicting_trusts.add(pair)
                scope_relationships.pop(key, None)
                invalid += 1
            continue
        if pair in conflicting_trusts:
            invalid += 1
            continue
        evidence_hash = hashlib.sha256(
            f"domain_trust\0{object_id}\0{target_domain_id}".encode()
        ).hexdigest()[:16]
        scope_relationships[key] = {
            "id": f"sh-domain-trust-{evidence_hash}",
            "source_id": object_id,
            "target_id": target_domain_id,
            "type": "domain_trust",
            **candidate,
            "provenance": {
                "source_record_id": f"sh-trusts-{evidence_hash}",
                "source": f"SharpHound {category} Trusts[{trust_index}]",
            },
        }
    return invalid


def import_collection(source: str | Path) -> ImportedCollection:
    """Normalize supported per-category SharpHound files to the Lattice 1.0 model.

    Stable object IDs, names, direct group membership, and selected typed ACL rights
    are retained. Other source attributes are discarded.
    Secret-bearing and unmodeled attributes are never copied to persistent output.
    A SHA-256 source manifest preserves verifiable input identity without storing
    potentially secret-bearing raw records.
    """
    path = Path(source)
    source_entries = _read_entries(path)
    entries = source_entries.entries
    objects: dict[str, dict[str, Any]] = {}
    memberships: set[tuple[str, str, str]] = set()
    primary_groups: dict[str, tuple[str, str]] = {}
    conflicting_primary_groups: set[str] = set()
    permission_relationships: list[dict[str, Any]] = []
    computer_relationships: dict[tuple[str, str, str], dict[str, Any]] = {}
    scope_relationships: dict[tuple[str, str, str], dict[str, Any]] = {}
    conflicting_gpo_links: set[tuple[str, str]] = set()
    conflicting_trusts: set[tuple[str, str]] = set()
    versions: set[int] = set()
    timestamps: set[str] = set()
    categories: set[str] = set()
    computer_coverage = {
        field: {
            "computer_records": 0,
            "collected_records": 0,
            "not_collected_records": 0,
            "unknown_status_records": 0,
            "reported_relationships": 0,
            "failure_records": 0,
        }
        for field in _COMPUTER_RELATIONSHIPS
    }
    invalid = 0
    unsupported_fields = 0
    for filename, content in sorted(entries.items()):
        kind = _KIND.get(filename.removesuffix(".json"))
        if kind is None:
            continue
        category = filename.removesuffix(".json")
        parsed = _parse_json(content)
        declared_category = parsed["meta"].get("type")
        if not isinstance(declared_category, str) or declared_category not in {
            category,
            category.removesuffix("s"),
        }:
            raise SharpHoundError("collection metadata category does not match its filename")
        versions.add(parsed["meta"]["version"])
        if isinstance(parsed["meta"].get("collected"), str):
            timestamps.add(parsed["meta"]["collected"][:128])
        categories.add(category)
        if len(parsed["data"]) > MAX_RECORDS_PER_CATEGORY:
            raise SharpHoundError("collection category contains too many records")
        for record in parsed["data"]:
            if not isinstance(record, dict):
                invalid += 1
                continue
            unsupported_fields += len(record.keys() - _MODELED_RECORD_FIELDS)
            properties = record.get("Properties")
            unconstrained_delegation = None
            blocks_inheritance = None
            if properties is not None and not isinstance(properties, dict):
                # A malformed optional block must not crash import or be treated
                # as an empty block without a data-quality count.
                invalid += 1
                properties = None
            if isinstance(properties, dict):
                unsupported_fields += len(
                    properties.keys() - {"name", "unconstraineddelegation", "blocksinheritance"}
                )
                candidate = properties.get("unconstraineddelegation")
                if candidate is not None:
                    if isinstance(candidate, bool) and kind in {"user", "computer"}:
                        unconstrained_delegation = candidate
                    else:
                        invalid += 1
                blocks_candidate = properties.get("blocksinheritance")
                if blocks_candidate is not None:
                    if isinstance(blocks_candidate, bool) and kind == "ou":
                        blocks_inheritance = blocks_candidate
                    else:
                        invalid += 1
            object_id = record.get("ObjectIdentifier", record.get("ObjectId"))
            declared_type = record.get("ObjectType")
            if declared_type is not None:
                if not isinstance(declared_type, str):
                    invalid += 1
                    continue
                if declared_type.lower() != kind:
                    invalid += 1
                    continue
            if not _is_valid_identifier(object_id):
                invalid += 1
                continue
            display_name = None
            for candidate_name in (
                record.get("Name"),
                properties.get("name") if isinstance(properties, dict) else None,
            ):
                if candidate_name is None:
                    continue
                if isinstance(candidate_name, str) and len(candidate_name) <= 1024:
                    display_name = candidate_name
                    break
                # Names are display-only evidence; retain the object and count
                # the malformed value rather than truncating it or dropping it
                # without a trace.
                invalid += 1
            object_record: dict[str, Any] = {
                "id": object_id,
                "type": kind,
                **({"name": display_name} if display_name else {}),
                **(
                    {"unconstrained_delegation": unconstrained_delegation}
                    if unconstrained_delegation is not None
                    else {}
                ),
                **(
                    {"blocks_inheritance": blocks_inheritance}
                    if blocks_inheritance is not None
                    else {}
                ),
            }
            existing_object = objects.get(object_id)
            if existing_object is None:
                objects[object_id] = object_record
            elif existing_object["type"] != kind:
                # Do not derive memberships, ACEs, or other evidence from a
                # record whose declared type contradicts the established type.
                invalid += 1
                continue
            else:
                previous_flag = existing_object.get("unconstrained_delegation")
                if (
                    unconstrained_delegation is not None
                    and previous_flag is not None
                    and previous_flag != unconstrained_delegation
                ):
                    invalid += 1
                elif unconstrained_delegation is not None:
                    existing_object["unconstrained_delegation"] = unconstrained_delegation
                previous_blocks = existing_object.get("blocks_inheritance")
                if (
                    blocks_inheritance is not None
                    and previous_blocks is not None
                    and previous_blocks != blocks_inheritance
                ):
                    invalid += 1
                elif blocks_inheritance is not None:
                    existing_object["blocks_inheritance"] = blocks_inheritance
                if display_name is not None:
                    existing_object.setdefault("name", display_name)
            if "PrimaryGroupSID" in record and record["PrimaryGroupSID"] is not None:
                raw_primary_group = record["PrimaryGroupSID"]
                if (
                    kind not in {"user", "computer"}
                    or not _is_valid_identifier(raw_primary_group)
                    or raw_primary_group == object_id
                ):
                    invalid += 1
                else:
                    pg_sid = str(raw_primary_group)
                    previous_pg = primary_groups.get(object_id)
                    if previous_pg is not None and previous_pg[0] != pg_sid:
                        conflicting_primary_groups.add(object_id)
                        invalid += 1
                    elif object_id not in conflicting_primary_groups:
                        primary_groups[object_id] = (pg_sid, category)
            members = record.get("Members")
            if members is not None and not isinstance(members, list):
                if kind == "group":
                    invalid += 1
                members = None
            if kind == "group" and isinstance(members, list):
                for member in members:
                    if not isinstance(member, dict):
                        invalid += 1
                        continue
                    member_id = member.get(
                        "ObjectIdentifier", member.get("ObjectId", member.get("MemberId"))
                    )
                    member_kind = member.get("ObjectType", member.get("MemberType"))
                    if isinstance(member_kind, str):
                        member_kind = member_kind.lower()
                    if _is_valid_identifier(member_id) and member_kind in _ACL_PRINCIPAL_KINDS:
                        memberships.add((str(member_id), object_id, member_kind))
                    else:
                        invalid += 1
            if kind == "computer":
                for field, relationship_type in _COMPUTER_RELATIONSHIPS.items():
                    stats = computer_coverage[field]
                    stats["computer_records"] += 1
                    raw_records = record.get(field)
                    if isinstance(raw_records, dict):
                        raw_results = raw_records.get("Results", [])
                        records = [] if raw_results is None else raw_results
                        collected = raw_records.get("Collected")
                        if collected is True:
                            stats["collected_records"] += 1
                        elif collected is False:
                            stats["not_collected_records"] += 1
                        else:
                            stats["unknown_status_records"] += 1
                        if raw_records.get("FailureReason") is not None:
                            stats["failure_records"] += 1
                    else:
                        records = [] if raw_records is None else raw_records
                        stats["unknown_status_records"] += 1
                    if not isinstance(records, list):
                        if field in record:
                            invalid += 1
                        continue
                    for relation_index, related in enumerate(records):
                        if not isinstance(related, dict):
                            invalid += 1
                            continue
                        is_session = relationship_type == "has_session"
                        related_id = related.get("UserSID") if is_session else None
                        related_id = related_id or related.get(
                            "ObjectIdentifier", related.get("ObjectId", related.get("MemberId"))
                        )
                        related_kind = related.get(
                            "ObjectType", related.get("MemberType", related.get("UserType"))
                        )
                        if is_session and related.get("UserSID") == related_id:
                            related_kind = related_kind or "user"
                        related_kind = (
                            related_kind.lower() if isinstance(related_kind, str) else None
                        )
                        if (
                            not _is_valid_identifier(related_id)
                            or related_kind not in _ACL_PRINCIPAL_KINDS
                        ):
                            invalid += 1
                            continue
                        reported_computer = related.get("ComputerSID")
                        if reported_computer is not None and reported_computer != object_id:
                            invalid += 1
                            continue
                        principal_kind = related_kind
                        existing_principal = objects.get(related_id)
                        if (
                            existing_principal is not None
                            and existing_principal["type"] != principal_kind
                        ):
                            invalid += 1
                            continue
                        objects.setdefault(related_id, {"id": related_id, "type": principal_kind})
                        stats["reported_relationships"] += 1
                        source_id, target_id = related_id, object_id
                        key = (source_id, target_id, relationship_type)
                        evidence_hash = hashlib.sha256(
                            f"{object_id}\0{field}\0{relation_index}\0{related_id}".encode()
                        ).hexdigest()[:16]
                        computer_relationships.setdefault(
                            key,
                            {
                                "id": f"sh-{relationship_type}-{evidence_hash}",
                                "source_id": source_id,
                                "target_id": target_id,
                                "type": relationship_type,
                                "provenance": {
                                    "source_record_id": f"sh-{field.casefold()}-{evidence_hash}",
                                    "source": (f"SharpHound {category} {field}[{relation_index}]"),
                                },
                            },
                        )
            for field, relationship_type in _DELEGATION_RELATIONSHIPS.items():
                if field not in record:
                    continue
                raw_delegations = record[field]
                if raw_delegations is None:
                    continue
                if not isinstance(raw_delegations, list):
                    invalid += 1
                    continue
                if field == "AllowedToAct" and kind != "computer":
                    invalid += len(raw_delegations) or 1
                    continue
                if field == "AllowedToDelegate" and kind not in {"user", "computer"}:
                    invalid += len(raw_delegations) or 1
                    continue
                for relation_index, related in enumerate(raw_delegations):
                    if not isinstance(related, dict):
                        invalid += 1
                        continue
                    related_id = related.get("ObjectIdentifier", related.get("ObjectId"))
                    related_kind = related.get("ObjectType")
                    related_kind = related_kind.lower() if isinstance(related_kind, str) else None
                    if (
                        not _is_valid_identifier(related_id)
                        or related_kind not in _ACL_PRINCIPAL_KINDS
                    ):
                        invalid += 1
                        continue
                    if field == "AllowedToDelegate" and related_kind != "computer":
                        invalid += 1
                        continue
                    if field == "AllowedToAct" and related_kind not in {
                        "user",
                        "group",
                        "computer",
                    }:
                        invalid += 1
                        continue
                    principal_id, target_id = (
                        (object_id, related_id)
                        if field == "AllowedToDelegate"
                        else (related_id, object_id)
                    )
                    source_kind = kind if field == "AllowedToDelegate" else related_kind
                    target_kind = related_kind if field == "AllowedToDelegate" else kind
                    if target_kind != "computer":
                        invalid += 1
                        continue
                    existing_source = objects.get(principal_id)
                    existing_target = objects.get(target_id)
                    if (existing_source is not None and existing_source["type"] != source_kind) or (
                        existing_target is not None and existing_target["type"] != target_kind
                    ):
                        invalid += 1
                        continue
                    objects.setdefault(principal_id, {"id": principal_id, "type": source_kind})
                    objects.setdefault(target_id, {"id": target_id, "type": target_kind})
                    evidence_hash = hashlib.sha256(
                        f"{field}\0{object_id}\0{relation_index}\0{related_id}".encode()
                    ).hexdigest()[:16]
                    computer_relationships.setdefault(
                        (principal_id, target_id, relationship_type),
                        {
                            "id": f"sh-{relationship_type}-{evidence_hash}",
                            "source_id": principal_id,
                            "target_id": target_id,
                            "type": relationship_type,
                            "provenance": {
                                "source_record_id": f"sh-{field.casefold()}-{evidence_hash}",
                                "source": f"SharpHound {category} {field}[{relation_index}]",
                            },
                        },
                    )
            invalid += _collect_gpo_links(
                record,
                object_id=object_id,
                kind=kind,
                category=category,
                objects=objects,
                scope_relationships=scope_relationships,
                conflicting_gpo_links=conflicting_gpo_links,
            )
            child_invalid, child_unsupported = _collect_child_objects(
                record,
                object_id=object_id,
                kind=kind,
                category=category,
                objects=objects,
                scope_relationships=scope_relationships,
            )
            invalid += child_invalid
            unsupported_fields += child_unsupported
            invalid += _collect_domain_trusts(
                record,
                object_id=object_id,
                kind=kind,
                category=category,
                objects=objects,
                scope_relationships=scope_relationships,
                conflicting_trusts=conflicting_trusts,
            )
            raw_aces = record.get("Aces", [])
            aces = [] if raw_aces is None else raw_aces
            if not isinstance(aces, list):
                invalid += 1
                continue
            for ace_index, ace in enumerate(aces):
                if not isinstance(ace, dict):
                    invalid += 1
                    continue
                ace_principal_id = ace.get("PrincipalSID")
                principal_type = ace.get("PrincipalType")
                right_name = ace.get("RightName")
                if not isinstance(right_name, str) or right_name.casefold() not in _ACL_RIGHTS:
                    unsupported_fields += 1
                    continue
                if (
                    not _is_valid_identifier(ace_principal_id)
                    or not isinstance(principal_type, str)
                    or principal_type.casefold() not in _ACL_PRINCIPAL_KINDS
                ):
                    invalid += 1
                    continue
                principal_kind = principal_type.casefold()
                principal_id = ace_principal_id
                existing_principal = objects.get(principal_id)
                if existing_principal is not None and existing_principal["type"] != principal_kind:
                    invalid += 1
                    continue
                objects.setdefault(principal_id, {"id": principal_id, "type": principal_kind})
                inherited = ace.get("IsInherited")
                if inherited is not None and not isinstance(inherited, bool):
                    invalid += 1
                    continue
                normalized_right = _ACL_RIGHTS[right_name.casefold()]
                provenance_seed = f"{object_id}\0{ace_index}\0{principal_id}\0{right_name}"
                evidence_id = hashlib.sha256(provenance_seed.encode("utf-8")).hexdigest()[:16]
                inherited_text = str(inherited).lower() if inherited is not None else "unknown"
                permission_relationships.append(
                    {
                        "id": f"sh-ace-{evidence_id}",
                        "source_id": principal_id,
                        "target_id": object_id,
                        "type": normalized_right,
                        "provenance": {
                            "source_record_id": f"sh-ace-record-{evidence_id}",
                            "source": (
                                f"SharpHound {category} Aces[{ace_index}] "
                                f"RightName={normalized_right}; "
                                f"inherited={inherited_text}"
                            ),
                        },
                    }
                )
    for member_id, _, member_type in memberships:
        objects.setdefault(member_id, {"id": member_id, "type": member_type})
    primary_group_relationships: list[dict[str, Any]] = []
    for source_id, (pg_sid, source_category) in sorted(primary_groups.items()):
        if source_id in conflicting_primary_groups:
            continue
        existing_group = objects.get(pg_sid)
        if existing_group is not None and existing_group["type"] != "group":
            invalid += 1
            continue
        objects.setdefault(pg_sid, {"id": pg_sid, "type": "group"})
        evidence_hash = hashlib.sha256(f"{source_id}\0{pg_sid}".encode()).hexdigest()[:16]
        primary_group_relationships.append(
            {
                "id": f"sh-primary-group-{evidence_hash}",
                "source_id": source_id,
                "target_id": pg_sid,
                "type": "primary_group",
                "provenance": {
                    "source_record_id": f"sh-primarygroupsid-{evidence_hash}",
                    "source": f"SharpHound {source_category} PrimaryGroupSID",
                },
            }
        )
    relations = [
        {
            "id": "sh-membership-" + hashlib.sha256(f"{member}\0{group}".encode()).hexdigest()[:16],
            "source_id": member,
            "target_id": group,
            "type": "member_of",
            "provenance": {"source": "SharpHound group Members"},
        }
        for member, group, _ in sorted(memberships)
    ]
    relations.extend(primary_group_relationships)
    relations.extend(permission_relationships)
    relations.extend(computer_relationships.values())
    relations.extend(scope_relationships.values())
    if len(versions) > 1:
        raise SharpHoundError("collection files contain inconsistent format versions")
    version = next(iter(versions), 0)
    if version not in {5, 6}:
        raise SharpHoundError(f"unsupported SharpHound collection format version: {version}")
    manifest = json.dumps(
        {
            "algorithm": "sha256",
            "entries": [
                {
                    "category": key,
                    "bytes": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                }
                for key, content in sorted(entries.items())
            ],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    if len(manifest) > 2048:
        raise SharpHoundError("collection source manifest exceeds the metadata size limit")
    metadata: dict[str, Any] = {
        "source_format": "SharpHound JSON",
        "source_version": str(version),
        "lattice_snapshot_complete": False,
        "snapshot_identity_note": (
            "SharpHound import does not provide verified source or scope identity; "
            "snapshot comparisons remain qualified."
        ),
        "source_file": (path.name or path.resolve().name)[:256],
        "source_sha256": source_entries.source_sha256,
        "source_bytes": source_entries.source_bytes,
        "source_manifest": manifest,
        "source_entries_skipped": source_entries.entries_skipped,
        "categories": ",".join(sorted(categories)),
        "object_count": len(objects),
        "relationship_count": len(relations),
        "invalid_records": invalid,
        "unsupported_fields": unsupported_fields,
        "collected": ",".join(sorted(timestamps))[:2048],
        "computer_relationship_coverage": json.dumps(
            computer_coverage, sort_keys=True, separators=(",", ":")
        ),
    }
    snapshot_time = _single_snapshot_time(timestamps)
    if snapshot_time is not None:
        metadata["lattice_snapshot_time"] = snapshot_time
    raw: dict[str, Any] = {
        "schema_version": "1.0",
        "metadata": metadata,
        "objects": list(objects.values()),
        "relationships": relations,
    }
    # Defensive allowlist: none of the source's arbitrary fields enter this model.
    try:
        dataset = DirectoryDataset.model_validate(raw)
    except ValidationError as exc:
        raise SharpHoundError(
            "collection contains records unsupported by the normalized model"
        ) from exc
    checked = validate_value(dataset.model_dump(mode="json", exclude_none=True))
    if not checked.valid or checked.data is None:
        details = "; ".join(f"{item.code} at {item.location}" for item in checked.errors[:3])
        raise SharpHoundError("normalized collection failed semantic validation: " + details)
    dataset = checked.data
    normalized = (
        json.dumps(dataset.model_dump(mode="json"), ensure_ascii=True, sort_keys=True, indent=2)
        + "\n"
    )
    if len(normalized.encode("utf-8")) > MAX_INPUT_BYTES:
        raise SharpHoundError("normalized dataset exceeds Lattice's input size limit")
    return ImportedCollection(dataset, metadata)
