"""Conservative, evidence-linked comparison of two local schema 1.0 snapshots."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Any, cast

from lattice.analysis import AnalysisMode, AnalysisResult, analyze_paths
from lattice.findings import build_report
from lattice.graph import build_graph
from lattice.input import validate_value
from lattice.models import DirectoryDataset
from lattice.reporting import MAX_REPORT_BYTES, ReportSizeError

COMPARISON_SCHEMA_VERSION = "1.0"
SNAPSHOT_KEYS = {
    "id": "lattice_snapshot_id",
    "source": "lattice_snapshot_source",
    "scope": "lattice_snapshot_scope",
    "time": "lattice_snapshot_time",
    "complete": "lattice_snapshot_complete",
}


class SnapshotComparisonError(ValueError):
    """Raised when two snapshots cannot be safely compared."""


def _record(item: Any) -> dict[str, Any]:
    return cast(dict[str, Any], item.model_dump(mode="json", exclude_none=True))


def _validate_snapshot(dataset: DirectoryDataset, label: str) -> tuple[DirectoryDataset, list[str]]:
    result = validate_value(dataset.model_dump(mode="json", exclude_none=True))
    if not result.valid or result.data is None:
        codes = sorted({item.code for item in result.errors})
        raise SnapshotComparisonError(
            f"{label} snapshot failed schema or relationship validation ({', '.join(codes)})"
        )
    return result.data, [
        f"{label} snapshot warning [{item.code}] at {item.location}: {item.message}"
        for item in result.warnings
    ]


def _dataset_fingerprint(dataset: DirectoryDataset) -> str:
    """Return a canonical content fingerprint independent of record ordering."""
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


def _snapshot_info(dataset: DirectoryDataset, label: str) -> dict[str, Any]:
    metadata = dataset.metadata
    info = {name: metadata.get(key) for name, key in SNAPSHOT_KEYS.items()}
    info["fingerprint"] = _dataset_fingerprint(dataset)
    identity_note = metadata.get("snapshot_identity_note")
    if isinstance(identity_note, str) and identity_note.strip():
        info["identity_note"] = identity_note
    for name in ("id", "source", "scope", "time"):
        value = info[name]
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise SnapshotComparisonError(
                f"{label} snapshot metadata {SNAPSHOT_KEYS[name]} is invalid"
            )
    if info["complete"] is not None and not isinstance(info["complete"], bool):
        raise SnapshotComparisonError(
            f"{label} snapshot metadata {SNAPSHOT_KEYS['complete']} must be a boolean"
        )
    if info["time"] is not None:
        try:
            parsed = datetime.fromisoformat(str(info["time"]).replace("Z", "+00:00"))
        except ValueError as exc:
            raise SnapshotComparisonError(
                f"{label} snapshot metadata {SNAPSHOT_KEYS['time']} must be ISO 8601"
            ) from exc
        if parsed.tzinfo is None:
            raise SnapshotComparisonError(f"{label} snapshot time must include a timezone offset")
    return info


def _identity_status(before: dict[str, Any], after: dict[str, Any]) -> tuple[str, list[str]]:
    notes: list[str] = []
    for key in ("source", "scope"):
        left, right = before[key], after[key]
        if left is not None and right is not None and left != right:
            raise SnapshotComparisonError(
                f"snapshot {key} differs; refusing to compare different directory identities"
            )
        if left is None or right is None:
            notes.append(f"{SNAPSHOT_KEYS[key]} is missing on at least one snapshot")
    return ("verified" if not notes else "uncertain", notes)


def _collection_categories(dataset: DirectoryDataset) -> set[str] | None:
    """Return explicitly observed collection categories, when the adapter recorded them."""
    value = dataset.metadata.get("categories")
    if not isinstance(value, str):
        return None
    return {item.strip() for item in value.split(",") if item.strip()}


def _diff_records(
    before_records: list[Any], after_records: list[Any], *, kind: str, identity_verified: bool
) -> list[dict[str, Any]]:
    before_by_id = {record.id: record for record in before_records}
    after_by_id = {record.id: record for record in after_records}
    changes: list[dict[str, Any]] = []
    for identifier in sorted(before_by_id.keys() | after_by_id.keys()):
        left = before_by_id.get(identifier)
        right = after_by_id.get(identifier)
        if left is None:
            if right is None:
                raise SnapshotComparisonError(
                    f"internal comparison error for {kind} record {identifier!r}"
                )
            status = "added" if identity_verified else "possibly_added"
            changes.append(
                {
                    "kind": kind,
                    "status": status,
                    "id": identifier,
                    "before": None,
                    "after": _record(right),
                    "certainty": "confirmed" if identity_verified else "indeterminate",
                }
            )
            continue
        if right is None:
            status = "removed" if identity_verified else "possibly_removed"
            changes.append(
                {
                    "kind": kind,
                    "status": status,
                    "id": identifier,
                    "before": _record(left),
                    "after": None,
                    "certainty": "confirmed" if identity_verified else "indeterminate",
                }
            )
            continue
        left_dict, right_dict = _record(left), _record(right)
        if left_dict != right_dict:
            fields = sorted(
                key
                for key in left_dict.keys() | right_dict.keys()
                if left_dict.get(key) != right_dict.get(key)
            )
            changes.append(
                {
                    "kind": kind,
                    "status": "changed" if identity_verified else "possibly_changed",
                    "id": identifier,
                    "changed_fields": fields,
                    "before": left_dict,
                    "after": right_dict,
                    "certainty": "confirmed" if identity_verified else "indeterminate",
                }
            )
    return changes


def _path_key(path: Any) -> tuple[tuple[str, ...], tuple[str, ...]]:
    return (tuple(path.object_ids), tuple(edge.relationship_id for edge in path.relationships))


def _path_value(path: Any) -> dict[str, Any]:
    return {
        "object_ids": list(path.object_ids),
        "relationship_ids": [edge.relationship_id for edge in path.relationships],
        "relationships": [
            {
                "id": edge.relationship_id,
                "source_id": edge.source_id,
                "target_id": edge.target_id,
                "type": edge.relationship_type,
                "provenance": edge.provenance,
            }
            for edge in path.relationships
        ],
    }


def _analysis_diff(
    before: AnalysisResult, after: AnalysisResult, *, snapshots_complete: bool
) -> dict[str, Any]:
    before_returned = {_path_key(item): item for item in before.paths}
    after_returned = {_path_key(item): item for item in after.paths}
    before_omitted = {_path_key(item): item for item in before.known_omitted_candidates}
    after_omitted = {_path_key(item): item for item in after.known_omitted_candidates}
    certain = before.complete and after.complete
    certainty = (
        "complete_searches_over_declared_complete_snapshots"
        if certain and snapshots_complete
        else "complete_searches_over_supplied_records_only"
        if certain
        else "uncertain_due_to_incomplete_search"
    )
    return {
        "certainty": certainty,
        "before": {
            "mode": before.mode.value,
            "requested_targets": list(before.requested_targets),
            "complete": before.complete,
            "truncated": before.truncated,
            "stop_reason": before.stop_reason,
            "expanded_relationships": before.expanded_relationships,
            "unreachable_targets": list(before.unreachable_targets),
            "unresolved_targets": list(before.unresolved_targets),
            "excluded_relationships": [
                {
                    "relationship_id": item.relationship_id,
                    "source_id": item.source_id,
                    "target_id": item.target_id,
                    "relationship_type": item.relationship_type,
                    "reason": item.reason,
                }
                for item in before.excluded_relationships
            ],
            "returned_paths": [_path_value(item) for item in before.paths],
            "known_omitted_candidates": [
                _path_value(item) for item in before.known_omitted_candidates
            ],
        },
        "after": {
            "mode": after.mode.value,
            "requested_targets": list(after.requested_targets),
            "complete": after.complete,
            "truncated": after.truncated,
            "stop_reason": after.stop_reason,
            "expanded_relationships": after.expanded_relationships,
            "unreachable_targets": list(after.unreachable_targets),
            "unresolved_targets": list(after.unresolved_targets),
            "excluded_relationships": [
                {
                    "relationship_id": item.relationship_id,
                    "source_id": item.source_id,
                    "target_id": item.target_id,
                    "relationship_type": item.relationship_type,
                    "reason": item.reason,
                }
                for item in after.excluded_relationships
            ],
            "returned_paths": [_path_value(item) for item in after.paths],
            "known_omitted_candidates": [
                _path_value(item) for item in after.known_omitted_candidates
            ],
        },
        "returned_paths_added": [
            _path_value(after_returned[key])
            for key in sorted(after_returned.keys() - before_returned.keys())
        ],
        "returned_paths_removed": [
            _path_value(before_returned[key])
            for key in sorted(before_returned.keys() - after_returned.keys())
        ],
        "known_omitted_candidates_added": [
            _path_value(after_omitted[key])
            for key in sorted(after_omitted.keys() - before_omitted.keys())
        ],
        "known_omitted_candidates_removed": [
            _path_value(before_omitted[key])
            for key in sorted(before_omitted.keys() - after_omitted.keys())
        ],
    }


def compare_snapshots(
    before: DirectoryDataset,
    after: DirectoryDataset,
    *,
    source_id: str,
    target_ids: list[str] | tuple[str, ...],
    mode: AnalysisMode | str = AnalysisMode.STRUCTURAL,
    max_path_length: int = 8,
    max_paths: int = 100,
    max_expansions: int = 100_000,
) -> dict[str, Any]:
    """Compare same-schema snapshots, qualifying identity and absence uncertainty."""
    if before.schema_version != after.schema_version:
        raise SnapshotComparisonError("snapshot schema versions differ; comparison is unsupported")
    before, before_warnings = _validate_snapshot(before, "before")
    after, after_warnings = _validate_snapshot(after, "after")
    before_info = _snapshot_info(before, "before")
    after_info = _snapshot_info(after, "after")
    if before_info["time"] is not None and after_info["time"] is not None:
        before_time = datetime.fromisoformat(str(before_info["time"]).replace("Z", "+00:00"))
        after_time = datetime.fromisoformat(str(after_info["time"]).replace("Z", "+00:00"))
        if after_time < before_time:
            raise SnapshotComparisonError("after snapshot time precedes before snapshot time")
    identity_status, warnings = _identity_status(before_info, after_info)
    for label, info in (("before", before_info), ("after", after_info)):
        identity_note = info.get("identity_note")
        if isinstance(identity_note, str):
            warnings.append(f"{label} snapshot identity limitation: {identity_note}")
    before_categories = _collection_categories(before)
    after_categories = _collection_categories(after)
    warnings.extend(before_warnings)
    warnings.extend(after_warnings)
    identity_verified = identity_status == "verified"
    if before_info["id"] is None:
        warnings.append(f"before snapshot is missing {SNAPSHOT_KEYS['id']}")
    if after_info["id"] is None:
        warnings.append(f"after snapshot is missing {SNAPSHOT_KEYS['id']}")
    if before_info["time"] is None:
        warnings.append(f"before snapshot is missing {SNAPSHOT_KEYS['time']}")
    if after_info["time"] is None:
        warnings.append(f"after snapshot is missing {SNAPSHOT_KEYS['time']}")
    if before_info["complete"] is None:
        warnings.append(
            f"before snapshot is missing {SNAPSHOT_KEYS['complete']}; absences are uncertain"
        )
    if after_info["complete"] is None:
        warnings.append(
            f"after snapshot is missing {SNAPSHOT_KEYS['complete']}; absences are uncertain"
        )
    if before_info["complete"] is False:
        warnings.append("before snapshot is declared incomplete; absent records are not removals")
    if after_info["complete"] is False:
        warnings.append("after snapshot is declared incomplete; absent records are not removals")
    if before_categories is None or after_categories is None:
        warnings.append("collection category coverage is unavailable on at least one snapshot")
    else:
        no_longer_visible = sorted(before_categories - after_categories)
        if no_longer_visible:
            warnings.append(
                "collection categories no longer visible after: "
                + ", ".join(no_longer_visible)
                + "; this is a coverage difference, not evidence of record deletion"
            )
    before_complete = before_info["complete"] is True
    after_complete = after_info["complete"] is True

    node_changes = _diff_records(
        before.objects, after.objects, kind="node", identity_verified=identity_verified
    )
    relationship_changes = _diff_records(
        before.relationships,
        after.relationships,
        kind="relationship",
        identity_verified=identity_verified,
    )
    for change in relationship_changes:
        for side in ("before", "after"):
            record = change[side]
            if record is not None and not record.get("provenance"):
                warnings.append(f"relationship {change['id']} has no {side}-snapshot provenance")
    # Absence is only a confirmed delta when the side where it is absent was declared complete.
    for change in node_changes + relationship_changes:
        if change["status"] in {"added", "possibly_added"} and not before_complete:
            change["status"], change["certainty"] = "possibly_added", "indeterminate"
        elif change["status"] in {"removed", "possibly_removed"} and not after_complete:
            change["status"], change["certainty"] = "possibly_removed", "indeterminate"

    analysis: dict[str, Any]
    findings: dict[str, Any]
    before_ids, after_ids = (
        {item.id for item in before.objects},
        {item.id for item in after.objects},
    )
    requested_ids = {source_id, *target_ids}
    if identity_verified and requested_ids <= before_ids and requested_ids <= after_ids:
        before_result = analyze_paths(
            build_graph(before),
            source_id,
            target_ids,
            mode=mode,
            max_path_length=max_path_length,
            max_paths=max_paths,
            max_expansions=max_expansions,
        )
        after_result = analyze_paths(
            build_graph(after),
            source_id,
            target_ids,
            mode=mode,
            max_path_length=max_path_length,
            max_paths=max_paths,
            max_expansions=max_expansions,
        )
        analysis = _analysis_diff(
            before_result,
            after_result,
            snapshots_complete=before_complete and after_complete,
        )
        before_report = build_report(before, before_result)
        after_report = build_report(after, after_result)
        before_findings = {
            item.finding_id: item.model_dump(mode="json") for item in before_report.findings
        }
        after_findings = {
            item.finding_id: item.model_dump(mode="json") for item in after_report.findings
        }
        findings = {
            "added": [
                after_findings[key]
                for key in sorted(after_findings.keys() - before_findings.keys())
            ],
            "removed": [
                before_findings[key]
                for key in sorted(before_findings.keys() - after_findings.keys())
            ],
            "changed": [
                {"finding_id": key, "before": before_findings[key], "after": after_findings[key]}
                for key in sorted(before_findings.keys() & after_findings.keys())
                if before_findings[key] != after_findings[key]
            ],
            "certainty": analysis["certainty"],
        }
    else:
        analysis = {
            "status": "not_compared",
            "reason": (
                "verified source/scope identity and selected IDs in both snapshots are required"
            ),
        }
        findings = {"status": "not_compared", "reason": analysis["reason"]}

    return {
        "comparison_schema_version": COMPARISON_SCHEMA_VERSION,
        "compatibility": {
            "status": "compatible" if identity_verified else "qualified",
            "schema_version": before.schema_version,
            "identity_status": identity_status,
            "content_identical": before_info["fingerprint"] == after_info["fingerprint"],
            "before_snapshot": before_info,
            "after_snapshot": after_info,
            "warnings": sorted(set(warnings)),
        },
        "collection_coverage": {
            "before_categories": sorted(before_categories)
            if before_categories is not None
            else None,
            "after_categories": sorted(after_categories) if after_categories is not None else None,
            "newly_visible": (
                sorted(after_categories - before_categories)
                if before_categories is not None and after_categories is not None
                else None
            ),
            "no_longer_visible": (
                sorted(before_categories - after_categories)
                if before_categories is not None and after_categories is not None
                else None
            ),
            "absence_means_deletion": False,
        },
        "nodes": {"changes": node_changes},
        "relationships": {"changes": relationship_changes},
        "analysis_impact": analysis,
        "finding_changes": findings,
        "limitations": [
            "Snapshot changes describe supplied records, not live directory changes.",
            "Snapshot identity is assumed only when both source and scope metadata match.",
            "An absent record is a confirmed addition/removal only when the relevant snapshot "
            "is declared complete.",
            "Candidate paths and findings do not establish effective access, privilege, or "
            "exploitability.",
            "Returned paths and known omitted candidates remain separate; incomplete analysis "
            "can identify no omitted candidate.",
        ],
    }


def serialize_comparison(report: dict[str, Any]) -> str:
    """Serialize comparison output deterministically under the existing report cap."""
    text = json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
    if len(text.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ReportSizeError(f"comparison report exceeds the {MAX_REPORT_BYTES}-byte output limit")
    return text
