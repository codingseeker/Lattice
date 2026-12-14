"""Tests for conservative local snapshot comparison."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import lattice.temporal as temporal
from lattice.cli import app
from lattice.input import validate_value
from lattice.models import DirectoryDataset
from lattice.reporting import ReportSizeError
from lattice.temporal import SnapshotComparisonError, compare_snapshots, serialize_comparison


def _dataset(
    *,
    objects: Sequence[Mapping[str, object]] | None = None,
    relationships: Sequence[Mapping[str, object]] | None = None,
    metadata: dict[str, object] | None = None,
    schema_version: str = "1.0",
) -> DirectoryDataset:
    value = {
        "schema_version": schema_version,
        "metadata": metadata or {},
        "objects": objects
        if objects is not None
        else [
            {"id": "U", "type": "user", "name": "User"},
            {"id": "G", "type": "group", "name": "Group"},
            {"id": "H", "type": "group", "name": "Other"},
        ],
        "relationships": relationships
        if relationships is not None
        else [
            {
                "id": "R1",
                "source_id": "U",
                "target_id": "G",
                "type": "member_of",
                "provenance": {"source_record_id": "ROW-1", "source": "fixture"},
            }
        ],
    }
    result = validate_value(value)
    assert result.valid and result.data is not None
    return result.data


def _meta(snapshot_id: str, *, complete: bool = True) -> dict[str, object]:
    return {
        "lattice_snapshot_id": snapshot_id,
        "lattice_snapshot_source": "directory-A",
        "lattice_snapshot_scope": "forest-root",
        "lattice_snapshot_time": "2026-01-01T00:00:00Z",
        "lattice_snapshot_complete": complete,
    }


def _compare(
    before: DirectoryDataset,
    after: DirectoryDataset,
    *,
    mode: str = "structural",
    max_path_length: int = 8,
    max_paths: int = 100,
    max_expansions: int = 100_000,
) -> dict[str, Any]:
    return compare_snapshots(
        before,
        after,
        source_id="U",
        target_ids=["G"],
        mode=mode,
        max_path_length=max_path_length,
        max_paths=max_paths,
        max_expansions=max_expansions,
    )


def test_identical_snapshots_are_deterministic_and_keep_existing_report_schema() -> None:
    dataset = _dataset(metadata=_meta("S1"))
    first = _compare(dataset, dataset)
    second = _compare(dataset, dataset)
    assert first["compatibility"]["status"] == "compatible"
    assert first["nodes"]["changes"] == []
    assert first["relationships"]["changes"] == []
    assert (
        first["analysis_impact"]["certainty"]
        == "complete_searches_over_declared_complete_snapshots"
    )
    assert first["finding_changes"]["added"] == []
    assert serialize_comparison(first) == serialize_comparison(second)
    assert first["analysis_impact"]["before"]["returned_paths"]


def test_added_and_removed_nodes_are_confirmed_only_with_complete_snapshots() -> None:
    before = _dataset(metadata=_meta("S1"))
    after = _dataset(
        objects=[
            {"id": "U", "type": "user", "name": "User"},
            {"id": "G", "type": "group", "name": "Group"},
            {"id": "H", "type": "group", "name": "Other"},
            {"id": "N", "type": "computer", "name": "New"},
        ],
        metadata=_meta("S2"),
    )
    changes = _compare(before, after)["nodes"]["changes"]
    assert [(item["id"], item["status"], item["certainty"]) for item in changes] == [
        ("N", "added", "confirmed")
    ]
    removed = _compare(after, before)["nodes"]["changes"]
    assert [(item["id"], item["status"]) for item in removed] == [("N", "removed")]


def test_different_identifiers_are_not_fuzzy_matched_by_name() -> None:
    before = _dataset(metadata=_meta("S1"))
    after = _dataset(
        objects=[
            {"id": "U-RENAMED", "type": "user", "name": "User"},
            {"id": "G", "type": "group", "name": "Group"},
            {"id": "H", "type": "group", "name": "Other"},
        ],
        relationships=[
            {
                "id": "R1",
                "source_id": "U-RENAMED",
                "target_id": "G",
                "type": "member_of",
                "provenance": {"source_record_id": "ROW-1", "source": "fixture"},
            }
        ],
        metadata=_meta("S2"),
    )
    report = _compare(before, after)
    assert {item["id"] for item in report["nodes"]["changes"]} == {"U", "U-RENAMED"}
    assert {item["status"] for item in report["nodes"]["changes"]} == {"added", "removed"}
    assert report["analysis_impact"]["status"] == "not_compared"


def test_changed_object_properties_and_relationship_direction_are_evidence_linked() -> None:
    before = _dataset(metadata=_meta("S1"))
    changed = _dataset(
        objects=[
            {"id": "U", "type": "user", "name": "Renamed"},
            {"id": "G", "type": "group", "name": "Group"},
            {"id": "H", "type": "group", "name": "Other"},
        ],
        relationships=[{"id": "R1", "source_id": "G", "target_id": "H", "type": "member_of"}],
        metadata=_meta("S2"),
    )
    report = _compare(before, changed)
    node_change = report["nodes"]["changes"][0]
    assert node_change["changed_fields"] == ["name"]
    rel_change = report["relationships"]["changes"][0]
    assert rel_change["status"] == "changed"
    assert set(rel_change["changed_fields"]) == {"source_id", "target_id", "provenance"}
    assert rel_change["before"]["source_id"] == "U"
    assert rel_change["after"]["source_id"] == "G"
    assert any("provenance" in warning for warning in report["compatibility"]["warnings"])


def test_added_and_removed_relationships_require_absence_side_completeness() -> None:
    before = _dataset(metadata=_meta("S1"))
    after = _dataset(
        relationships=[
            {
                "id": "R1",
                "source_id": "U",
                "target_id": "G",
                "type": "member_of",
                "provenance": {"source_record_id": "ROW-1", "source": "fixture"},
            },
            {"id": "R2", "source_id": "U", "target_id": "H", "type": "member_of"},
        ],
        metadata=_meta("S2"),
    )
    added = _compare(before, after)["relationships"]["changes"]
    assert [(item["id"], item["status"]) for item in added] == [("R2", "added")]
    incomplete_before = _dataset(metadata=_meta("S1", complete=False))
    uncertain = _compare(incomplete_before, after)["relationships"]["changes"]
    assert uncertain[0]["status"] == "possibly_added"
    assert uncertain[0]["certainty"] == "indeterminate"
    removed = _compare(after, before)["relationships"]["changes"]
    assert [(item["id"], item["status"]) for item in removed] == [("R2", "removed")]


def test_type_changes_outside_schema_one_are_rejected_at_validation() -> None:
    result = validate_value(
        {
            "schema_version": "1.0",
            "objects": [
                {"id": "U", "type": "user"},
                {"id": "G", "type": "group"},
            ],
            "relationships": [
                {"id": "R", "source_id": "U", "target_id": "G", "type": "unknown_relationship"}
            ],
        }
    )
    assert not result.valid
    assert any("schema_validation" == item.code for item in result.errors)


def test_incompatible_schema_source_or_scope_fails_clearly() -> None:
    before = _dataset(metadata=_meta("S1"))
    other_schema = before.model_copy(update={"schema_version": "2.0"})
    with pytest.raises(SnapshotComparisonError, match="schema versions differ"):
        _compare(before, other_schema)
    with pytest.raises(SnapshotComparisonError, match="source differs"):
        _compare(
            before, _dataset(metadata={**_meta("S2"), "lattice_snapshot_source": "directory-B"})
        )
    with pytest.raises(SnapshotComparisonError, match="scope differs"):
        _compare(before, _dataset(metadata={**_meta("S2"), "lattice_snapshot_scope": "OU-2"}))
    with pytest.raises(SnapshotComparisonError, match="precedes"):
        _compare(
            _dataset(metadata={**_meta("S1"), "lattice_snapshot_time": "2026-02-01T00:00:00Z"}),
            _dataset(metadata={**_meta("S2"), "lattice_snapshot_time": "2026-01-01T00:00:00Z"}),
        )


def test_timestamp_ordering_uses_absolute_instants_not_clock_text() -> None:
    objects = [
        {"id": "U", "type": "user", "name": "User"},
        {"id": "G", "type": "group", "name": "Group"},
    ]
    relationships = [{"id": "R1", "source_id": "U", "target_id": "G", "type": "member_of"}]
    before = _dataset(
        objects=objects,
        relationships=relationships,
        metadata={**_meta("S1"), "lattice_snapshot_time": "2026-01-01T00:00:00+02:00"},
    )
    same_instant = _dataset(
        objects=objects,
        relationships=relationships,
        metadata={**_meta("S2"), "lattice_snapshot_time": "2025-12-31T22:00:00Z"},
    )
    assert _compare(before, same_instant)["compatibility"]["status"] == "compatible"

    earlier_instant = _dataset(
        objects=objects,
        relationships=relationships,
        metadata={**_meta("S2"), "lattice_snapshot_time": "2025-12-31T21:59:59Z"},
    )
    with pytest.raises(SnapshotComparisonError, match="precedes"):
        _compare(before, earlier_instant)


def test_missing_snapshot_identity_and_provenance_are_explicit_uncertainty() -> None:
    before = _dataset()
    after = _dataset(
        objects=[{"id": "X", "type": "user"}, {"id": "G", "type": "group"}], relationships=[]
    )
    report = _compare(before, after)
    assert report["compatibility"]["status"] == "qualified"
    assert report["analysis_impact"]["status"] == "not_compared"
    assert any("is missing" in item for item in report["compatibility"]["warnings"])
    assert (
        next(item for item in report["nodes"]["changes"] if item["id"] == "X")["status"]
        == "possibly_added"
    )


def test_incomplete_after_snapshot_does_not_call_absence_a_removal() -> None:
    before = _dataset(
        objects=[
            {"id": "U", "type": "user"},
            {"id": "G", "type": "group"},
            {"id": "H", "type": "group", "name": "Other"},
        ],
        metadata=_meta("S1"),
    )
    after = _dataset(
        objects=[
            {"id": "U", "type": "user"},
            {"id": "G", "type": "group", "name": "Group"},
        ],
        metadata=_meta("S2", complete=False),
    )
    report = _compare(before, after)
    removed = [item for item in report["nodes"]["changes"] if item["id"] == "H"]
    assert removed[0]["status"] == "possibly_removed"
    assert any("declared incomplete" in item for item in report["compatibility"]["warnings"])


def test_collection_coverage_changes_are_not_reported_as_deletions() -> None:
    before = _dataset(metadata={**_meta("S1", complete=False), "categories": "groups,users"})
    after = _dataset(metadata={**_meta("S2", complete=False), "categories": "users"})
    report = _compare(before, after)
    coverage = report["collection_coverage"]
    assert coverage["before_categories"] == ["groups", "users"]
    assert coverage["after_categories"] == ["users"]
    assert coverage["no_longer_visible"] == ["groups"]
    assert coverage["absence_means_deletion"] is False
    assert any(
        "not evidence of record deletion" in item for item in report["compatibility"]["warnings"]
    )


def test_candidate_path_and_finding_deltas_are_reported() -> None:
    objects = [
        {"id": "U", "type": "user"},
        {"id": "G", "type": "group"},
        {"id": "H", "type": "group"},
    ]
    before = _dataset(
        objects=objects,
        relationships=[{"id": "R1", "source_id": "U", "target_id": "G", "type": "member_of"}],
        metadata=_meta("S1"),
    )
    after = _dataset(
        objects=objects,
        relationships=[
            {"id": "R1", "source_id": "U", "target_id": "G", "type": "member_of"},
            {"id": "R2", "source_id": "U", "target_id": "G", "type": "member_of"},
        ],
        metadata=_meta("S2"),
    )
    report = compare_snapshots(before, after, source_id="U", target_ids=["G"])
    assert report["analysis_impact"]["returned_paths_added"] == [
        {
            "object_ids": ["U", "G"],
            "relationship_ids": ["R2"],
            "relationships": [
                {
                    "id": "R2",
                    "source_id": "U",
                    "target_id": "G",
                    "type": "member_of",
                    "provenance": None,
                }
            ],
        }
    ]
    assert report["finding_changes"]["changed"]


def test_analysis_incompleteness_and_known_omitted_paths_stay_separate() -> None:
    objects = [
        {"id": "U", "type": "user"},
        {"id": "A", "type": "group"},
        {"id": "G", "type": "group"},
    ]
    relationships = [
        {"id": "R1", "source_id": "U", "target_id": "G", "type": "member_of"},
        {"id": "R2", "source_id": "U", "target_id": "A", "type": "member_of"},
        {"id": "R3", "source_id": "A", "target_id": "G", "type": "member_of"},
    ]
    dataset = _dataset(objects=objects, relationships=relationships, metadata=_meta("S1"))
    capped = compare_snapshots(dataset, dataset, source_id="U", target_ids=["G"], max_paths=1)
    paths = capped["analysis_impact"]["before"]
    assert paths["truncated"] is True
    assert len(paths["returned_paths"]) == 1
    assert len(paths["known_omitted_candidates"]) == 1
    stopped = compare_snapshots(dataset, dataset, source_id="U", target_ids=["G"], max_expansions=1)
    incomplete = stopped["analysis_impact"]["before"]
    assert incomplete["truncated"] is True
    assert incomplete["known_omitted_candidates"] == []


def test_known_omitted_candidate_deltas_are_reported_separately() -> None:
    objects = [
        {"id": "U", "type": "user"},
        {"id": "A", "type": "group"},
        {"id": "G", "type": "group"},
    ]
    before = _dataset(
        objects=objects,
        relationships=[
            {"id": "R1", "source_id": "U", "target_id": "G", "type": "member_of"},
            {"id": "R2", "source_id": "U", "target_id": "A", "type": "member_of"},
            {"id": "R3", "source_id": "A", "target_id": "G", "type": "member_of"},
        ],
        metadata=_meta("S1"),
    )
    after = _dataset(
        objects=objects,
        relationships=[{"id": "R1", "source_id": "U", "target_id": "G", "type": "member_of"}],
        metadata=_meta("S2"),
    )
    report = compare_snapshots(before, after, source_id="U", target_ids=["G"], max_paths=1)
    assert report["analysis_impact"]["known_omitted_candidates_removed"] == [
        {
            "object_ids": ["U", "G"],
            "relationship_ids": ["R1"],
            "relationships": [
                {
                    "id": "R1",
                    "source_id": "U",
                    "target_id": "G",
                    "type": "member_of",
                    "provenance": None,
                }
            ],
        }
    ]
    assert report["analysis_impact"]["before"]["stop_reason"] == "max_paths"


def test_malformed_snapshot_metadata_and_output_bound_fail_safely(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dataset = _dataset(metadata={**_meta("S1"), "lattice_snapshot_time": "yesterday"})
    with pytest.raises(SnapshotComparisonError, match="ISO 8601"):
        _compare(dataset, dataset)
    monkeypatch.setattr(temporal, "MAX_REPORT_BYTES", 1)
    with pytest.raises(ReportSizeError, match="output limit"):
        serialize_comparison({"small": "report"})


def test_compare_cli_accepts_existing_input_and_rejects_malformed_input(tmp_path: Path) -> None:
    fixture = Path(__file__).parents[1] / "fixtures/synthetic/valid.json"
    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "compare",
            str(fixture),
            str(fixture),
            "--source",
            "SYN-USER-001",
            "--target",
            "SYN-GROUP-001",
        ],
    )
    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["compatibility"]["status"] == "qualified"
    bad = tmp_path / "invalid.json"
    bad.write_text("{", encoding="utf-8")
    failed = runner.invoke(
        app,
        [
            "compare",
            str(bad),
            str(fixture),
            "--source",
            "SYN-USER-001",
            "--target",
            "SYN-GROUP-001",
        ],
    )
    assert failed.exit_code == 2
    dangling = tmp_path / "dangling.json"
    dangling.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "objects": [{"id": "U", "type": "user"}],
                "relationships": [
                    {"id": "R", "source_id": "U", "target_id": "MISSING", "type": "member_of"}
                ],
            }
        ),
        encoding="utf-8",
    )
    invalid = runner.invoke(
        app,
        [
            "compare",
            str(fixture),
            str(dangling),
            "--source",
            "SYN-USER-001",
            "--target",
            "SYN-GROUP-001",
        ],
    )
    assert invalid.exit_code == 2


def test_compare_warnings_do_not_corrupt_json_stdout(tmp_path: Path) -> None:
    value = {
        "schema_version": "1.0",
        "objects": [
            {"id": "S", "type": "user"},
            {"id": "T", "type": "group"},
        ],
        "relationships": [
            {"id": "R1", "source_id": "S", "target_id": "T", "type": "member_of"},
            {"id": "R2", "source_id": "S", "target_id": "T", "type": "member_of"},
        ],
    }
    input_path = tmp_path / "warnings.json"
    input_path.write_text(json.dumps(value), encoding="utf-8")

    result = CliRunner().invoke(
        app,
        ["compare", str(input_path), str(input_path), "--source", "S", "--target", "T"],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["comparison_schema_version"] == "1.0"
    assert "WARNING [before:repeated_relationship]" not in result.stdout
    assert "WARNING [before:repeated_relationship]" in result.stderr
    assert "WARNING [after:repeated_relationship]" in result.stderr


def test_compare_accepts_one_stdin_input() -> None:
    fixture = Path(__file__).parents[1] / "fixtures/synthetic/valid.json"

    result = CliRunner().invoke(
        app,
        [
            "compare",
            "-",
            str(fixture),
            "--source",
            "SYN-USER-001",
            "--target",
            "SYN-GROUP-001",
        ],
        input=fixture.read_bytes(),
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["comparison_schema_version"] == "1.0"
