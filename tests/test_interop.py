"""Tests for the export-only BloodHound CE v9.8.0 OpenGraph adapter."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest
from typer.testing import CliRunner

import lattice.reporting as reporting_module
from lattice.cli import app
from lattice.input import validate_value
from lattice.interop import (
    MEMBER_OF_EDGE_KIND,
    ExportError,
    _validate_payload,
    build_opengraph_export,
    serialize_opengraph_export,
)
from lattice.models import DirectoryDataset

FIXTURES = Path(__file__).parents[1] / "fixtures" / "synthetic"
runner = CliRunner()


def _dataset(
    *,
    objects: Sequence[Mapping[str, object]] | None = None,
    relationships: Sequence[Mapping[str, object]] | None = None,
    metadata: dict[str, object] | None = None,
) -> DirectoryDataset:
    value = {
        "schema_version": "1.0",
        "metadata": metadata
        if metadata is not None
        else {"dataset_name": "Example", "is_synthetic": True},
        "objects": objects
        if objects is not None
        else [
            {"id": "SYN-U", "type": "user", "name": "Avery Example"},
            {"id": "SYN-G", "type": "group"},
        ],
        "relationships": relationships
        if relationships is not None
        else [
            {
                "id": "SYN-R1",
                "source_id": "SYN-U",
                "target_id": "SYN-G",
                "type": "member_of",
                "provenance": {"source_record_id": "ROW-1", "source": "synthetic"},
            }
        ],
    }
    result = validate_value(value)
    assert result.valid and result.data is not None
    return result.data


def test_mapping_preserves_ids_types_direction_and_provenance() -> None:
    payload = build_opengraph_export(_dataset())
    assert set(payload) == {"graph"}
    graph = payload["graph"]
    nodes = {node["id"]: node for node in graph["nodes"]}
    assert set(nodes) == {"SYN-U", "SYN-G"}
    assert nodes["SYN-U"]["kinds"] == ["Lattice_User"]
    assert nodes["SYN-G"]["kinds"] == ["Lattice_Group"]
    assert nodes["SYN-U"]["properties"] == {"name": "Avery Example"}
    assert "properties" not in nodes["SYN-G"]
    assert [edge["kind"] for edge in graph["edges"]] == [MEMBER_OF_EDGE_KIND]
    edge = graph["edges"][0]
    assert edge["start"] == {"match_by": "id", "value": "SYN-U"}
    assert edge["end"] == {"match_by": "id", "value": "SYN-G"}
    assert edge["properties"] == {
        "lattice_relationship_id": "SYN-R1",
        "lattice_provenance_json": json.dumps(
            {"source_record_id": "ROW-1", "source": "synthetic"},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ),
    }


def test_empty_name_is_exported_verbatim() -> None:
    dataset = _dataset(
        objects=[
            {"id": "SYN-U", "type": "user", "name": ""},
            {"id": "SYN-G", "type": "group"},
        ]
    )
    node = {node["id"]: node for node in build_opengraph_export(dataset)["graph"]["nodes"]}["SYN-U"]
    assert node["properties"] == {"name": ""}
    serialized_nodes = {
        node["id"]: node
        for node in json.loads(serialize_opengraph_export(dataset))["graph"]["nodes"]
    }
    assert serialized_nodes["SYN-U"]["properties"] == {"name": ""}


def test_export_is_deterministic_and_order_independent() -> None:
    objects = [
        {"id": "Z-OBJ", "type": "group", "name": "Zulu"},
        {"id": "A-OBJ", "type": "user", "name": "Alpha"},
    ]
    relationships = [
        {
            "id": "R-2",
            "source_id": "A-OBJ",
            "target_id": "Z-OBJ",
            "type": "member_of",
            "provenance": {"source_record_id": "ROW-2", "source": "synthetic"},
        },
        {
            "id": "R-1",
            "source_id": "A-OBJ",
            "target_id": "Z-OBJ",
            "type": "member_of",
            "provenance": {"source_record_id": "ROW-1", "source": "synthetic"},
        },
    ]
    forward = _dataset(objects=objects, relationships=relationships)
    reversed_order = _dataset(
        objects=list(reversed(objects)), relationships=list(reversed(relationships))
    )
    assert [item.id for item in forward.objects] == ["Z-OBJ", "A-OBJ"]
    assert [item.id for item in reversed_order.objects] == ["A-OBJ", "Z-OBJ"]
    assert [item.id for item in forward.relationships] == ["R-2", "R-1"]
    assert [item.id for item in reversed_order.relationships] == ["R-1", "R-2"]

    serialized = serialize_opengraph_export(forward)
    assert serialized == serialize_opengraph_export(reversed_order)
    assert build_opengraph_export(forward) == build_opengraph_export(reversed_order)

    graph = build_opengraph_export(reversed_order)["graph"]
    assert [node["id"] for node in graph["nodes"]] == ["A-OBJ", "Z-OBJ"]
    assert [edge["properties"]["lattice_relationship_id"] for edge in graph["edges"]] == [
        "R-1",
        "R-2",
    ]


def test_parallel_relationship_records_remain_distinct_edges() -> None:
    dataset = _dataset(
        relationships=[
            {"id": "R-1", "source_id": "SYN-U", "target_id": "SYN-G", "type": "member_of"},
            {"id": "R-2", "source_id": "SYN-U", "target_id": "SYN-G", "type": "member_of"},
        ]
    )
    edges = build_opengraph_export(dataset)["graph"]["edges"]
    assert [edge["properties"]["lattice_relationship_id"] for edge in edges] == ["R-1", "R-2"]


def test_missing_provenance_is_omitted_not_invented() -> None:
    dataset = _dataset(
        relationships=[
            {"id": "R-1", "source_id": "SYN-U", "target_id": "SYN-G", "type": "member_of"}
        ]
    )
    edge = build_opengraph_export(dataset)["graph"]["edges"][0]
    assert edge["properties"] == {"lattice_relationship_id": "R-1"}


def test_empty_dataset_exports_an_empty_graph() -> None:
    payload = build_opengraph_export(_dataset(objects=[], relationships=[]))
    assert payload == {"graph": {"nodes": [], "edges": []}}


def test_dataset_metadata_is_not_exported() -> None:
    payload = serialize_opengraph_export(_dataset(metadata={"dataset_name": "Local Copy"}))
    assert "metadata" not in json.loads(payload)
    assert "dataset_name" not in payload


@pytest.mark.parametrize(
    "object_id", ["user:sid", "S:D", ":"], ids=["embedded", "second-part", "leading"]
)
def test_object_ids_containing_colon_are_rejected_not_rewritten(object_id: str) -> None:
    dataset = _dataset(
        objects=[
            {"id": object_id, "type": "user"},
            {"id": "SYN-G", "type": "group"},
        ],
        relationships=[
            {"id": "R-1", "source_id": object_id, "target_id": "SYN-G", "type": "member_of"}
        ],
    )
    with pytest.raises(ExportError, match="':'"):
        build_opengraph_export(dataset)


def test_all_object_types_map_to_versioned_lattice_kinds() -> None:
    dataset = _dataset(
        objects=[
            {"id": "U", "type": "user"},
            {"id": "G", "type": "group"},
            {"id": "C", "type": "computer"},
            {"id": "D", "type": "domain"},
        ],
        relationships=[],
    )
    nodes = {node["id"]: node for node in build_opengraph_export(dataset)["graph"]["nodes"]}
    assert nodes["U"]["kinds"] == ["Lattice_User"]
    assert nodes["G"]["kinds"] == ["Lattice_Group"]
    assert nodes["C"]["kinds"] == ["Lattice_Computer"]
    assert nodes["D"]["kinds"] == ["Lattice_Domain"]


def test_non_schema_1_datasets_are_rejected() -> None:
    dataset = _dataset()
    with pytest.raises(ExportError, match="schema version"):
        build_opengraph_export(dataset.model_copy(update={"schema_version": "2.0"}))


def test_non_membership_relationship_types_are_refused_not_reinterpreted() -> None:
    dataset = _dataset(
        relationships=[
            {
                "id": "R-1",
                "source_id": "SYN-U",
                "target_id": "SYN-G",
                "type": "generic_all",
            }
        ]
    )
    with pytest.raises(ExportError, match="no OpenGraph kind mapping"):
        build_opengraph_export(dataset)


def test_payload_contract_invariants_hold_for_every_node_and_edge() -> None:
    payload = build_opengraph_export(_dataset())
    for node in payload["graph"]["nodes"]:
        assert isinstance(node["id"], str) and node["id"] and ":" not in node["id"]
        assert isinstance(node["kinds"], list) and 1 <= len(node["kinds"]) <= 3
        assert "objectid" not in (node.get("properties") or {})
        for kind in node["kinds"]:
            assert not kind.lower().startswith("tag_")
    for edge in payload["graph"]["edges"]:
        for endpoint in ("start", "end"):
            assert edge[endpoint]["match_by"] == "id"
            assert isinstance(edge[endpoint]["value"], str)
        assert edge["kind"] == MEMBER_OF_EDGE_KIND


def test_output_size_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reporting_module, "MAX_REPORT_BYTES", 1)
    with pytest.raises(reporting_module.ReportSizeError, match="output limit"):
        serialize_opengraph_export(_dataset())


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ([], "payload must be an object"),
        ({"graph": {"nodes": "not-an-array", "edges": []}}, "must be arrays"),
        ({"graph": {"nodes": [], "edges": "not-an-array"}}, "must be arrays"),
        ({"graph": {"nodes": ["not-an-object"], "edges": []}}, "must be objects"),
        ({"graph": {"nodes": [], "edges": ["not-an-object"]}}, "must be objects"),
    ],
    ids=["payload", "nodes", "edges", "node-entry", "edge-entry"],
)
def test_payload_contract_rejects_malformed_containers(payload: object, message: str) -> None:
    with pytest.raises(ExportError, match=message):
        _validate_payload(payload)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_payload_contract_rejects_non_finite_numeric_properties(value: float) -> None:
    payload = {
        "graph": {
            "nodes": [
                {
                    "id": "NODE",
                    "kinds": ["Lattice_User"],
                    "properties": {"score": value},
                }
            ],
            "edges": [],
        }
    }
    with pytest.raises(ExportError, match="finite"):
        _validate_payload(payload)


def test_export_cli_writes_file_requires_force_and_streams_payload(
    tmp_path: Path,
) -> None:
    fixture = FIXTURES / "valid.json"
    destination = tmp_path / "opengraph.json"
    args = ["export", str(fixture), "--output", str(destination)]
    first = runner.invoke(app, args)
    assert first.exit_code == 0, first.output
    payload = json.loads(destination.read_text(encoding="utf-8"))
    kinds = {node["id"]: node["kinds"] for node in payload["graph"]["nodes"]}
    assert kinds["SYN-USER-001"] == ["Lattice_User"]
    assert kinds["SYN-DOMAIN-001"] == ["Lattice_Domain"]
    assert "opengraph" in first.output
    again = runner.invoke(app, args)
    assert again.exit_code == 2 and "already exists" in again.output
    assert "output file" in again.output
    forced = runner.invoke(app, [*args, "--force"])
    assert forced.exit_code == 0
    streamed = runner.invoke(app, ["export", str(fixture)])
    assert streamed.exit_code == 0
    streamed_payload = json.loads(streamed.output)
    assert streamed_payload == payload


def test_export_cli_reports_validation_and_adapter_errors(tmp_path: Path) -> None:
    invalid = tmp_path / "invalid.json"
    invalid.write_text("{", encoding="utf-8")
    failed = runner.invoke(app, ["export", str(invalid)])
    assert failed.exit_code == 2 and "malformed_json" in failed.output

    unsupported = tmp_path / "colon.json"
    unsupported.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "objects": [{"id": "A:B", "type": "user"}, {"id": "G", "type": "group"}],
                "relationships": [
                    {"id": "R", "source_id": "A:B", "target_id": "G", "type": "member_of"}
                ],
            }
        ),
        encoding="utf-8",
    )
    refused = runner.invoke(app, ["export", str(unsupported)])
    assert refused.exit_code == 2 and "':'" in refused.output and "Traceback" not in refused.output

    no_force = runner.invoke(app, ["export", str(FIXTURES / "valid.json"), "--force"])
    assert no_force.exit_code == 2 and "--force requires --output" in no_force.output
