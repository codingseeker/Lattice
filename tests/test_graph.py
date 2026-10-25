"""Tests for normalized graph construction."""

from typing import Any

import networkx as nx
import pytest

from lattice.graph import GraphBuildError, build_graph
from lattice.input import validate_value
from lattice.models import DirectoryDataset, Relationship


def _dataset(
    objects: list[dict[str, Any]], relationships: list[dict[str, Any]] | None = None
) -> DirectoryDataset:
    result = validate_value(
        {
            "schema_version": "1.0",
            "metadata": {"synthetic": True},
            "objects": objects,
            "relationships": relationships or [],
        }
    )
    assert result.valid and result.data is not None
    return result.data


def _relationship(
    relationship_id: str, source: str, target: str, provenance: dict[str, str] | None = None
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "id": relationship_id,
        "source_id": source,
        "target_id": target,
        "type": "member_of",
    }
    if provenance is not None:
        record["provenance"] = provenance
    return record


def test_empty_valid_dataset_builds_empty_multidigraph() -> None:
    graph = build_graph(_dataset([]))
    assert isinstance(graph, nx.MultiDiGraph)
    assert graph.number_of_nodes() == 0
    assert graph.number_of_edges() == 0


def test_single_node_uses_stable_id_and_omits_absent_optional_name() -> None:
    graph = build_graph(_dataset([{"id": "SYN-U1", "type": "user"}]))
    assert list(graph.nodes) == ["SYN-U1"]
    assert graph.nodes["SYN-U1"] == {"id": "SYN-U1", "type": "user"}


def test_nodes_preserve_types_names_and_dataset_metadata() -> None:
    dataset = _dataset(
        [
            {"id": "SYN-U1", "type": "user", "name": "Casey Example"},
            {"id": "SYN-G1", "type": "group", "name": "Readers"},
            {"id": "SYN-C1", "type": "computer"},
            {"id": "SYN-D1", "type": "domain"},
        ]
    )
    graph = build_graph(dataset)
    assert graph.nodes["SYN-U1"] == {"id": "SYN-U1", "type": "user", "name": "Casey Example"}
    assert graph.nodes["SYN-G1"]["type"] == "group"
    assert graph.nodes["SYN-C1"]["type"] == "computer"
    assert graph.nodes["SYN-D1"]["type"] == "domain"
    assert graph.graph["metadata"] == {"synthetic": True}
    assert graph.graph["schema_version"] == "1.0"


def test_edges_are_directed_and_preserve_type_and_provenance() -> None:
    provenance = {"source_record_id": "SYN-ROW-1", "source": "test fixture"}
    dataset = _dataset(
        [{"id": "SYN-U1", "type": "user"}, {"id": "SYN-G1", "type": "group"}],
        [_relationship("SYN-R1", "SYN-U1", "SYN-G1", provenance)],
    )
    graph = build_graph(dataset)
    assert graph.has_edge("SYN-U1", "SYN-G1", key="SYN-R1")
    assert not graph.has_edge("SYN-G1", "SYN-U1")
    edge = graph.edges["SYN-U1", "SYN-G1", "SYN-R1"]
    assert edge["type"] == "member_of"
    assert edge["source_id"] == "SYN-U1" and edge["target_id"] == "SYN-G1"
    assert edge["relationship_id"] == "SYN-R1"
    assert edge["provenance"] == provenance


def test_parallel_repeated_relationship_records_are_both_preserved() -> None:
    dataset = _dataset(
        [{"id": "SYN-U1", "type": "user"}, {"id": "SYN-G1", "type": "group"}],
        [
            _relationship("SYN-R1", "SYN-U1", "SYN-G1"),
            _relationship("SYN-R2", "SYN-U1", "SYN-G1"),
        ],
    )
    graph = build_graph(dataset)
    assert graph.number_of_edges() == 2
    assert set(graph["SYN-U1"]["SYN-G1"]) == {"SYN-R1", "SYN-R2"}


def test_cycles_are_supported_without_graph_builder_interpretation() -> None:
    dataset = _dataset(
        [{"id": "SYN-G1", "type": "group"}, {"id": "SYN-G2", "type": "group"}],
        [
            _relationship("SYN-R1", "SYN-G1", "SYN-G2"),
            _relationship("SYN-R2", "SYN-G2", "SYN-G1"),
        ],
    )
    graph = build_graph(dataset)
    assert graph.number_of_edges() == 2
    assert nx.is_strongly_connected(graph)


def test_optional_provenance_is_omitted_when_absent() -> None:
    dataset = _dataset(
        [{"id": "SYN-U1", "type": "user"}, {"id": "SYN-G1", "type": "group"}],
        [_relationship("SYN-R1", "SYN-U1", "SYN-G1")],
    )
    edge = build_graph(dataset).edges["SYN-U1", "SYN-G1", "SYN-R1"]
    assert "provenance" not in edge


def test_graph_build_does_not_mutate_input_models() -> None:
    dataset = _dataset(
        [{"id": "SYN-U1", "type": "user"}, {"id": "SYN-G1", "type": "group"}],
        [_relationship("SYN-R1", "SYN-U1", "SYN-G1", {"source": "synthetic"})],
    )
    before = dataset.model_dump(mode="json")
    build_graph(dataset)
    assert dataset.model_dump(mode="json") == before


def test_identical_inputs_create_equivalent_graphs() -> None:
    dataset = _dataset(
        [{"id": "SYN-U1", "type": "user"}, {"id": "SYN-G1", "type": "group"}],
        [_relationship("SYN-R1", "SYN-U1", "SYN-G1")],
    )
    first, second = build_graph(dataset), build_graph(dataset)
    assert nx.utils.graphs_equal(first, second)


@pytest.mark.parametrize(
    "relationship",
    [
        Relationship.model_construct(
            id="SYN-R1", source_id="SYN-U1", target_id="SYN-MISSING", type="member_of"
        ),
        Relationship.model_construct(
            id="SYN-R1", source_id="SYN-U1", target_id="SYN-G1", type="admin_to"
        ),
    ],
)
def test_validation_bypass_fails_safely_without_partial_graph(relationship: Relationship) -> None:
    dataset = DirectoryDataset.model_construct(
        schema_version="1.0",
        metadata={},
        objects=[
            {"id": "SYN-U1", "type": "user"},
            {"id": "SYN-G1", "type": "group"},
        ],
        relationships=[relationship],
    )
    with pytest.raises(GraphBuildError, match="invalid dataset"):
        build_graph(dataset)


def test_non_dataset_input_is_rejected_actionably() -> None:
    with pytest.raises(GraphBuildError, match="DirectoryDataset"):
        build_graph({})  # type: ignore[arg-type]


def test_duplicate_relationship_ids_in_bypassed_model_are_rejected() -> None:
    first = Relationship.model_construct(
        id="SYN-R1", source_id="SYN-U1", target_id="SYN-G1", type="member_of"
    )
    second = Relationship.model_construct(
        id="SYN-R1", source_id="SYN-U1", target_id="SYN-G1", type="member_of"
    )
    dataset = DirectoryDataset.model_construct(
        schema_version="1.0",
        metadata={},
        objects=[
            {"id": "SYN-U1", "type": "user"},
            {"id": "SYN-G1", "type": "group"},
        ],
        relationships=[first, second],
    )
    with pytest.raises(GraphBuildError, match="duplicate_relationship_id"):
        build_graph(dataset)
