"""Deterministic graph construction from validated Lattice datasets."""

from __future__ import annotations

import networkx as nx

from lattice.input import validate_value
from lattice.models import DirectoryDataset


class GraphBuildError(ValueError):
    """Raised when the graph builder receives an invalid or bypassed dataset."""


def build_graph(
    dataset: DirectoryDataset,
) -> nx.MultiDiGraph[str, dict[str, object], dict[str, object]]:
    """Build a directed multigraph while preserving every input relationship.

    Nodes use stable object IDs. Edges use relationship IDs as keys, so distinct
    records between the same pair of objects remain distinct. Input models are
    revalidated at this public boundary to guard against ``model_construct`` or
    other validation bypasses.
    """
    if not isinstance(dataset, DirectoryDataset):
        raise GraphBuildError("expected a validated DirectoryDataset instance")

    checked = validate_value(dataset)
    if not checked.valid or checked.data is None:
        details = "; ".join(
            f"{item.code} at {item.location}: {item.message}" for item in checked.errors
        )
        raise GraphBuildError(f"cannot build graph from invalid dataset: {details}")
    dataset = checked.data

    graph: nx.MultiDiGraph[str, dict[str, object], dict[str, object]] = nx.MultiDiGraph()
    graph.graph["schema_version"] = dataset.schema_version
    graph.graph["metadata"] = dict(dataset.metadata)

    for item in dataset.objects:
        node_attributes: dict[str, object] = {"id": item.id, "type": item.type.value}
        if item.name is not None:
            node_attributes["name"] = item.name
        graph.add_node(item.id, **node_attributes)

    for relationship in dataset.relationships:
        edge_attributes: dict[str, object] = {
            "relationship_id": relationship.id,
            "source_id": relationship.source_id,
            "target_id": relationship.target_id,
            "type": relationship.type.value,
        }
        if relationship.provenance is not None:
            edge_attributes["provenance"] = relationship.provenance.model_dump(exclude_none=True)
        graph.add_edge(
            relationship.source_id,
            relationship.target_id,
            key=relationship.id,
            **edge_attributes,
        )

    return graph
