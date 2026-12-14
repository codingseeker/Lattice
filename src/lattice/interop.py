"""Export-only BloodHound OpenGraph adapter for schema 1.0 datasets.

The adapter maps already validated Lattice input records into a generic
BloodHound Community Edition (CE) v9.8.0 OpenGraph JSON payload. It is export
only: it never ingests, queries, contacts, or modifies a BloodHound instance or
an Active Directory environment, and it adds no security-transition semantics.

The exported payload is a plain ``.json`` file intended for the normal CE file
import path; no extension registration is carried out. Lattice does not verify
server-side ingest behavior offline, so the payload is contract-checked here
against the version-pinned OpenGraph node/edge requirements reviewed for CE
v9.8.0 (see ``docs/interoperability.md`` for sources and limits).
"""

from __future__ import annotations

import json
import math
import re
from typing import Any

from lattice.input import validate_value
from lattice.models import DirectoryDataset
from lattice.reporting import _check_report_size

OPENGRAPH_EXPORT_REVISION = "1.0"
NODE_KIND_BY_OBJECT_TYPE: dict[str, str] = {
    "user": "Lattice_User",
    "group": "Lattice_Group",
    "computer": "Lattice_Computer",
    "domain": "Lattice_Domain",
}
MEMBER_OF_EDGE_KIND = "Lattice_MemberOf"
RELATIONSHIP_ID_PROPERTY = "lattice_relationship_id"
PROVENANCE_PROPERTY = "lattice_provenance_json"
MAX_ERROR_IDS_LISTED = 5


class ExportError(ValueError):
    """Raised when a validated dataset cannot be exported without silent loss."""


def serialize_opengraph_export(dataset: DirectoryDataset) -> str:
    """Serialize the generic OpenGraph JSON payload with stable ordering."""
    payload = build_opengraph_export(dataset)
    content = (
        json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n"
    )
    _check_report_size(content)
    return content


def build_opengraph_export(dataset: DirectoryDataset) -> dict[str, Any]:
    """Build the deterministic generic OpenGraph payload for a validated dataset.

    Mapping (documented in ``docs/interoperability.md``):

    - object ``id`` -> node ``id`` (unchanged; the adapter never rewrites ids)
    - object ``type`` -> exactly one node kind of ``Lattice_<Type>``
    - optional object ``name`` -> node property ``name`` (verbatim)
    - relationship ``member_of`` -> edge ``kind`` ``Lattice_MemberOf`` with
      ``start``/``end`` resolved by ``match_by: "id"`` in the recorded direction
    - relationship ``id`` -> edge property ``lattice_relationship_id``
    - relationship ``provenance`` -> edge property ``lattice_provenance_json``
      holding deterministic canonical JSON text; absent provenance is omitted,
      never invented

    Dataset-level metadata has no OpenGraph node/edge representation and is not
    exported; this boundary is documented rather than silently rewritten.
    """
    if not isinstance(dataset, DirectoryDataset):
        raise ExportError("expected a validated DirectoryDataset instance")
    if dataset.schema_version != "1.0":
        raise ExportError(
            f"unsupported dataset schema version {dataset.schema_version!r}; "
            "the OpenGraph export adapter targets schema 1.0 only"
        )
    checked = validate_value(dataset.model_dump(mode="json", exclude_none=True))
    if not checked.valid or checked.data is None:
        codes = sorted({item.code for item in checked.errors})
        raise ExportError(f"cannot export an invalid dataset to OpenGraph ({', '.join(codes)})")

    _reject_unsupported_identifiers(checked.data)
    nodes = [_node_export(item.id, item.type.value, item.name) for item in checked.data.objects]
    edges = [_edge_export(item) for item in checked.data.relationships]
    nodes.sort(key=lambda node: node["id"])
    edges.sort(
        key=lambda edge: (
            edge["start"]["value"],
            edge["end"]["value"],
            edge["kind"],
            edge["properties"].get(RELATIONSHIP_ID_PROPERTY, ""),
        )
    )
    payload: dict[str, Any] = {"graph": {"nodes": nodes, "edges": edges}}
    _validate_payload(payload)
    return payload


def _reject_unsupported_identifiers(dataset: DirectoryDataset) -> None:
    offending = [item.id for item in dataset.objects if ":" in item.id]
    if not offending:
        return
    offending.sort()
    listed = ", ".join(repr(item) for item in offending[:MAX_ERROR_IDS_LISTED])
    if len(offending) > MAX_ERROR_IDS_LISTED:
        listed += f" (+{len(offending) - MAX_ERROR_IDS_LISTED} more)"
    raise ExportError(
        "object ID(s) contain ':' which the target documentation marks as not "
        f"fully supported on ingest: {listed}; export refused rather than "
        "rewriting identifiers"
    )


def _node_export(object_id: str, object_type: str, name: str | None) -> dict[str, Any]:
    kind = NODE_KIND_BY_OBJECT_TYPE.get(object_type)
    if kind is None:
        raise ExportError(f"object type {object_type!r} has no OpenGraph kind mapping")
    node: dict[str, Any] = {"id": object_id, "kinds": [kind]}
    if name is not None:
        node["properties"] = {"name": name}
    return node


def _edge_export(item: Any) -> dict[str, Any]:
    if item.type.value != "member_of":
        raise ExportError(f"relationship type {item.type.value!r} has no OpenGraph kind mapping")
    properties: dict[str, Any] = {RELATIONSHIP_ID_PROPERTY: item.id}
    if item.provenance is not None:
        properties[PROVENANCE_PROPERTY] = json.dumps(
            item.provenance.model_dump(mode="json", exclude_none=True, exclude_unset=True),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    return {
        "start": {"match_by": "id", "value": item.source_id},
        "end": {"match_by": "id", "value": item.target_id},
        "kind": MEMBER_OF_EDGE_KIND,
        "properties": properties,
    }


def _validate_payload(payload: dict[str, Any]) -> None:
    """Check the payload against the version-pinned OpenGraph contract.

    Validation mirrors the reviewed CE v9.8.0 node/edge JSON requirements:
    nodes require a non-empty string ``id`` and 1-3 ``kinds``; edges require
    ``start``/``end`` endpoint objects with a non-empty ``value``, optional
    ``kind`` matching ``^[A-Za-z0-9_]+$``, and ``match_by: "id"``; property
    values must be finite primitive scalars; the reserved ``objectid`` property
    and ``tag_`` kind prefix are never emitted. Container shapes are checked so
    malformed input raises ``ExportError`` rather than a Python type error.
    """
    if not isinstance(payload, dict):
        raise ExportError("export payload must be an object")
    graph = payload.get("graph")
    if not isinstance(graph, dict) or set(graph) != {"nodes", "edges"}:
        raise ExportError("export payload is missing the required graph/nodes/edges envelope")
    nodes = graph["nodes"]
    edges = graph["edges"]
    if not isinstance(nodes, list) or not isinstance(edges, list):
        raise ExportError("export payload nodes and edges must be arrays")
    node_ids: set[str] = set()
    for node in nodes:
        if not isinstance(node, dict):
            raise ExportError("node payload entries must be objects")
        if set(node) - {"id", "kinds", "properties"}:
            raise ExportError(f"node payload has unsupported fields: {sorted(node)}")
        node_id = node.get("id")
        if not isinstance(node_id, str) or not node_id:
            raise ExportError("node payload is missing a non-empty identifier")
        if node_id in node_ids:
            raise ExportError(f"node identifier {node_id!r} is not unique in the export")
        node_ids.add(node_id)
        kinds = node.get("kinds")
        if not isinstance(kinds, list) or not kinds or len(kinds) > 3:
            raise ExportError(f"node {node_id!r} must declare one to three kinds")
        _validate_properties(node_id, node.get("properties"))
        for kind in kinds:
            _validate_kind(kind, node_id)
    for edge in edges:
        if not isinstance(edge, dict):
            raise ExportError("edge payload entries must be objects")
        if set(edge) - {"start", "end", "kind", "properties"}:
            raise ExportError("edge payload has unsupported fields")
        for endpoint_name in ("start", "end"):
            endpoint = edge.get(endpoint_name)
            if not isinstance(endpoint, dict):
                raise ExportError(f"edge payload is missing its {endpoint_name} endpoint")
            if set(endpoint) - {"value", "match_by", "kind"}:
                raise ExportError(f"edge {endpoint_name} endpoint has unsupported fields")
            value = endpoint.get("value")
            if not isinstance(value, str) or not value:
                raise ExportError("edge endpoint must match by a non-empty identifier value")
            if value not in node_ids:
                raise ExportError(f"edge endpoint {value!r} does not reference an exported node")
            if endpoint.get("match_by") != "id":
                raise ExportError("edge endpoints must resolve by unique identifier")
            endpoint_kind = endpoint.get("kind")
            if endpoint_kind is not None:
                _validate_kind(endpoint_kind, f"{endpoint_name} endpoint")
        kind = edge.get("kind")
        if not isinstance(kind, str) or not kind:
            raise ExportError("edge payload is missing its kind")
        _validate_kind(kind, kind)
        _validate_properties(kind, edge.get("properties"))


def _validate_properties(owner: str, properties: Any) -> None:
    if properties is None:
        return
    if not isinstance(properties, dict):
        raise ExportError(f"properties of {owner!r} must be an object of primitive values or null")
    for key, value in properties.items():
        if not isinstance(key, str) or not key:
            raise ExportError(f"properties of {owner!r} contain an empty or non-string key")
        if key == "objectid":
            raise ExportError(f"property {owner!r} '{key}' uses the reserved 'objectid' key")
        if not isinstance(value, (str, bool, int, float)):
            raise ExportError(f"property {owner!r} '{key}': value is not a primitive")
        if isinstance(value, float) and not math.isfinite(value):
            raise ExportError(f"property {owner!r} '{key}': value must be a finite number")


_KIND_PATTERN = re.compile(r"^[A-Za-z0-9_]+$")


def _validate_kind(kind: Any, owner: str) -> None:
    if not isinstance(kind, str) or not kind:
        raise ExportError(f"kind of {owner!r} is not a non-empty string")
    if not _KIND_PATTERN.fullmatch(kind):
        raise ExportError(
            f"kind {kind!r} of {owner!r} must use only ASCII letters, digits, and underscores"
        )
    if kind.lower().startswith("tag_"):
        raise ExportError(f"kind {kind!r} of {owner!r} uses the reserved 'tag_' prefix")
