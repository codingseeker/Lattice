"""Bounded and explainable path discovery over normalized Lattice graphs."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

import networkx as nx

DEFAULT_MAX_PATH_LENGTH = 8
DEFAULT_MAX_PATHS = 100
DEFAULT_MAX_EXPANSIONS = 100_000
MAX_PATH_LENGTH = 32
MAX_PATHS = 10_000
MAX_EXPANSIONS = 1_000_000
MAX_ANALYSIS_NODES = 100_000
MAX_ANALYSIS_EDGES = 100_000
SEMANTICS_AWARE_RELATIONSHIP_TYPES = frozenset({"member_of"})


class AnalysisMode(StrEnum):
    """Path traversal policy."""

    STRUCTURAL = "structural"
    SEMANTICS_AWARE = "semantics-aware"


class MembershipContextStatus(StrEnum):
    """Whether a path is supported as structural membership context only."""

    SUPPORTED = "supported"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class SecurityTransitionStatus(StrEnum):
    """Security-transition support exposed by the current schema and rules."""

    NOT_MODELED = "not_modeled"


class EnvironmentStatus(StrEnum):
    """Whether an analytical path has been confirmed in a live environment."""

    UNVERIFIED = "unverified"


@dataclass(frozen=True, slots=True)
class PathInterpretation:
    """Separate graph connectivity, membership context, and security conclusions.

    ``SUPPORTED`` means only that every observed edge is an allowlisted
    ``member_of`` relationship. No security-relevant transition is modeled,
    and no result verifies current state or exploitability.
    """

    structurally_connected: bool
    membership_context: MembershipContextStatus
    security_transition: SecurityTransitionStatus
    environment: EnvironmentStatus
    unknown_conditions: tuple[str, ...]


class AnalysisError(ValueError):
    """Raised for invalid graph inputs, selections, or analysis limits."""


@dataclass(frozen=True, slots=True)
class RelationshipEvidence:
    """One exact graph edge used in a path."""

    relationship_id: str
    source_id: str
    target_id: str
    relationship_type: str
    provenance: dict[str, str] | None


@dataclass(frozen=True, slots=True)
class ExcludedRelationship:
    """An edge excluded by the semantics-aware traversal policy."""

    relationship_id: str
    source_id: str
    target_id: str
    relationship_type: str
    reason: str


@dataclass(frozen=True, slots=True)
class AnalysisPath:
    """An ordered, evidence-preserving path between selected objects."""

    source_id: str
    target_id: str
    object_ids: tuple[str, ...]
    relationships: tuple[RelationshipEvidence, ...]
    mode: AnalysisMode
    assumptions: tuple[str, ...]

    @property
    def length(self) -> int:
        """Number of relationship records (edges) in this path."""
        return len(self.relationships)

    @property
    def interpretation(self) -> PathInterpretation:
        """Classify what the evidence supports without claiming privilege or exploitability."""
        if not self.relationships:
            membership_context = MembershipContextStatus.NOT_APPLICABLE
            unknown_conditions = [
                "The zero-length result contains no relationship evidence.",
            ]
        elif all(
            item.relationship_type in SEMANTICS_AWARE_RELATIONSHIP_TYPES
            for item in self.relationships
        ):
            membership_context = MembershipContextStatus.SUPPORTED
            unknown_conditions = []
        else:
            membership_context = MembershipContextStatus.UNKNOWN
            unknown_conditions = [
                "One or more relationship types have no reviewed membership-context semantics."
            ]

        if any(item.provenance is None for item in self.relationships):
            unknown_conditions.append("One or more relationship records have no provenance.")
        unknown_conditions.extend(
            (
                "Schema 1.0 does not model effective permissions or security-transition "
                "prerequisites.",
                "Current directory state and real-environment exploitability are unverified.",
            )
        )
        return PathInterpretation(
            structurally_connected=True,
            membership_context=membership_context,
            security_transition=SecurityTransitionStatus.NOT_MODELED,
            environment=EnvironmentStatus.UNVERIFIED,
            unknown_conditions=tuple(unknown_conditions),
        )


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """Paths and completeness information for one source/target request."""

    source_id: str
    requested_targets: tuple[str, ...]
    mode: AnalysisMode
    paths: tuple[AnalysisPath, ...]
    unreachable_targets: tuple[str, ...]
    unresolved_targets: tuple[str, ...]
    excluded_relationships: tuple[ExcludedRelationship, ...]
    complete: bool
    truncated: bool
    stop_reason: Literal["max_paths", "max_expansions"] | None
    expanded_relationships: int
    max_path_length: int
    max_paths: int
    max_expansions: int
    known_omitted_candidates: tuple[AnalysisPath, ...] = ()


def _option_integer(name: str, value: int, minimum: int, maximum: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise AnalysisError(f"{name} must be an integer from {minimum} through {maximum}")


def _parse_mode(mode: AnalysisMode | str) -> AnalysisMode:
    try:
        return AnalysisMode(mode)
    except (ValueError, TypeError) as exc:
        allowed = ", ".join(item.value for item in AnalysisMode)
        raise AnalysisError(f"mode must be one of: {allowed}") from exc


def _validate_graph(
    graph: nx.MultiDiGraph[str, dict[str, object], dict[str, object]],
) -> None:
    if not isinstance(graph, nx.MultiDiGraph):
        raise AnalysisError("expected a NetworkX MultiDiGraph from lattice.graph.build_graph")
    if graph.number_of_nodes() > MAX_ANALYSIS_NODES:
        raise AnalysisError(f"graph exceeds the {MAX_ANALYSIS_NODES}-node analysis limit")
    if graph.number_of_edges() > MAX_ANALYSIS_EDGES:
        raise AnalysisError(f"graph exceeds the {MAX_ANALYSIS_EDGES}-edge analysis limit")
    for node_id, attributes in graph.nodes(data=True):
        if not isinstance(node_id, str) or not node_id:
            raise AnalysisError(f"graph contains invalid node ID {node_id!r}")
        if attributes.get("id") != node_id or not isinstance(attributes.get("type"), str):
            raise AnalysisError(f"node {node_id!r} is missing normalized id/type attributes")
    relationship_ids: set[str] = set()
    for source_id, target_id, key, attributes in graph.edges(keys=True, data=True):
        if not isinstance(key, str) or not key:
            raise AnalysisError(
                f"edge {source_id!r}->{target_id!r} has an invalid relationship key"
            )
        if (
            attributes.get("relationship_id") != key
            or attributes.get("source_id") != source_id
            or attributes.get("target_id") != target_id
            or not isinstance(attributes.get("type"), str)
        ):
            raise AnalysisError(
                f"edge {key!r} is missing consistent normalized relationship attributes"
            )
        if key in relationship_ids:
            raise AnalysisError(f"relationship ID {key!r} is not globally unique in graph")
        relationship_ids.add(key)
        if not graph.has_node(source_id) or not graph.has_node(target_id):
            raise AnalysisError(f"edge {key!r} references a missing node")
        provenance = attributes.get("provenance")
        if provenance is not None and (
            not isinstance(provenance, dict)
            or any(not isinstance(k, str) or not isinstance(v, str) for k, v in provenance.items())
        ):
            raise AnalysisError(f"edge {key!r} has malformed provenance")


def _relationship_evidence(
    source_id: str, target_id: str, key: str, attributes: dict[str, object]
) -> RelationshipEvidence:
    provenance_value = attributes.get("provenance")
    provenance = dict(provenance_value) if isinstance(provenance_value, dict) else None
    return RelationshipEvidence(
        relationship_id=key,
        source_id=source_id,
        target_id=target_id,
        relationship_type=str(attributes["type"]),
        provenance=provenance,
    )


def analyze_paths(
    graph: nx.MultiDiGraph[str, dict[str, object], dict[str, object]],
    source_id: str,
    target_ids: list[str] | tuple[str, ...],
    *,
    mode: AnalysisMode | str = AnalysisMode.STRUCTURAL,
    max_path_length: int = DEFAULT_MAX_PATH_LENGTH,
    max_paths: int = DEFAULT_MAX_PATHS,
    max_expansions: int = DEFAULT_MAX_EXPANSIONS,
) -> AnalysisResult:
    """Enumerate deterministic simple paths under explicit work and result bounds.

    Path length counts relationship records (edges). A returned path never
    repeats a node, though the input graph may contain cycles. Enumeration is
    depth-first in lexicographic ``(next node ID, relationship ID)`` order.
    """
    _validate_graph(graph)
    selected_mode = _parse_mode(mode)
    _option_integer("max_path_length", max_path_length, 0, MAX_PATH_LENGTH)
    _option_integer("max_paths", max_paths, 1, MAX_PATHS)
    _option_integer("max_expansions", max_expansions, 1, MAX_EXPANSIONS)
    if not isinstance(source_id, str) or not source_id or source_id != source_id.strip():
        raise AnalysisError("source_id must be a non-empty ID without surrounding whitespace")
    if not isinstance(target_ids, (list, tuple)) or not target_ids:
        raise AnalysisError("target_ids must contain at least one target ID")
    if any(
        not isinstance(target, str) or not target or target != target.strip()
        for target in target_ids
    ):
        raise AnalysisError("every target ID must be a non-empty ID without surrounding whitespace")
    if len(set(target_ids)) != len(target_ids):
        raise AnalysisError("target_ids must not contain duplicates")
    if source_id not in graph:
        raise AnalysisError(f"unknown source ID {source_id!r}")
    missing_targets = sorted(set(target_ids) - set(graph.nodes))
    if missing_targets:
        raise AnalysisError(
            f"unknown target ID(s): {', '.join(repr(item) for item in missing_targets)}"
        )

    ordered_targets = tuple(sorted(target_ids))
    target_set = set(ordered_targets)
    adjacency: dict[str, list[tuple[str, str, dict[str, object]]]] = {}
    for node_id in graph.nodes:
        outgoing = [
            (target, key, attributes)
            for _, target, key, attributes in graph.out_edges(node_id, keys=True, data=True)
        ]
        outgoing.sort(key=lambda edge: (edge[0], edge[1]))
        adjacency[node_id] = outgoing

    excluded: list[ExcludedRelationship] = []
    for start, end, key, attributes in graph.edges(keys=True, data=True):
        relationship_type = str(attributes["type"])
        if (
            selected_mode is AnalysisMode.SEMANTICS_AWARE
            and relationship_type not in SEMANTICS_AWARE_RELATIONSHIP_TYPES
        ):
            excluded.append(
                ExcludedRelationship(
                    relationship_id=key,
                    source_id=start,
                    target_id=end,
                    relationship_type=relationship_type,
                    reason=(
                        "relationship type is not approved by the semantics-aware traversal policy"
                    ),
                )
            )
    excluded.sort(key=lambda item: (item.source_id, item.target_id, item.relationship_id))
    excluded_ids = {item.relationship_id for item in excluded}

    assumptions: tuple[str, ...] = (
        "Paths describe graph connectivity only; relationship presence and direction "
        "come from input records.",
        "Lattice does not verify current directory state, permissions, environmental "
        "conditions, or exploitability.",
    )
    if selected_mode is AnalysisMode.SEMANTICS_AWARE:
        assumptions += (
            "The traversal policy permits member_of as structural membership context "
            "only; it does not imply privilege.",
        )

    paths: list[AnalysisPath] = []
    known_omitted_candidates: list[AnalysisPath] = []
    found_targets: set[str] = set()
    if source_id in target_set:
        paths.append(
            AnalysisPath(
                source_id=source_id,
                target_id=source_id,
                object_ids=(source_id,),
                relationships=(),
                mode=selected_mode,
                assumptions=assumptions,
            )
        )
        found_targets.add(source_id)

    expansions = 0
    stop_reason: Literal["max_paths", "max_expansions"] | None = None
    object_path = [source_id]
    relationship_path: list[RelationshipEvidence] = []

    def visit(current_id: str, visited: set[str]) -> bool:
        nonlocal expansions, stop_reason
        if len(relationship_path) >= max_path_length:
            return False
        for next_id, key, attributes in adjacency[current_id]:
            if stop_reason is not None:
                return True
            if expansions >= max_expansions:
                stop_reason = "max_expansions"
                return True
            expansions += 1
            if key in excluded_ids or next_id in visited:
                continue
            object_path.append(next_id)
            relationship_path.append(_relationship_evidence(current_id, next_id, key, attributes))
            if next_id in target_set:
                candidate = AnalysisPath(
                    source_id=source_id,
                    target_id=next_id,
                    object_ids=tuple(object_path),
                    relationships=tuple(relationship_path),
                    mode=selected_mode,
                    assumptions=assumptions,
                )
                if len(paths) >= max_paths:
                    known_omitted_candidates.append(candidate)
                    stop_reason = "max_paths"
                    relationship_path.pop()
                    object_path.pop()
                    return True
                paths.append(candidate)
                found_targets.add(next_id)
            if visit(next_id, visited | {next_id}):
                relationship_path.pop()
                object_path.pop()
                return True
            relationship_path.pop()
            object_path.pop()
        return False

    if max_path_length > 0:
        visit(source_id, {source_id})

    complete = stop_reason is None
    truncated = not complete
    remaining_targets = tuple(target for target in ordered_targets if target not in found_targets)
    unreachable = remaining_targets if complete else ()
    unresolved = remaining_targets if truncated else ()
    return AnalysisResult(
        source_id=source_id,
        requested_targets=ordered_targets,
        mode=selected_mode,
        paths=tuple(paths),
        unreachable_targets=unreachable,
        unresolved_targets=unresolved,
        excluded_relationships=tuple(excluded),
        complete=complete,
        truncated=truncated,
        stop_reason=stop_reason,
        expanded_relationships=expansions,
        max_path_length=max_path_length,
        max_paths=max_paths,
        max_expansions=max_expansions,
        known_omitted_candidates=tuple(known_omitted_candidates),
    )
