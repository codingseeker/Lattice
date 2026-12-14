"""Tests for bounded, evidence-preserving path analysis."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import networkx as nx
import pytest
from typer.testing import CliRunner

from lattice.analysis import (
    AnalysisError,
    AnalysisMode,
    EnvironmentStatus,
    MembershipContextStatus,
    SecurityTransitionStatus,
    analyze_paths,
)
from lattice.cli import app
from lattice.graph import build_graph
from lattice.input import validate_value


def _graph(
    edges: Sequence[tuple[str, str, str, dict[str, str] | None]],
    *,
    extra_nodes: tuple[str, ...] = (),
) -> nx.MultiDiGraph[str, dict[str, object], dict[str, object]]:
    node_ids = {item for edge in edges for item in edge[1:3]} | set(extra_nodes)
    group_ids = {edge[2] for edge in edges}
    objects = [
        {"id": node_id, "type": "group" if node_id in group_ids else "user"}
        for node_id in sorted(node_ids)
    ]
    relationships = []
    for relationship_id, source_id, target_id, provenance in edges:
        record: dict[str, object] = {
            "id": relationship_id,
            "source_id": source_id,
            "target_id": target_id,
            "type": "member_of",
        }
        if provenance is not None:
            record["provenance"] = provenance
        relationships.append(record)
    validated = validate_value(
        {"schema_version": "1.0", "objects": objects, "relationships": relationships}
    )
    assert validated.valid and validated.data is not None
    return build_graph(validated.data)


def test_direct_and_multiedge_paths_preserve_relationship_records() -> None:
    graph = _graph(
        [
            ("R1", "S", "T", {"source_record_id": "ROW-1"}),
            ("R2", "S", "A", None),
            ("R3", "A", "T", {"source": "synthetic"}),
        ]
    )
    result = analyze_paths(graph, "S", ["T"])
    assert result.complete and not result.truncated
    assert [path.object_ids for path in result.paths] == [("S", "A", "T"), ("S", "T")]
    assert [path.length for path in result.paths] == [2, 1]
    indirect, direct = result.paths
    assert [edge.relationship_id for edge in direct.relationships] == ["R1"]
    assert direct.relationships[0].provenance == {"source_record_id": "ROW-1"}
    assert [edge.relationship_id for edge in indirect.relationships] == ["R2", "R3"]
    assert indirect.relationships[1].provenance == {"source": "synthetic"}
    assert direct.mode is AnalysisMode.STRUCTURAL
    assert any("does not verify" in item for item in direct.assumptions)


def test_no_path_and_multiple_targets_are_reported_explicitly() -> None:
    graph = _graph([("R1", "S", "T1", None)], extra_nodes=("T2", "T3"))
    result = analyze_paths(graph, "S", ["T3", "T1", "T2"])
    assert [path.target_id for path in result.paths] == ["T1"]
    assert result.unreachable_targets == ("T2", "T3")
    assert result.unresolved_targets == ()
    disconnected = _graph([], extra_nodes=("S", "T"))
    no_path = analyze_paths(disconnected, "S", ["T"])
    assert no_path.paths == () and no_path.unreachable_targets == ("T",)


def test_source_equal_to_target_produces_zero_length_path() -> None:
    graph = _graph([], extra_nodes=("S", "T"))
    result = analyze_paths(graph, "S", ["S", "T"])
    assert len(result.paths) == 1
    assert result.paths[0].object_ids == ("S",)
    assert result.paths[0].length == 0
    assert result.unreachable_targets == ("T",)
    interpretation = result.paths[0].interpretation
    assert interpretation.membership_context is MembershipContextStatus.NOT_APPLICABLE
    assert interpretation.security_transition is SecurityTransitionStatus.NOT_MODELED
    assert interpretation.environment is EnvironmentStatus.UNVERIFIED


@pytest.mark.parametrize(
    ("source", "targets", "message"),
    [
        ("missing", ["T"], "unknown source"),
        ("S", ["missing"], "unknown target"),
        ("S", [], "at least one"),
        ("S", ["T", "T"], "duplicates"),
        (" ", ["T"], "source_id"),
        ("S", [" T "], "target ID"),
    ],
)
def test_invalid_source_or_target_selections_fail_actionably(
    source: str, targets: list[str], message: str
) -> None:
    graph = _graph([], extra_nodes=("S", "T"))
    with pytest.raises(AnalysisError, match=message):
        analyze_paths(graph, source, targets)


def test_direction_is_respected_and_cycles_do_not_repeat_nodes() -> None:
    graph = _graph(
        [
            ("R1", "S", "A", None),
            ("R2", "A", "S", None),
            ("R3", "A", "T", None),
        ]
    )
    result = analyze_paths(graph, "T", ["S"])
    assert result.unreachable_targets == ("S",)
    forward = analyze_paths(graph, "S", ["T"])
    assert [path.object_ids for path in forward.paths] == [("S", "A", "T")]
    assert all(len(path.object_ids) == len(set(path.object_ids)) for path in forward.paths)


def test_self_referential_relationship_is_finite_and_retained() -> None:
    graph = _graph([("R-SELF", "G1", "G1", None)])
    assert graph.has_edge("G1", "G1", key="R-SELF")
    result = analyze_paths(graph, "G1", ["G1"])
    assert result.paths[0].object_ids == ("G1",)
    assert result.expanded_relationships == 1
    assert result.complete


def test_analysis_rejects_wrong_graph_type_and_oversized_graph(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(AnalysisError, match="MultiDiGraph"):
        analyze_paths({}, "S", ["T"])  # type: ignore[arg-type]
    monkeypatch.setattr("lattice.analysis.MAX_ANALYSIS_NODES", 1)
    with pytest.raises(AnalysisError, match="node analysis limit"):
        analyze_paths(_graph([], extra_nodes=("S", "T")), "S", ["T"])


def test_parallel_relationship_records_remain_distinct_paths() -> None:
    graph = _graph([("R1", "S", "T", None), ("R2", "S", "T", None)])
    result = analyze_paths(graph, "S", ["T"])
    assert [path.relationships[0].relationship_id for path in result.paths] == ["R1", "R2"]


def test_maximum_path_length_limits_paths_and_reports_complete_scope() -> None:
    graph = _graph([("R1", "S", "A", None), ("R2", "A", "T", None)])
    result = analyze_paths(graph, "S", ["T"], max_path_length=1)
    assert result.paths == ()
    assert result.complete and not result.truncated
    assert result.unreachable_targets == ("T",)


def test_max_paths_limit_sets_truncation_and_unresolved_targets() -> None:
    graph = _graph([("R1", "S", "T", None), ("R2", "S", "T", None), ("R3", "S", "T", None)])
    result = analyze_paths(graph, "S", ["T"], max_paths=2)
    repeated = analyze_paths(graph, "S", ["T"], max_paths=2)
    assert len(result.paths) == 2
    assert result.truncated and not result.complete
    assert result.stop_reason == "max_paths"
    assert result.unresolved_targets == ()
    assert result.unreachable_targets == ()
    assert [edge.relationship_id for edge in result.known_omitted_candidates[0].relationships] == [
        "R3"
    ]
    assert result == repeated


def test_expansion_budget_reports_incomplete_search_without_false_unreachable() -> None:
    graph = _graph([("R1", "S", "A", None), ("R2", "A", "T", None)])
    result = analyze_paths(graph, "S", ["T"], max_expansions=1)
    assert result.truncated and result.stop_reason == "max_expansions"
    assert result.unresolved_targets == ("T",)
    assert result.unreachable_targets == ()
    assert result.known_omitted_candidates == ()


def test_paths_have_deterministic_lexicographic_order_independent_of_edge_input_order() -> None:
    edges = [
        ("R2", "S", "B", None),
        ("R4", "B", "T", None),
        ("R1", "S", "A", None),
        ("R3", "A", "T", None),
    ]
    forward = analyze_paths(_graph(edges), "S", ["T"])
    reverse = analyze_paths(_graph(list(reversed(edges))), "S", ["T"])
    assert forward == reverse
    assert [path.object_ids for path in forward.paths] == [("S", "A", "T"), ("S", "B", "T")]


def test_semantics_aware_mode_uses_documented_allowlist_and_reports_exclusions() -> None:
    graph = _graph([("R1", "S", "T", None)])
    graph.add_edge(
        "S",
        "T",
        key="R2",
        relationship_id="R2",
        source_id="S",
        target_id="T",
        type="unapproved_type",
    )
    structural = analyze_paths(graph, "S", ["T"], mode="structural")
    policy_filtered = analyze_paths(graph, "S", ["T"], mode="semantics-aware")
    assert len(structural.paths) == 2
    assert [path.relationships[0].relationship_id for path in policy_filtered.paths] == ["R1"]
    assert len(policy_filtered.excluded_relationships) == 1
    assert policy_filtered.excluded_relationships[0].relationship_id == "R2"
    assert "not approved" in policy_filtered.excluded_relationships[0].reason
    assert any("does not imply privilege" in item for item in policy_filtered.paths[0].assumptions)


@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("mode", "exploit"),
        ("max_path_length", -1),
        ("max_path_length", 33),
        ("max_paths", 0),
        ("max_paths", True),
        ("max_expansions", 1_000_001),
    ],
)
def test_invalid_analysis_options_fail(option: str, value: object) -> None:
    graph = _graph([], extra_nodes=("S", "T"))
    with pytest.raises(AnalysisError):
        analyze_paths(graph, "S", ["T"], **{option: value})  # type: ignore[arg-type]


def test_cli_analyze_reports_evidence_and_security_limitations() -> None:
    runner = CliRunner()
    fixture = "fixtures/synthetic/valid.json"
    result = runner.invoke(
        app,
        [
            "analyze",
            fixture,
            "--source",
            "SYN-USER-001",
            "--target",
            "SYN-GROUP-001",
        ],
    )
    assert result.exit_code == 0
    assert "Path 1 to SYN-GROUP-001" in result.stdout
    assert "SYN-REL-001" in result.stdout
    assert "SYN-ROW-17" in result.stdout
    assert "does not verify current directory state" in result.stdout
    assert "Search complete within configured bounds" in result.stdout


def test_cli_analyze_labels_known_omitted_candidate_separately(tmp_path: Path) -> None:
    input_path = tmp_path / "limited.json"
    input_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "objects": [
                    {"id": "SYN-S", "type": "user"},
                    {"id": "SYN-A", "type": "group"},
                    {"id": "SYN-Z", "type": "group"},
                ],
                "relationships": [
                    {
                        "id": "SYN-R1",
                        "source_id": "SYN-S",
                        "target_id": "SYN-A",
                        "type": "member_of",
                    },
                    {
                        "id": "SYN-R2",
                        "source_id": "SYN-S",
                        "target_id": "SYN-Z",
                        "type": "member_of",
                    },
                    {
                        "id": "SYN-R3",
                        "source_id": "SYN-Z",
                        "target_id": "SYN-A",
                        "type": "member_of",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    result = CliRunner().invoke(
        app,
        [
            "analyze",
            str(Path(input_path)),
            "--source",
            "SYN-S",
            "--target",
            "SYN-A",
            "--max-paths",
            "1",
        ],
    )

    assert result.exit_code == 0
    assert "Path 1 to SYN-A" in result.stdout
    assert "SYN-R1" in result.stdout
    assert "Known omitted candidate 1 (not returned): SYN-S -> SYN-Z -> SYN-A" in result.stdout
    assert "Candidate evidence SYN-R2" in result.stdout
    assert "Candidate evidence SYN-R3" in result.stdout
    assert "Search truncated at max_paths" in result.stdout


def test_cli_help_and_version_are_available() -> None:
    runner = CliRunner()
    help_result = runner.invoke(app, ["--help"])
    version_result = runner.invoke(app, ["--version"])
    assert help_result.exit_code == 0 and "report" in help_result.stdout
    assert version_result.exit_code == 0 and version_result.stdout.startswith("Lattice ")
