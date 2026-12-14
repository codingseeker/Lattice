"""Compare analyzer results with the hand-authored synthetic scenario catalog."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import networkx as nx
import pytest

from lattice.analysis import (
    AnalysisMode,
    EnvironmentStatus,
    MembershipContextStatus,
    SecurityTransitionStatus,
    analyze_paths,
)
from lattice.findings import (
    FindingCategory,
    build_report,
    generate_domain_trust_findings,
    generate_gpo_link_findings,
    generate_primary_group_findings,
    generate_privileged_findings,
)
from lattice.graph import build_graph
from lattice.input import parse_text, validate_value
from lattice.reporting import serialize_json_report
from lattice.rules import evaluate_unmodeled_observations

CATALOG = Path(__file__).parents[1] / "fixtures" / "scenarios" / "catalog.json"


def _path_labels(result: Any) -> list[dict[str, Any]]:
    paths = result.paths if hasattr(result, "paths") else result
    return [
        {
            "objects": list(path.object_ids),
            "relationships": [edge.relationship_id for edge in path.relationships],
            "provenance_sources": [
                edge.provenance.get("source_record_id") if edge.provenance else None
                for edge in path.relationships
            ],
        }
        for path in paths
    ]


def _scenario_graph(
    case: dict[str, Any],
) -> nx.MultiDiGraph[str, dict[str, object], dict[str, object]]:
    if "graph" in case:
        specification = case["graph"]
        graph: nx.MultiDiGraph[str, dict[str, object], dict[str, object]] = nx.MultiDiGraph()
        for item in specification["objects"]:
            graph.add_node(item["id"], **item)
        for relationship in specification["relationships"]:
            graph.add_edge(
                relationship["source_id"],
                relationship["target_id"],
                key=relationship["id"],
                relationship_id=relationship["id"],
                source_id=relationship["source_id"],
                target_id=relationship["target_id"],
                type=relationship["type"],
            )
        return graph

    validation = validate_value(case["input"])
    assert validation.valid and validation.data is not None
    return build_graph(validation.data)


@pytest.mark.parametrize(
    "case",
    json.loads(CATALOG.read_text(encoding="utf-8"))["cases"],
    ids=lambda case: case["id"],
)
def test_scenario_catalog_matches_validation_paths_and_evidence(case: dict[str, Any]) -> None:
    expected = case["expected"]
    if "input" in case:
        validation = validate_value(case["input"])
        if expected["validation"] == "valid":
            assert validation.valid and validation.data is not None
            assert [item.code for item in validation.warnings] == expected["warning_codes"]
            if (
                expected["structural_paths"] is None
                and expected["membership_context_paths"] is None
            ):
                return
        else:
            assert not validation.valid
            assert sorted({item.code for item in validation.errors}) == expected["error_codes"]
            assert expected["structural_paths"] is None
            assert expected["membership_context_paths"] is None
            return
    elif "text" in case:
        validation = parse_text(case["text"])
        assert not validation.valid
        assert sorted({item.code for item in validation.errors}) == expected["error_codes"]
        return
    elif "generated_text" in case:
        spec = case["generated_text"]
        if "bytes" in spec:
            text = spec["character"] * spec["bytes"]
        else:
            text = spec["opening"] * spec["levels"] + spec["closing"] * spec["levels"]
        validation = parse_text(text)
        assert not validation.valid
        assert sorted({item.code for item in validation.errors}) == expected["error_codes"]
        return
    else:
        assert expected["validation"] == "policy_fixture"

    graph = _scenario_graph(case)
    specification: dict[str, Any] = case["graph"] if "graph" in case else case["input"]
    objects = specification["objects"]
    source = next(item["id"] for item in objects if item["type"] == "user")
    target = next(item["id"] for item in reversed(objects) if item["type"] == "group")
    limits = case.get("analysis_limits", {})

    structural = analyze_paths(graph, source, [target], **limits)
    membership = analyze_paths(graph, source, [target], mode=AnalysisMode.SEMANTICS_AWARE, **limits)
    assert _path_labels(structural) == expected["structural_paths"]
    assert _path_labels(membership) == expected["membership_context_paths"]
    assert _path_labels(structural.known_omitted_candidates) == expected.get(
        "structural_known_omitted_candidates", []
    )
    assert _path_labels(membership.known_omitted_candidates) == expected.get(
        "membership_context_known_omitted_candidates", []
    )
    assert structural.complete is expected.get("complete", True)
    assert structural.stop_reason == expected.get("stop_reason")
    assert membership.complete is structural.complete
    assert expected["security_transition_status"] == "not_modeled"


def test_path_limit_scenario_separates_returned_and_known_omitted_evidence() -> None:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    case = next(case for case in catalog["cases"] if case["id"] == "path_result_limit")
    graph = _scenario_graph(case)

    first = analyze_paths(graph, "SYN-U", ["SYN-G"], max_paths=1)
    second = analyze_paths(graph, "SYN-U", ["SYN-G"], max_paths=1)

    assert first == second
    assert [edge.relationship_id for edge in first.paths[0].relationships] == ["SYN-R1"]
    assert [edge.relationship_id for edge in first.known_omitted_candidates[0].relationships] == [
        "SYN-R2"
    ]
    assert first.truncated and not first.complete and first.stop_reason == "max_paths"
    assert case["expected"]["returned_path_evidence"] == ["SYN-R1"]
    assert case["expected"]["known_omitted_candidate_evidence"] == ["SYN-R2"]
    assert "known additional candidate" in case["expected"]["unknowns"][0]

    validation = validate_value(case["input"])
    assert validation.valid and validation.data is not None
    report = build_report(validation.data, first)
    payload = json.loads(serialize_json_report(report))
    assert payload["report_schema_version"] == "1.4"
    assert [
        edge["relationship_id"]
        for edge in payload["analysis"]["returned_paths"][0]["relationships"]
    ] == ["SYN-R1"]
    assert [
        edge["relationship_id"]
        for edge in payload["analysis"]["known_omitted_candidates"][0]["relationships"]
    ] == ["SYN-R2"]
    assert [
        edge["relationship_id"]
        for edge in payload["findings"][0]["supporting_paths"][0]["relationships"]
    ] == ["SYN-R1"]


def test_expansion_truncation_without_identified_candidate_has_no_omitted_evidence() -> None:
    graph = _scenario_graph(
        {
            "input": {
                "schema_version": "1.0",
                "objects": [
                    {"id": "SYN-U", "type": "user"},
                    {"id": "SYN-A", "type": "group"},
                    {"id": "SYN-G", "type": "group"},
                ],
                "relationships": [
                    {
                        "id": "SYN-R1",
                        "source_id": "SYN-U",
                        "target_id": "SYN-A",
                        "type": "member_of",
                    },
                    {
                        "id": "SYN-R2",
                        "source_id": "SYN-A",
                        "target_id": "SYN-G",
                        "type": "member_of",
                    },
                ],
            }
        }
    )
    result = analyze_paths(graph, "SYN-U", ["SYN-G"], max_expansions=1)

    assert result.truncated and result.stop_reason == "max_expansions"
    assert result.paths == ()
    assert result.known_omitted_candidates == ()


def test_malformed_and_resource_boundary_scenarios_have_expected_diagnostics() -> None:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    cases = {case["id"]: case for case in catalog["cases"]}

    malformed = cases["malformed_json"]
    malformed_result = parse_text(malformed["text"])
    assert [item.code for item in malformed_result.errors] == malformed["expected"]["error_codes"]

    size_case = cases["input_size_limit"]
    generated = size_case["generated_text"]
    oversized = generated["character"] * generated["bytes"]
    oversized_result = parse_text(oversized)
    assert [item.code for item in oversized_result.errors] == size_case["expected"]["error_codes"]

    depth_case = cases["json_nesting_limit"]
    depth = depth_case["generated_text"]
    nested = depth["opening"] * depth["levels"] + depth["closing"] * depth["levels"]
    nested_result = parse_text(nested)
    assert [item.code for item in nested_result.errors] == depth_case["expected"]["error_codes"]


def test_scenario_results_are_deterministic_under_input_order_changes() -> None:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    case = next(case for case in catalog["cases"] if case["id"] == "alternative_paths_and_cycle")
    data = case["input"]
    original = _scenario_graph(case)
    reordered_case = {
        **case,
        "input": {
            **data,
            "objects": list(reversed(data["objects"])),
            "relationships": list(reversed(data["relationships"])),
        },
    }
    reordered = _scenario_graph(reordered_case)

    for mode, expected_key in (
        (AnalysisMode.STRUCTURAL, "structural_paths"),
        (AnalysisMode.SEMANTICS_AWARE, "membership_context_paths"),
    ):
        first_result = analyze_paths(original, "SYN-S", ["SYN-T"], mode=mode)
        repeated_result = analyze_paths(original, "SYN-S", ["SYN-T"], mode=mode)
        reordered_result = analyze_paths(reordered, "SYN-S", ["SYN-T"], mode=mode)
        first = _path_labels(first_result)
        second = _path_labels(reordered_result)
        assert first_result == repeated_result
        assert first == second == case["expected"][expected_key]
    assert len(case["expected"]["structural_paths"]) == 4
    assert case["expected"]["unknowns"] == [
        "None of the four membership-context paths establishes transitive membership, "
        "control, effective rights, or current state."
    ]


def test_repeated_records_produce_one_finding_with_both_evidence_paths() -> None:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    case = next(case for case in catalog["cases"] if case["id"] == "repeated_relationship_records")
    validation = validate_value(case["input"])
    assert validation.valid and validation.data is not None
    result = analyze_paths(build_graph(validation.data), "SYN-U", ["SYN-G"])

    report = build_report(validation.data, result)
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert [
        [edge.relationship_id for edge in path.relationships] for path in finding.supporting_paths
    ] == [["SYN-R1"], ["SYN-R2"]]
    assert [
        path.relationships[0].provenance["source_record_id"]
        for path in finding.supporting_paths
        if path.relationships[0].provenance is not None
    ] == ["SYN-ROW1", "SYN-ROW2"]
    encoded = json.loads(serialize_json_report(report))
    assert (
        encoded["findings"][0]["supporting_paths"][1]["relationships"][0]["relationship_id"]
        == "SYN-R2"
    )


def test_path_interpretation_separates_membership_from_security_and_environment() -> None:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    direct = next(case for case in catalog["cases"] if case["id"] == "valid_structural_membership")
    direct_path = analyze_paths(_scenario_graph(direct), "SYN-U", ["SYN-G"]).paths[0]
    assert direct_path.interpretation.structurally_connected
    assert direct_path.interpretation.membership_context is MembershipContextStatus.SUPPORTED
    assert direct_path.interpretation.security_transition is SecurityTransitionStatus.NOT_MODELED
    assert direct_path.interpretation.environment is EnvironmentStatus.UNVERIFIED

    incomplete = next(
        case for case in catalog["cases"] if case["id"] == "membership_without_provenance"
    )
    incomplete_path = analyze_paths(_scenario_graph(incomplete), "SYN-U", ["SYN-G"]).paths[0]
    assert incomplete_path.interpretation.membership_context is MembershipContextStatus.SUPPORTED
    assert any(
        "no provenance" in item for item in incomplete_path.interpretation.unknown_conditions
    )

    unsupported = next(
        case
        for case in catalog["cases"]
        if case["id"] == "unsupported_normalized_edge_policy_filter"
    )
    unsupported_path = analyze_paths(_scenario_graph(unsupported), "SYN-U", ["SYN-G"]).paths[0]
    assert unsupported_path.interpretation.membership_context is MembershipContextStatus.UNKNOWN
    assert (
        unsupported_path.interpretation.security_transition is SecurityTransitionStatus.NOT_MODELED
    )


def test_primary_group_scenarios_separate_member_of_and_token_verification() -> None:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    cases = {case["id"]: case for case in catalog["cases"]}

    positive = cases["primary_group_privileged_membership"]
    pos_validation = validate_value(positive["input"])
    assert pos_validation.valid and pos_validation.data is not None
    assert generate_privileged_findings(pos_validation.data) == []
    pg_findings = generate_primary_group_findings(pos_validation.data)
    assert len(pg_findings) == 1
    assert pg_findings[0].category is FindingCategory.PRIVILEGED_GROUP_MEMBERSHIP
    assert pg_findings[0].rule_id == "LATTICE-AD-PRIMARY-GROUP-PRIV-001"
    assert pg_findings[0].relationship_type_signature == ["primary_group"]
    assert "effective token construction" in pg_findings[0].explanation

    negative = cases["primary_group_non_privileged_no_finding"]
    neg_validation = validate_value(negative["input"])
    assert neg_validation.valid and neg_validation.data is not None
    assert generate_primary_group_findings(neg_validation.data) == []

    incomplete = cases["primary_group_without_provenance"]
    incomplete_path = analyze_paths(_scenario_graph(incomplete), "SYN-U", ["SYN-G"]).paths[0]
    assert incomplete_path.interpretation.membership_context is MembershipContextStatus.UNKNOWN
    assert any(
        "no provenance" in item for item in incomplete_path.interpretation.unknown_conditions
    )

    malformed = cases["primary_group_invalid_source_rejected"]
    mal_validation = validate_value(malformed["input"])
    assert not mal_validation.valid
    assert [item.code for item in mal_validation.errors] == ["invalid_relationship_endpoint_type"]


def test_ou_gpo_and_trust_scenarios_keep_limitations_and_uncertainty_explicit() -> None:
    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    cases = {case["id"]: case for case in catalog["cases"]}

    gpo_pos = cases["gpo_link_privileged_ou"]
    gpo_pos_val = validate_value(gpo_pos["input"])
    assert gpo_pos_val.valid and gpo_pos_val.data is not None
    gpo_findings = generate_gpo_link_findings(gpo_pos_val.data)
    assert len(gpo_findings) == 1
    assert gpo_findings[0].category is FindingCategory.GPO_SCOPE_REVIEW
    assert gpo_findings[0].rule_id == "LATTICE-AD-GPO-LINK-SCOPE-001"
    assert "does not prove effective GPO application" in gpo_findings[0].explanation
    assert "WMI filter" in gpo_findings[0].explanation
    assert any("SYN-CON-1" in item and "SYN-CON-2" in item for item in gpo_findings[0].assumptions)

    gpo_graph = _scenario_graph(gpo_pos)
    struct = analyze_paths(gpo_graph, "SYN-GPO-1", ["S-1-5-21-100-200-300-512"])
    assert [edge.relationship_id for edge in struct.paths[0].relationships] == [
        "SYN-GPL-1",
        "SYN-CON-1",
        "SYN-CON-2",
    ]
    sem = analyze_paths(
        gpo_graph, "SYN-GPO-1", ["S-1-5-21-100-200-300-512"], mode=AnalysisMode.SEMANTICS_AWARE
    )
    assert sem.paths == ()

    gpo_neg = validate_value(cases["gpo_link_unprivileged_ou_no_finding"]["input"])
    assert gpo_neg.valid and gpo_neg.data is not None
    assert generate_gpo_link_findings(gpo_neg.data) == []

    trust_pos = validate_value(cases["domain_trust_cross_domain_with_metadata"]["input"])
    assert trust_pos.valid and trust_pos.data is not None
    trust_findings = generate_domain_trust_findings(trust_pos.data)
    assert len(trust_findings) == 1
    assert trust_findings[0].category is FindingCategory.DOMAIN_TRUST_REVIEW
    assert trust_findings[0].rule_id == "LATTICE-AD-DOMAIN-TRUST-001"
    assert "direction=outbound" in trust_findings[0].explanation
    assert "trust_type=external" in trust_findings[0].explanation
    assert "sid_filtering=enabled" in trust_findings[0].explanation

    trust_inc = validate_value(cases["domain_trust_incomplete_metadata_uncertain"]["input"])
    assert trust_inc.valid and trust_inc.data is not None
    inc_findings = generate_domain_trust_findings(trust_inc.data)
    assert len(inc_findings) == 1
    assert "sid_filtering=unknown (absent in export)" in inc_findings[0].explanation
    assert any(
        "Trust direction is absent" in item for item in inc_findings[0].unverified_conditions
    )
    assert any("SID filtering status" in item for item in inc_findings[0].unverified_conditions)

    trust_dis = validate_value(cases["domain_trust_disabled_no_finding"]["input"])
    assert trust_dis.valid and trust_dis.data is not None
    assert generate_domain_trust_findings(trust_dis.data) == []
    unmodeled = evaluate_unmodeled_observations(trust_dis.data)
    assert len(unmodeled) == 1
    assert unmodeled[0].relationship_id == "SYN-TRUST-DISABLED"
