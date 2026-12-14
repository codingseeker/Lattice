"""Tests for evidence-linked investigation cases and remediation hypotheses."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from lattice.analysis import AnalysisResult, analyze_paths
from lattice.cli import app
from lattice.graph import build_graph
from lattice.input import validate_value
from lattice.investigation import build_investigation_report, serialize_investigation
from lattice.models import DirectoryDataset
from lattice.reporting import ReportSizeError


def _dataset(
    *, parallel: int = 1, with_unrelated: bool = False, provenance: bool = True
) -> DirectoryDataset:
    objects = [
        {"id": "U", "type": "user"},
        {"id": "M", "type": "group"},
        {"id": "G1", "type": "group"},
        {"id": "G2", "type": "group"},
        {"id": "G3", "type": "group"},
    ]
    relationships: list[dict[str, object]] = []
    for index in range(parallel):
        record: dict[str, object] = {
            "id": f"R{index:02d}",
            "source_id": "U",
            "target_id": "M",
            "type": "member_of",
        }
        if provenance:
            record["provenance"] = {"source_record_id": f"ROW-{index:02d}", "source": "test"}
        relationships.append(record)
    relationships.extend(
        [
            {"id": "R-G1", "source_id": "M", "target_id": "G1", "type": "member_of"},
            {"id": "R-G2", "source_id": "M", "target_id": "G2", "type": "member_of"},
        ]
    )
    if with_unrelated:
        relationships.append(
            {"id": "R-G3", "source_id": "U", "target_id": "G3", "type": "member_of"}
        )
    result = validate_value(
        {
            "schema_version": "1.0",
            "metadata": {"is_synthetic": True},
            "objects": objects,
            "relationships": relationships,
        }
    )
    assert result.valid and result.data is not None
    return result.data


def _run(
    dataset: DirectoryDataset,
    targets: list[str],
    *,
    max_paths: int = 100,
    max_expansions: int = 100_000,
) -> AnalysisResult:
    return analyze_paths(
        build_graph(dataset),
        "U",
        targets,
        max_paths=max_paths,
        max_expansions=max_expansions,
    )


def test_cases_group_shared_evidence_but_not_unrelated_findings_deterministically() -> None:
    dataset = _dataset(with_unrelated=True)
    first = build_investigation_report(dataset, _run(dataset, ["G1", "G2", "G3"]))
    second = build_investigation_report(dataset, _run(dataset, ["G3", "G1", "G2"]))
    assert serialize_investigation(first) == serialize_investigation(second)
    assert len(first["cases"]) == 2
    sizes = sorted(len(case["finding_ids"]) for case in first["cases"])
    assert sizes == [1, 2]
    shared = next(case for case in first["cases"] if len(case["finding_ids"]) == 2)
    assert "R00" in shared["relationship_ids"]
    assert shared["shared_root_cause_verified"] is False
    sort_keys = [(-case["prioritization"]["score"], case["case_id"]) for case in first["cases"]]
    assert sort_keys == sorted(sort_keys)


def test_prioritization_is_explainable_and_missing_provenance_is_not_imputed() -> None:
    dataset = _dataset(provenance=False)
    report = build_investigation_report(dataset, _run(dataset, ["G1", "G2"]))
    case = report["cases"][0]
    factors = case["prioritization"]["factors"]
    assert factors["distinct_returned_evidence_paths"] == 2
    assert factors["relationships_with_provenance"] == 0
    assert factors["provenance_ratio"] == 0
    assert case["prioritization"]["score"] == (
        factors["path_points"] + factors["completeness_points"]
    )
    assert "not security risk" in report["prioritization_model"]["meaning"]


def test_empty_provenance_object_does_not_count_as_attribution() -> None:
    original = _dataset()
    value = original.model_dump(mode="json")
    value["relationships"][0]["provenance"] = {}
    parsed = validate_value(value)
    assert parsed.valid and parsed.data is not None
    report = build_investigation_report(parsed.data, _run(parsed.data, ["G1"]))
    factors = report["cases"][0]["prioritization"]["factors"]
    assert factors["relationships_with_provenance"] == 0
    assert factors["provenance_ratio"] == 0


def test_hypothetical_removal_reports_one_and_multiple_affected_paths_without_mutation() -> None:
    dataset = _dataset()
    before_relationships = [item.id for item in dataset.relationships]
    result = _run(dataset, ["G1", "G2"])
    investigation = build_investigation_report(dataset, result)
    candidate = next(
        item for item in investigation["remediation_candidates"] if item["relationship_id"] == "R00"
    )
    impact = candidate["hypothetical_impact"]
    assert impact["status"] == "comparable_hypothetical_estimate"
    assert len(candidate["candidate_paths_affected"]) == 2
    assert candidate["finding_impact"]["findings_absent_after_hypothetical_change"]
    assert impact["verified_effect"] is False
    assert [item.id for item in dataset.relationships] == before_relationships
    assert len(result.paths) == 2


def test_each_remediation_candidate_links_provenance_path_and_unknown_context() -> None:
    dataset = _dataset()
    report = build_investigation_report(dataset, _run(dataset, ["G1"]))
    candidate = next(
        item for item in report["remediation_candidates"] if item["relationship_id"] == "R00"
    )
    assert candidate["provenance"] == {"source_record_id": "ROW-00", "source": "test"}
    assert candidate["supporting_returned_paths"]
    assert candidate["assumptions"]
    assert candidate["tradeoffs_and_missing_context"]
    assert candidate["hypothetical_impact"]["verified_effect"] is False
    assert len(candidate["candidate_paths_affected"]) == 1


def test_known_omitted_candidates_are_separate_and_not_remediation_evidence() -> None:
    dataset = _dataset(parallel=3)
    result = _run(dataset, ["M"], max_paths=1)
    assert result.truncated and result.known_omitted_candidates
    report = build_investigation_report(dataset, result)
    assert report["known_omitted_candidates"]
    assert any("Known omitted candidates" in note for note in report["remediation_notes"])
    supported = {
        relationship_id
        for candidate in report["remediation_candidates"]
        for path in candidate["supporting_returned_paths"]
        for relationship_id in path["relationship_ids"]
    }
    returned = {edge.relationship_id for path in result.paths for edge in path.relationships}
    assert supported <= returned


def test_incomplete_analysis_without_known_candidate_makes_impact_indeterminate() -> None:
    dataset = _dataset()
    result = _run(dataset, ["G2"], max_expansions=1)
    assert result.truncated and result.known_omitted_candidates == ()
    report = build_investigation_report(dataset, result)
    assert report["analysis_report"]["analysis"]["truncated"] is True
    assert report["known_omitted_candidates"] == []
    assert all(
        item["hypothetical_impact"]["status"] == "indeterminate_due_to_incomplete_analysis"
        for item in report["remediation_candidates"]
    )


def test_remediation_hypothesis_count_has_a_fixed_resource_bound() -> None:
    dataset = _dataset(parallel=22)
    report = build_investigation_report(dataset, _run(dataset, ["M"], max_paths=50))
    assert len(report["remediation_candidates"]) == 20
    assert any("2 additional" in note for note in report["remediation_notes"])


def test_investigate_cli_produces_versioned_deterministic_report(tmp_path: Path) -> None:
    fixture = Path(__file__).parents[1] / "fixtures/synthetic/valid.json"
    runner = CliRunner()
    args = [
        "investigate",
        str(fixture),
        "--source",
        "SYN-USER-001",
        "--target",
        "SYN-GROUP-001",
    ]
    first = runner.invoke(app, args)
    second = runner.invoke(app, args)
    assert first.exit_code == second.exit_code == 0
    assert json.loads(first.stdout)["investigation_schema_version"] == "1.0"
    assert first.stdout == second.stdout
    destination = tmp_path / "investigation.json"
    written = runner.invoke(app, [*args, "--output", str(destination)])
    assert written.exit_code == 0 and destination.exists()
    invalid = runner.invoke(
        app,
        ["investigate", str(tmp_path / "missing.json"), *args[2:]],
    )
    assert invalid.exit_code == 2


def _warning_input(tmp_path: Path) -> Path:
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
    return input_path


def test_investigate_warnings_do_not_corrupt_json_stdout(tmp_path: Path) -> None:
    runner = CliRunner()
    input_path = _warning_input(tmp_path)
    args = ["investigate", str(input_path), "--source", "S", "--target", "T"]

    result = runner.invoke(app, args)

    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload["investigation_schema_version"] == "1.0"
    assert "WARNING" not in result.stdout
    assert "WARNING [repeated_relationship]" in result.stderr

    destination = tmp_path / "investigation.json"
    written = runner.invoke(app, [*args, "--output", str(destination)])

    assert written.exit_code == 0, written.output
    assert "WARNING" not in written.stdout
    assert written.stdout.startswith("Wrote investigation report")
    assert "WARNING [repeated_relationship]" in written.stderr
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["investigation_schema_version"] == "1.0"


def test_investigate_invalid_input_writes_no_json_stdout(tmp_path: Path) -> None:
    input_path = tmp_path / "malformed.json"
    input_path.write_text("{", encoding="utf-8")

    result = CliRunner().invoke(
        app, ["investigate", str(input_path), "--source", "S", "--target", "T"]
    )

    assert result.exit_code == 2
    assert result.stdout == ""
    assert "ERROR [malformed_json]" in result.stderr


def test_investigation_output_limit_is_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    import lattice.investigation as investigation_module

    dataset = _dataset()
    report = build_investigation_report(dataset, _run(dataset, ["G1"]))
    monkeypatch.setattr(investigation_module, "MAX_REPORT_BYTES", 1)
    with pytest.raises(ReportSizeError, match="output limit"):
        serialize_investigation(report)
