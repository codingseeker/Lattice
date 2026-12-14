"""Tests for deterministic findings and human/JSON reports."""

import importlib.util
import json
from dataclasses import replace
from pathlib import Path

import pytest
from typer.testing import CliRunner

import lattice.reporting as reporting_module
from lattice.analysis import AnalysisError, AnalysisMode, AnalysisResult, analyze_paths
from lattice.cli import app
from lattice.findings import (
    Confidence,
    FindingGenerationError,
    Priority,
    Severity,
    build_report,
    generate_findings,
)
from lattice.graph import build_graph
from lattice.input import parse_file, validate_value
from lattice.models import DirectoryDataset
from lattice.reporting import (
    ReportSizeError,
    ReportWriteError,
    pseudonymize_report,
    render_csv_report,
    render_html_report,
    render_markdown_report,
    render_pdf_report,
    render_svg_report,
    render_terminal_report,
    serialize_json_report,
    write_report_content,
)

FIXTURE = Path(__file__).parents[1] / "fixtures" / "synthetic" / "valid.json"


def _dataset(*, add_alternate_path: bool = False) -> DirectoryDataset:
    objects = [
        {"id": "SYN-U1", "type": "user", "name": "Avery Example"},
        {"id": "SYN-G1", "type": "group", "name": "Research Readers"},
        {"id": "SYN-G2", "type": "group", "name": "Nested Readers"},
        {"id": "SYN-G3", "type": "group", "name": "Other Readers"},
    ]
    relationships = [
        {
            "id": "SYN-R1",
            "source_id": "SYN-U1",
            "target_id": "SYN-G1",
            "type": "member_of",
            "provenance": {"source_record_id": "SYN-ROW-1", "source": "synthetic"},
        }
    ]
    if add_alternate_path:
        relationships.extend(
            [
                {
                    "id": "SYN-R2",
                    "source_id": "SYN-U1",
                    "target_id": "SYN-G2",
                    "type": "member_of",
                },
                {
                    "id": "SYN-R3",
                    "source_id": "SYN-G2",
                    "target_id": "SYN-G1",
                    "type": "member_of",
                },
            ]
        )
    parsed = validate_value(
        {
            "schema_version": "1.0",
            "metadata": {"is_synthetic": True},
            "objects": objects,
            "relationships": relationships,
        }
    )
    assert parsed.valid and parsed.data is not None
    return parsed.data


def _result(
    dataset: DirectoryDataset,
    *,
    source: str = "SYN-U1",
    target: str = "SYN-G1",
    mode: str | AnalysisMode = AnalysisMode.STRUCTURAL,
    max_path_length: int = 8,
    max_paths: int = 100,
    max_expansions: int = 100_000,
) -> AnalysisResult:
    return analyze_paths(
        build_graph(dataset),
        source,
        [target],
        mode=mode,
        max_path_length=max_path_length,
        max_paths=max_paths,
        max_expansions=max_expansions,
    )


def test_finding_carries_path_relationship_provenance_and_attribution() -> None:
    dataset = _dataset()
    finding = generate_findings(dataset, _result(dataset))[0]
    assert finding.source_id == "SYN-U1" and finding.target_id == "SYN-G1"
    assert finding.observed_objects[0].object_id == "SYN-G1"
    assert finding.supporting_paths[0].object_ids == ["SYN-U1", "SYN-G1"]
    evidence = finding.supporting_paths[0].relationships[0]
    assert evidence.relationship_id == "SYN-R1"
    assert evidence.provenance == {"source_record_id": "SYN-ROW-1", "source": "synthetic"}
    assert finding.analysis_mode is AnalysisMode.STRUCTURAL


def test_finding_id_and_json_are_deterministic() -> None:
    dataset = _dataset(add_alternate_path=True)
    first = build_report(dataset, _result(dataset))
    second = build_report(dataset, _result(dataset))
    assert first.findings[0].finding_id == second.findings[0].finding_id
    assert serialize_json_report(first) == serialize_json_report(second)
    reparsed = type(first).model_validate_json(serialize_json_report(first))
    assert reparsed == first


def test_markdown_html_and_csv_render_saved_report_safely() -> None:
    dataset = _dataset()
    report = build_report(dataset, _result(dataset))
    finding = report.findings[0].model_copy(
        update={"title": '  =HYPERLINK("https://unsafe.invalid") <script>alert(1)</script> \u202e'}
    )
    tainted = report.model_copy(update={"findings": [finding]})
    markdown = render_markdown_report(tainted)
    html = render_html_report(tainted)
    csv_text = render_csv_report(tainted)
    svg = render_svg_report(tainted)
    assert "=HYPERLINK" in markdown
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html
    assert "\u202e" not in html and "\\u202e" in html
    assert "\u202e" not in markdown and "\\u202e" in markdown
    assert "\u202e" not in csv_text and "\\u202e" in csv_text
    assert "'  =HYPERLINK" in csv_text
    assert "<script>" not in svg
    assert "&lt;script&gt;" in svg
    assert "\u202e" not in svg and "\\u202e" in svg
    assert render_markdown_report(report) == render_markdown_report(report)


def test_report_cli_renders_html_markdown_and_csv(tmp_path: Path) -> None:
    output_paths = {kind: tmp_path / f"report.{kind}" for kind in ("html", "md", "csv")}
    for kind, output_path in output_paths.items():
        result = CliRunner().invoke(
            app,
            [
                "report",
                str(FIXTURE),
                "--source",
                "SYN-USER-001",
                "--target",
                "SYN-GROUP-001",
                "--format",
                kind,
                "--output",
                str(output_path),
            ],
        )
        assert result.exit_code == 0, result.output
        assert output_path.is_file()
    assert output_paths["html"].read_text().startswith("<!doctype html>")
    assert "# Lattice Offline Analysis Report" in output_paths["md"].read_text()
    assert "finding_id,category,title" in output_paths["csv"].read_text()


def test_report_cli_defaults_to_self_contained_html() -> None:
    result = CliRunner().invoke(
        app,
        [
            "report",
            str(FIXTURE),
            "--source",
            "SYN-USER-001",
            "--target",
            "SYN-GROUP-001",
        ],
    )
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("<!doctype html>")


def test_report_cli_pseudonymizes_consistently_by_default() -> None:
    result = CliRunner().invoke(
        app,
        [
            "report",
            str(FIXTURE),
            "--source",
            "SYN-USER-001",
            "--target",
            "SYN-GROUP-001",
            "--format",
            "json",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert "SYN-USER-001" not in result.stdout
    assert "SYN-GROUP-001" not in result.stdout
    path = payload["findings"][0]["supporting_paths"][0]
    assert path["object_ids"][0] == payload["analysis"]["source_id"]
    assert path["object_ids"][-1] == payload["analysis"]["target_ids"][0]
    assert all(item["name"] is None for item in payload["findings"][0]["observed_objects"])


def test_pseudonymization_is_stable_for_repeated_ids_with_same_salt() -> None:
    dataset = _dataset()
    report = build_report(dataset, _result(dataset))
    finding = report.findings[0]
    path = finding.supporting_paths[0]
    edge = path.relationships[0].model_copy(
        update={"provenance": {"source_record_id": "LOCAL-RECORD", "source": "/private/path"}}
    )
    finding = finding.model_copy(
        update={"supporting_paths": [path.model_copy(update={"relationships": [edge]})]}
    )
    report = report.model_copy(update={"findings": [finding]})
    first = pseudonymize_report(report, salt=b"synthetic-salt")
    second = pseudonymize_report(report, salt=b"synthetic-salt")
    assert first == second
    assert first.analysis.source_id == first.findings[0].source_id
    serialized = serialize_json_report(first)
    assert "LOCAL-RECORD" not in serialized
    assert "/private/path" not in serialized


def test_pdf_renderer_is_local_optional_and_published_as_bytes(tmp_path: Path) -> None:
    dataset = _dataset()
    report = build_report(dataset, _result(dataset))
    destination = tmp_path / "report.pdf"
    if importlib.util.find_spec("reportlab") is None:
        with pytest.raises(RuntimeError, match="install.*reports"):
            render_pdf_report(report)
        return
    content = render_pdf_report(report)
    assert content.startswith(b"%PDF-")
    write_report_content(content, destination)
    assert destination.read_bytes().startswith(b"%PDF-")


def test_report_cli_writes_multiple_formats_to_private_directory(tmp_path: Path) -> None:
    destination = tmp_path / "assessment"
    result = CliRunner().invoke(
        app,
        [
            "report",
            str(FIXTURE),
            "--source",
            "SYN-USER-001",
            "--target",
            "SYN-GROUP-001",
            "--format",
            "html,md,json,csv,svg",
            "--output",
            str(destination),
        ],
    )
    assert result.exit_code == 0, result.output
    assert {path.name for path in destination.iterdir()} == {
        "report.html",
        "report.md",
        "report.json",
        "report.csv",
        "report.svg",
    }
    assert destination.stat().st_mode & 0o777 == 0o700


def test_severity_confidence_and_priority_are_independent_and_qualified() -> None:
    dataset = _dataset()
    finding = generate_findings(dataset, _result(dataset))[0]
    assert finding.severity is Severity.UNASSESSED
    assert finding.confidence is Confidence.LIMITED
    assert finding.priority is Priority.CONTEXT_REQUIRED
    assert "Impact cannot be assessed" in finding.severity_rationale
    assert "freshness" in finding.confidence_rationale
    assert "does not support severity-based ranking" in finding.priority_rationale


def test_structural_and_semantics_aware_findings_remain_distinct_and_cautious() -> None:
    dataset = _dataset()
    structural = build_report(dataset, _result(dataset, mode="structural"))
    semantics = build_report(dataset, _result(dataset, mode="semantics-aware"))
    assert structural.findings[0].finding_id != semantics.findings[0].finding_id
    assert semantics.findings[0].analysis_mode is AnalysisMode.SEMANTICS_AWARE
    assert semantics.findings[0].confidence is Confidence.LIMITED
    assert any("does not imply privilege" in item for item in semantics.findings[0].assumptions)


def test_alternative_paths_are_grouped_without_losing_relationship_evidence() -> None:
    dataset = _dataset(add_alternate_path=True)
    result = _result(dataset)
    findings = generate_findings(dataset, result)
    assert len(result.paths) == 2
    assert len(findings) == 1
    assert len(findings[0].supporting_paths) == 2
    relationship_ids = {
        item.relationship_id for path in findings[0].supporting_paths for item in path.relationships
    }
    assert relationship_ids == {"SYN-R1", "SYN-R2", "SYN-R3"}


def test_different_source_target_pairs_produce_distinct_finding_ids() -> None:
    first_dataset = _dataset()
    first = generate_findings(first_dataset, _result(first_dataset))[0]
    second_dataset = validate_value(
        {
            "schema_version": "1.0",
            "objects": [
                {"id": "SYN-U2", "type": "user"},
                {"id": "SYN-G1", "type": "group"},
            ],
            "relationships": [
                {"id": "SYN-R2", "source_id": "SYN-U2", "target_id": "SYN-G1", "type": "member_of"}
            ],
        }
    )
    assert second_dataset.valid and second_dataset.data is not None
    second = generate_findings(second_dataset.data, _result(second_dataset.data, source="SYN-U2"))[
        0
    ]
    assert first.finding_id != second.finding_id
    assert (first.source_id, first.target_id) != (second.source_id, second.target_id)


def test_remediation_is_evidence_specific_and_includes_verification_and_risks() -> None:
    dataset = _dataset()
    recommendation = generate_findings(dataset, _result(dataset))[0].recommendations[0]
    assert "membership chain" in recommendation.action
    assert "target group" in recommendation.why
    assert "provenance" in recommendation.inspect_before_change
    assert "fresh export" in recommendation.verification
    assert "interrupt application or service access" in recommendation.operational_risks


def test_truncated_analysis_is_disclosed_in_report_and_not_called_complete() -> None:
    dataset = _dataset(add_alternate_path=True)
    result = _result(dataset, max_paths=1)
    report = build_report(dataset, result)
    assert result.truncated and not result.complete
    assert not report.analysis.complete and report.analysis.truncated
    assert report.analysis.stop_reason == "max_paths"
    assert [
        [relationship.relationship_id for relationship in path.relationships]
        for path in report.analysis.returned_paths
    ] == [["SYN-R1"]]
    assert [
        [relationship.relationship_id for relationship in path.relationships]
        for path in report.analysis.known_omitted_candidates
    ] == [["SYN-R2", "SYN-R3"]]
    assert any("incomplete" in warning.lower() for warning in report.warnings)
    rendered = render_terminal_report(report)
    assert "INCOMPLETE / TRUNCATED" in rendered
    assert "Known omitted path candidates (not returned paths)" in rendered
    assert "Candidate evidence SYN-R2" in rendered


def test_expansion_truncation_does_not_invent_an_omitted_candidate() -> None:
    dataset = _dataset(add_alternate_path=True)
    result = _result(dataset, max_expansions=1)
    report = build_report(dataset, result)
    payload = json.loads(serialize_json_report(report))

    assert result.truncated and result.stop_reason == "max_expansions"
    assert result.known_omitted_candidates == ()
    assert payload["analysis"]["returned_paths"]
    assert payload["analysis"]["known_omitted_candidates"] == []


def test_empty_report_is_clear_and_does_not_imply_security() -> None:
    dataset = _dataset()
    report = build_report(dataset, _result(dataset, target="SYN-G3"))
    terminal = render_terminal_report(report)
    assert report.findings == [] and report.summary.finding_count == 0
    assert report.summary.by_category["membership_path_review"] == 0
    assert "No review findings were produced" in terminal
    assert "absence does not prove the environment is secure" in terminal
    assert "No live Active Directory state" in terminal


def test_fingerprint_is_stable_when_input_record_order_changes() -> None:
    first = _dataset(add_alternate_path=True)
    second_value = first.model_dump(mode="json")
    second_value["objects"].reverse()
    second_value["relationships"].reverse()
    second = validate_value(second_value)
    assert second.valid and second.data is not None
    first_report = build_report(first, _result(first))
    second_report = build_report(second.data, _result(second.data))
    assert first_report.input_fingerprint == second_report.input_fingerprint


def test_malformed_or_untraceable_analysis_is_rejected() -> None:
    dataset = _dataset()
    result = _result(dataset)
    malformed = replace(result, paths=(replace(result.paths[0], object_ids=("SYN-U1", "SYN-G2")),))
    with pytest.raises(FindingGenerationError, match="inconsistent"):
        generate_findings(dataset, malformed)
    evidence = replace(result.paths[0].relationships[0], relationship_id="SYN-UNKNOWN")
    unknown_path = replace(result.paths[0], relationships=(evidence,))
    with pytest.raises(FindingGenerationError, match="does not match input"):
        generate_findings(dataset, replace(result, paths=(unknown_path,)))


def test_known_omitted_candidate_is_validated_but_not_used_as_finding_evidence() -> None:
    dataset = _dataset(add_alternate_path=True)
    result = _result(dataset, max_paths=1)
    report = build_report(dataset, result)

    assert [[edge.relationship_id for edge in path.relationships] for path in result.paths] == [
        ["SYN-R1"]
    ]
    assert [
        [edge.relationship_id for edge in path.relationships]
        for path in result.known_omitted_candidates
    ] == [["SYN-R2", "SYN-R3"]]
    assert [
        [edge.relationship_id for edge in path.relationships]
        for finding in report.findings
        for path in finding.supporting_paths
    ] == [["SYN-R1"]]

    candidate_edge = replace(
        result.known_omitted_candidates[0].relationships[0], relationship_id="SYN-UNKNOWN"
    )
    candidate = replace(
        result.known_omitted_candidates[0],
        relationships=(candidate_edge, *result.known_omitted_candidates[0].relationships[1:]),
    )
    malformed = replace(result, known_omitted_candidates=(candidate,))
    with pytest.raises(FindingGenerationError, match="does not match input"):
        generate_findings(dataset, malformed)


def test_zero_length_source_target_path_does_not_create_a_finding() -> None:
    dataset = _dataset()
    result = _result(dataset, source="SYN-U1", target="SYN-U1")
    assert result.paths[0].length == 0
    assert generate_findings(dataset, result) == []


def test_json_report_schema_version_summary_and_provenance() -> None:
    dataset = parse_file(FIXTURE).data
    assert dataset is not None
    result = _result(dataset, source="SYN-USER-001", target="SYN-GROUP-001")
    payload = json.loads(serialize_json_report(build_report(dataset, result)))
    assert payload["report_schema_version"] == "1.4"
    assert "returned_paths" in payload["analysis"]
    assert "known_omitted_candidates" in payload["analysis"]
    assert payload["summary"]["finding_count"] == 1
    provenance = payload["findings"][0]["supporting_paths"][0]["relationships"][0]["provenance"]
    assert provenance["source_record_id"] == "SYN-ROW-17"
    assert "exploitability" in payload["limitations"][1]


def test_terminal_report_includes_evidence_remediation_and_caveats() -> None:
    dataset = _dataset()
    terminal = render_terminal_report(build_report(dataset, _result(dataset)))
    assert "SYN-R1" in terminal and "source_record_id" in terminal
    assert "Recommended action" in terminal
    assert "Operational risks" in terminal
    assert "Security caveat" in terminal


def test_terminal_report_escapes_warning_text() -> None:
    dataset = _dataset()
    report = build_report(
        dataset,
        _result(dataset),
        input_warnings=("warning \u009b \u202e text",),
    )
    terminal = render_terminal_report(report)
    assert "\u009b" not in terminal
    assert "\u202e" not in terminal
    assert "warning \\x9b \\u202e text" in terminal


def test_report_writer_refuses_overwrite_and_allows_explicit_force(tmp_path: Path) -> None:
    destination = tmp_path / "report.json"
    write_report_content("first\n", destination)
    with pytest.raises(ReportWriteError, match="output file already exists"):
        write_report_content("second\n", destination)
    write_report_content("second\n", destination, overwrite=True)
    assert destination.read_text(encoding="utf-8") == "second\n"


def test_report_output_size_is_bounded(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    dataset = _dataset()
    report = build_report(dataset, _result(dataset))
    monkeypatch.setattr(reporting_module, "MAX_REPORT_BYTES", 64)
    with pytest.raises(ReportSizeError, match="output limit"):
        serialize_json_report(report)
    with pytest.raises(ReportSizeError, match="output limit"):
        render_terminal_report(report)
    with pytest.raises(ReportSizeError, match="output limit"):
        write_report_content("x" * 65, tmp_path / "not-written.txt")


def test_report_writer_errors_cleanly_for_missing_directory_and_write_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(ReportWriteError, match="could not write output file"):
        write_report_content("body", tmp_path / "missing" / "report.txt")

    def fail_link(*args: object, **kwargs: object) -> None:
        raise OSError("simulated filesystem failure")

    monkeypatch.setattr("lattice.reporting.os.link", fail_link)
    with pytest.raises(ReportWriteError, match="simulated filesystem failure"):
        write_report_content("body", tmp_path / "failed.txt")
    assert not (tmp_path / "failed.txt").exists()
    assert not list(tmp_path.glob(".failed.txt.*.tmp"))


@pytest.mark.parametrize("path", ["embedded\x00nul", "\ud800"])
def test_report_writer_rejects_unusable_path_text(path: str) -> None:
    with pytest.raises(ReportWriteError, match="output path"):
        write_report_content("body\n", path)


def test_report_cli_writes_json_and_refuses_overwrite_without_force(tmp_path: Path) -> None:
    runner = CliRunner()
    input_path = tmp_path / "synthetic.json"
    dataset = _dataset(add_alternate_path=True)
    input_path.write_text(
        json.dumps(dataset.model_dump(mode="json")),
        encoding="utf-8",
    )
    output_path = tmp_path / "report.json"
    args = [
        "report",
        str(input_path),
        "--source",
        "SYN-U1",
        "--target",
        "SYN-G1",
        "--format",
        "json",
        "--output",
        str(output_path),
        "--max-paths",
        "1",
    ]
    first = runner.invoke(app, args)
    assert first.exit_code == 0
    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert payload["analysis"]["truncated"] is True
    assert any("incomplete" in warning.lower() for warning in payload["warnings"])
    second = runner.invoke(app, args)
    assert second.exit_code == 2
    assert "already exists" in second.output
    forced = runner.invoke(app, [*args, "--force"])
    assert forced.exit_code == 0


def test_input_validator_still_rejects_unsupported_relationships() -> None:
    result = validate_value(
        {
            "schema_version": "1.0",
            "objects": [{"id": "S", "type": "user"}, {"id": "T", "type": "group"}],
            "relationships": [
                {"id": "R", "source_id": "S", "target_id": "T", "type": "unknown_relationship"}
            ],
        }
    )
    assert not result.valid
    dataset = _dataset()
    with pytest.raises(AnalysisError, match="unknown"):
        analyze_paths(build_graph(dataset), "UNKNOWN", ["SYN-G1"])
