"""Deterministic JSON and terminal rendering for Lattice analysis reports."""

import json
import os
import tempfile
from pathlib import Path

from lattice.findings import AnalysisReport, Finding

MAX_REPORT_BYTES = 32 * 1024 * 1024


class ReportWriteError(OSError):
    """Raised when a report cannot be written completely and safely."""


class ReportSizeError(ValueError):
    """Raised when a serialized report exceeds the documented byte limit."""


def _check_report_size(content: str) -> None:
    try:
        byte_count = len(content.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ReportSizeError("report contains text that cannot be encoded as UTF-8") from exc
    if byte_count > MAX_REPORT_BYTES:
        raise ReportSizeError(f"report exceeds the {MAX_REPORT_BYTES}-byte output limit")


def serialize_json_report(report: AnalysisReport) -> str:
    """Serialize a report with stable key ordering and a trailing newline."""
    content = (
        json.dumps(
            report.model_dump(mode="json"),
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
            allow_nan=False,
        )
        + "\n"
    )
    _check_report_size(content)
    return content


def _render_finding(index: int, finding: Finding) -> list[str]:
    lines = [
        f"{index}. {finding.title} [{finding.finding_id}]",
        f"   Category: {finding.category.value}",
        f"   Source: {finding.source_id} -> Target: {finding.target_id}",
        f"   Mode: {finding.analysis_mode.value}; severity: {finding.severity.value}; "
        f"confidence: {finding.confidence.value}; priority: {finding.priority.value}",
        f"   Explanation: {finding.explanation}",
        "   Supporting paths:",
    ]
    for path in finding.supporting_paths:
        lines.append(f"     {' -> '.join(path.object_ids)} ({path.length} relationship(s))")
        for relationship in path.relationships:
            provenance = (
                f" provenance={json.dumps(relationship.provenance, sort_keys=True)}"
                if relationship.provenance
                else " provenance unavailable"
            )
            lines.append(
                f"       {relationship.relationship_id}: {relationship.source_id} "
                f"-{relationship.relationship_type}-> {relationship.target_id}{provenance}"
            )
    lines.extend(
        [
            f"   Severity rationale: {finding.severity_rationale}",
            f"   Confidence rationale: {finding.confidence_rationale}",
            f"   Priority rationale: {finding.priority_rationale}",
            "   Assumptions and unverified conditions:",
        ]
    )
    lines.extend(f"     - {item}" for item in finding.assumptions)
    lines.extend(f"     - Unverified: {item}" for item in finding.unverified_conditions)
    lines.append("   Recommended action:")
    for recommendation in finding.recommendations:
        lines.extend(
            [
                f"     - {recommendation.action}",
                f"       Why: {recommendation.why}",
                f"       Inspect first: {recommendation.inspect_before_change}",
                f"       Verify: {recommendation.verification}",
                f"       Operational risks: {recommendation.operational_risks}",
            ]
        )
    lines.extend(f"   Limitation: {item}" for item in finding.limitations)
    return lines


def render_terminal_report(report: AnalysisReport) -> str:
    """Render a readable report with caveats and completeness near the top."""
    analysis = report.analysis
    status = "complete within configured bounds" if analysis.complete else "INCOMPLETE / TRUNCATED"
    lines = [
        "Lattice Offline Analysis Report",
        f"Report schema: {report.report_schema_version} | "
        f"Tool: {report.tool_name} {report.tool_version}",
        f"Input fingerprint (SHA-256): {report.input_fingerprint}",
        f"Analysis: {analysis.mode.value} | source={analysis.source_id} | "
        f"targets={', '.join(analysis.target_ids)}",
        f"Search status: {status}; examined {analysis.expanded_relationships} relationship(s).",
        "Security caveat: paths and findings represent offline input evidence and modeled "
        "connectivity. They do not confirm live permissions, privilege escalation, "
        "or exploitability.",
        "",
        f"Summary: {report.summary.finding_count} review finding(s)",
        "Findings by category: "
        + (
            ", ".join(f"{key}={value}" for key, value in sorted(report.summary.by_category.items()))
            or "none"
        ),
        "Findings by severity: "
        + (
            ", ".join(f"{key}={value}" for key, value in sorted(report.summary.by_severity.items()))
            or "none"
        ),
        "",
    ]
    if analysis.known_omitted_candidates:
        lines.append("Known omitted path candidates (not returned paths):")
        for index, path in enumerate(analysis.known_omitted_candidates, start=1):
            lines.append(
                f"  Candidate {index}: {' -> '.join(path.object_ids)} "
                f"({path.length} relationship(s))"
            )
            for evidence in path.relationships:
                provenance = (
                    f" provenance={json.dumps(evidence.provenance, sort_keys=True)}"
                    if evidence.provenance
                    else " provenance unavailable"
                )
                lines.append(
                    f"    Candidate evidence {evidence.relationship_id}: {evidence.source_id} "
                    f"-{evidence.relationship_type}-> {evidence.target_id}{provenance}"
                )
        lines.append("")
    if report.findings:
        for index, finding in enumerate(report.findings, start=1):
            lines.extend(_render_finding(index, finding))
            lines.append("")
    else:
        lines.append(
            "No review findings were produced under the selected options and available evidence. "
            "This does not prove the environment is secure."
        )
        lines.append("")
    if report.warnings:
        lines.append("Warnings:")
        lines.extend(f"  - {warning}" for warning in report.warnings)
    lines.append("Limitations:")
    lines.extend(f"  - {limitation}" for limitation in report.limitations)
    content = "\n".join(lines) + "\n"
    _check_report_size(content)
    return content


def write_report_content(content: str, path: str | Path, *, overwrite: bool = False) -> Path:
    """Atomically write report text without replacing an existing file by default."""
    destination = Path(path)
    _check_report_size(content)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            prefix=f".{destination.name}.",
            suffix=".tmp",
            dir=destination.parent,
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, destination)
        else:
            os.link(temporary, destination)
        return destination
    except FileExistsError as exc:
        raise ReportWriteError(
            f"report already exists at {destination}; use --force to replace it"
        ) from exc
    except OSError as exc:
        raise ReportWriteError(f"could not write report to {destination}: {exc}") from exc
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
